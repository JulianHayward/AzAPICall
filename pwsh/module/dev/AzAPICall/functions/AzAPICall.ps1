function AzAPICall {
    <#
    .SYNOPSIS
    Short description

    .DESCRIPTION
    Long description

    .PARAMETER uri
    Parameter description

    .PARAMETER method
    Parameter description

    .PARAMETER currentTask
    Parameter description

    .PARAMETER body
    Parameter description

    .PARAMETER listenOn
    Parameter description

    .PARAMETER caller
    Parameter description

    .PARAMETER consistencyLevel
    Parameter description

    .PARAMETER validateAccess
    Parameter description

    .PARAMETER skipOnErrorCode
    Parameter description

    .PARAMETER unhandledErrorAction
    Parameter description
      Used to either "Stop" (Default), "Continue", or "ContinueQuiet" when encountering an Unhandled Error
        "Stop" Throws the Error which terminates processing
        "Continue" outputs the error with Parameter Dump and continues processing
        "ContinueQuiet" outputs the error without Parameter Dump and continues processing

    .PARAMETER noPaging
    Parameter description

    .EXAMPLE
    PS C:\> $aadgroups = AzAPICall -uri "https://graph.microsoft.com/v1.0/groups?`$top=999&`$filter=(mailEnabled eq false and securityEnabled eq true)&`$select=id,createdDateTime,displayName,description&`$orderby=displayName asc" -method "GET" -currentTask "Microsoft Graph API: Get - Groups" -listenOn "Value" -consistencyLevel "eventual" -noPaging $true

    .NOTES
    General notes
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'retryAfterSeconds', Justification = 'Read by AzAPICallErrorHandler, which runs in a child scope')]
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]
        $uri,

        [Parameter()]
        [string]
        $method,

        [Parameter()]
        [string]
        $currentTask,

        [Parameter()]
        [string]
        $body,

        [Parameter()]
        [string]
        [ValidateSet('StatusCode', 'Headers', 'Content', 'ContentProperties', 'Raw', 'Value')]
        $listenOn = 'Value',

        [Parameter()]
        [string]
        $caller,

        [Parameter()]
        [string]
        $consistencyLevel,

        [Parameter()]
        [switch]
        $noPaging,

        [Parameter()]
        [switch]
        $validateAccess,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration,

        [Parameter()]
        [int32[]]
        $skipOnErrorCode,

        [Parameter()]
        [string]
        [ValidateSet('Stop', 'Continue', 'ContinueQuiet')]
        $unhandledErrorAction = 'Stop',

        [Parameter()]
        [string]
        $saResourceGroupName
    )

    #internal helper functions: defined in the module; in a runspace that only has the AzAPICall function text
    #(getAzAPICallFunctions) they are defined here, in this call's scope, from the configuration
    if ($AzAPICallConfiguration['AzAPICallInternalFunctions']) {
        foreach ($internalFunction in $AzAPICallConfiguration['AzAPICallInternalFunctions'].GetEnumerator()) {
            if (-not (Test-Path -LiteralPath "function:$($internalFunction.Key)")) {
                Set-Item -LiteralPath "function:$($internalFunction.Key)" -Value $internalFunction.Value
            }
        }
    }
    if (-not (Test-Path -LiteralPath 'function:azAPICallUnroll')) {
        throw 'Error - AzAPICall internal functions are missing: use a configuration created by initAzAPICall of the same AzAPICall version'
    }

    function debugAzAPICall {
        param (
            [Parameter(Mandatory)]
            [string]
            $debugMessage
        )

        if ($doDebugAzAPICall -or $tryCounter -gt 3) {
            if ($doDebugAzAPICall) {
                Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] DEBUGTASK: $currentTask -> $debugMessage" -logMessageWriteMethod $AzAPICallConfiguration['htParameters'].debugWriteMethod
            }
            if (-not $doDebugAzAPICall -and $tryCounter -gt 3) {
                Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $debugMessage" -logMessageWriteMethod $AzAPICallConfiguration['htParameters'].debugWriteMethod
            }
        }
    }

    function azAPICallGetRetryAfterSeconds {
        #returns the wait the server asks for in whole seconds (at least 1), or $null when the response carries none
        #sources: Retry-After (seconds or HTTP-date), Cost Management '*-retry-after' headers (largest wins),
        #and the Azure Resource Graph quota reset (hh:mm:ss) when no retry-after header is present
        param (
            [Parameter()]
            [object]
            $Headers
        )

        if ($null -eq $Headers) { return $null }
        $headerValues = @{}
        if ($Headers -is [System.Collections.IDictionary]) {
            foreach ($headerKey in $Headers.Keys) { $headerValues["$headerKey".ToLower()] = (@($Headers[$headerKey]) -join ',') }
        }
        else {
            foreach ($header in $Headers) { $headerValues["$($header.Key)".ToLower()] = (@($header.Value) -join ',') }
        }

        $candidates = [System.Collections.ArrayList]@()
        foreach ($headerKey in $headerValues.Keys) {
            if ($headerKey -eq 'retry-after' -or $headerKey -like 'x-ms-ratelimit-microsoft.costmanagement-*-retry-after') {
                $headerValue = "$($headerValues[$headerKey])".Trim()
                $number = 0.0
                $date = [DateTimeOffset]::MinValue
                if ([double]::TryParse($headerValue, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) {
                    if ($number -ge 0) { $null = $candidates.Add($number) }
                }
                elseif ([DateTimeOffset]::TryParse($headerValue, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) {
                    $null = $candidates.Add([Math]::Max(0, ($date - [DateTimeOffset]::UtcNow).TotalSeconds))
                }
            }
        }
        if ($candidates.Count -eq 0 -and $headerValues['x-ms-user-quota-resets-after']) {
            $timeSpan = [TimeSpan]::Zero
            if ([TimeSpan]::TryParse($headerValues['x-ms-user-quota-resets-after'], [System.Globalization.CultureInfo]::InvariantCulture, [ref]$timeSpan)) {
                $null = $candidates.Add($timeSpan.TotalSeconds)
            }
        }
        if ($candidates.Count -eq 0) { return $null }
        return [int][Math]::Max(1, [Math]::Ceiling(($candidates | Measure-Object -Maximum).Maximum))
    }

    function azAPICallGetThrottleScope {
        #quota scope of a request: requests on the same scope share a throttle cool-down
        #ARM is metered per subscription and per read/write/delete; Resource Graph per user; Microsoft Graph per workload
        param (
            [Parameter(Mandatory)]
            [string]
            $Uri,

            [Parameter()]
            [string]
            $Method,

            [Parameter()]
            [string]
            $TargetEndpoint,

            [Parameter()]
            [string]
            $TargetCluster
        )

        $uriObject = [uri]$Uri
        $path = $uriObject.AbsolutePath
        if ($TargetEndpoint -like 'ARM*') {
            if ($path -like '*/providers/Microsoft.ResourceGraph/*') { return 'ARG' }
            if ($path -like '*/providers/Microsoft.CostManagement/query*') { return 'ARMCostManagementQuery' }
            $operation = 'W'
            if ($Method -in @('GET', 'HEAD')) { $operation = 'R' }
            elseif ($Method -eq 'DELETE') { $operation = 'D' }
            if ($path -match '^/subscriptions/([^/]+)') { return "ARM:$($Matches[1].ToLower()):$operation" }
            return "ARM:tenant:$operation"
        }
        if ($TargetEndpoint -eq 'MicrosoftGraph') {
            $segments = @($path.Trim('/').Split('/') | Where-Object { $_ })
            $workload = 'root'
            if ($segments.Count -gt 1) { $workload = $segments[1].ToLower() }
            return "MicrosoftGraph:$workload"
        }
        if ($TargetEndpoint -eq 'Kusto') { return "Kusto:$TargetCluster" }
        return "$($TargetEndpoint):$($uriObject.Host)"
    }

    #Set defaults
    if (-not $method) { $method = 'GET' }
    if (-not $currentTask) {
        $currentTask = $method + ' ' + $uri
        if ($body) {
            $currentTask += ' ' + $body
        }
    }
    if ($validateAccess) { $noPaging = $true }

    $tryCounter = 0
    $tryCounterUnexpectedError = 0
    $tryCounterConnectionRelatedError = 0
    $retryAuthorizationFailed = 5
    #throttle and retry settings: created by initAzAPICall; defaults apply for configurations without them
    $throttleSettings = @{
        honourRetryAfter       = $true
        shareCooldown          = $true
        maxWaitSeconds         = 300
        jitterMilliseconds     = 500
        maxThrottleRetries     = 0
        maxThrottleWaitSeconds = 1800
        maxTokenRefresh        = 2
    }
    if ($AzAPICallConfiguration['throttleSettings']) {
        foreach ($throttleSettingKey in @($AzAPICallConfiguration['throttleSettings'].Keys)) {
            $throttleSettings[$throttleSettingKey] = $AzAPICallConfiguration['throttleSettings'][$throttleSettingKey]
        }
    }
    #shared cool-downs (quota scope -> UTC ticks); $null for configurations created before 2.0.0
    $throttleState = $AzAPICallConfiguration['throttleState']
    #retry budgets for this invocation; a hashtable so the error handler (child scope) can update it
    $retryState = @{
        AuthorizationFailed = 0     #AuthorizationFailed retries; limit $retryAuthorizationFailed; kept across pages
        TokenRefresh        = 0     #consecutive token refreshes; reset on success
        Throttle            = 0     #consecutive throttled retries; reset on success
        ThrottleWaitSeconds = 0.0   #cumulative throttle wait in this invocation
    }
    $apiCallResultsCollection = [System.Collections.ArrayList]@()
    $initialUri = $uri
    $restartDueToDuplicateNextlinkCounter = 0


    #$debugForeGroundColor = 'Cyan'
    if ($AzAPICallConfiguration['htParameters'].debugAzAPICall -eq $true) {
        $doDebugAzAPICall = $true
        # if ($caller -like 'CustomDataCollection*') {
        #     $debugForeGroundColors = @('DarkBlue', 'DarkGreen', 'DarkCyan', 'Cyan', 'DarkMagenta', 'DarkYellow', 'Blue', 'Magenta', 'Yellow', 'Green')
        #     $debugForeGroundColorsCount = $debugForeGroundColors.Count
        #     $randomNumber = Get-Random -Minimum 0 -Maximum ($debugForeGroundColorsCount - 1)
        #     $debugForeGroundColor = $debugForeGroundColors[$randomNumber]
        # }
    }


    do {
        #reset per attempt: never evaluate a status, body or exception left over from a previous attempt
        $catchResult = $null
        $catchResultPlain = $null
        $rawException = $null
        $azAPIRequest = $null
        $actualStatusCode = $null
        $actualStatusCodePhrase = $null
        $storageResponseXML = $null
        $retryAfterSeconds = $null

        if ($uri -notlike 'https://*') {
            Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> check uri: '$uri' - EXIT"
            throw "Error - check uri: '$uri'"
        }

        $uriSplitted = $uri.split('/')
        if ($AzAPICallConfiguration['azAPIEndpointUrls'].Storage.where({ [System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($_))" })) {
            $targetEndpoint = 'Storage'
        }
        elseif ([System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngest))") {
            $targetEndpoint = 'MonitorIngest'
        }
        elseif ([System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($AzAPICallConfiguration['azAPIEndpointUrls'].Kusto))") {
            $targetEndpoint = 'Kusto'
        }
        else {
            if (-not ($AzApiCallConfiguration['azAPIEndpoints']).($uriSplitted[2])) {
                if ($uriSplitted[2] -like "*.$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM.replace('https://',''))") {
                    $armUriSplitted = $uriSplitted[2].split('.')
                    if ($armUriSplitted[0] -in $AzApiCallConfiguration['htParameters'].ARMLocations) {
                        if (($AzApiCallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].ARM).replace('https://', '')))) {
                            #$targetEndpoint = 'ARM'
                            $targetEndpoint = ($AzApiCallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].ARM).replace('https://', '')))
                        }
                        else {
                            throw "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'"
                        }
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
                        Logging -preventWriteOutput $true -logMessage "!c712e5a2 Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository)" -logMessageForegroundColor 'Yellow'
                        throw "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'"
                    }
                }
                else {
                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
                    Logging -preventWriteOutput $true -logMessage "!ab981d8f Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository)" -logMessageForegroundColor 'Yellow'
                    throw "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'"
                }
            }
            else {
                $targetEndpoint = ($AzApiCallConfiguration['azAPIEndpoints']).($uriSplitted[2])
            }
        }

        if ($targetEndpoint -eq 'Kusto') {
            $targetCluster = "$($uriSplitted[0])//$($uriSplitted[2])"
            if (-not $AzAPICallConfiguration['htBearerAccessToken'].($targetCluster)) {
                createBearerToken -targetEndPoint $targetEndpoint -TargetCluster $targetCluster -AzAPICallConfiguration $AzAPICallConfiguration
            }
        }
        else {
            if ($targetEndPoint -like 'ARM*' -and $targetEndPoint -ne 'ARM') {
                if (-not $AzAPICallConfiguration['htBearerAccessToken'].ARM) {
                    createBearerToken -targetEndPoint 'ARM' -AzAPICallConfiguration $AzAPICallConfiguration
                }
            }
            else {
                if (-not $AzAPICallConfiguration['htBearerAccessToken'].($targetEndpoint)) {
                    createBearerToken -targetEndPoint $targetEndpoint -AzAPICallConfiguration $AzAPICallConfiguration
                }
            }
        }


        $unexpectedError = $false
        $connectionRelatedError = $false

        if ($targetEndpoint -eq 'Storage') {
            $Header = @{
                'Content-Type'  = 'application/json';
                'x-ms-version'  = '2021-04-10';
                'Authorization' = "Bearer $($AzAPICallConfiguration['htBearerAccessToken'].$targetEndpoint)"
            }
        }
        else {
            if ($targetEndpoint -eq 'Kusto') {
                $Header = @{
                    'Content-Type'  = 'application/json';
                    'Authorization' = "Bearer $($AzAPICallConfiguration['htBearerAccessToken'].$targetCluster)"
                }
            }
            else {
                if ($targetEndPoint -like 'ARM*' -and $targetEndPoint -ne 'ARM') {
                    $Header = @{
                        'Content-Type'  = 'application/json';
                        'Authorization' = "Bearer $($AzAPICallConfiguration['htBearerAccessToken'].ARM)"
                    }
                }
                else {
                    $Header = @{
                        'Content-Type'  = 'application/json';
                        'Authorization' = "Bearer $($AzAPICallConfiguration['htBearerAccessToken'].$targetEndpoint)"
                    }
                }
            }

            if ($consistencyLevel) {
                $Header = @{
                    'Content-Type'     = 'application/json';
                    'Authorization'    = "Bearer $($AzAPICallConfiguration['htBearerAccessToken'].$targetEndpoint)";
                    'ConsistencyLevel' = "$consistencyLevel"
                }
            }
        }

        #shared throttle cool-down: wait if this quota scope was throttled (by this or another call/runspace)
        $throttleScope = azAPICallGetThrottleScope -Uri $uri -Method $method -TargetEndpoint $targetEndpoint -TargetCluster $targetCluster
        if ($throttleState -and $throttleSettings.shareCooldown) {
            $notBeforeTicks = $throttleState[$throttleScope]
            if ($notBeforeTicks) {
                $coolDownMilliseconds = [Math]::Ceiling(([long]$notBeforeTicks - (azAPICallUtcNowTicks)) / [TimeSpan]::TicksPerMillisecond)
                if ($coolDownMilliseconds -gt 0) {
                    if ($throttleSettings.jitterMilliseconds -gt 0) {
                        $coolDownMilliseconds += Get-Random -Minimum 0 -Maximum ([int]$throttleSettings.jitterMilliseconds + 1)
                    }
                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - throttle cool-down '$throttleScope': waiting $([Math]::Round($coolDownMilliseconds / 1000, 1)) seconds"
                    Start-Sleep -Milliseconds ([int]$coolDownMilliseconds)
                }
            }
        }

        $startAPICall = Get-Date
        $rawException = $null
        $saTokenRefreshed = $false
        try {
            if ($body) {
                if ($AzApiCallConfiguration['htParameters'].codeRunPlatform -eq 'AzureAutomation') {
                    $azAPIRequest = Invoke-WebRequest -Uri $uri -Method $method -Body $body -Headers $Header -UseBasicParsing
                }
                else {
                    $azAPIRequest = Invoke-WebRequest -Uri $uri -Method $method -Body $body -Headers $Header
                }
            }
            else {
                if ($AzApiCallConfiguration['htParameters'].codeRunPlatform -eq 'AzureAutomation') {
                    $azAPIRequest = Invoke-WebRequest -Uri $uri -Method $method -Headers $Header -UseBasicParsing
                }
                else {
                    $azAPIRequest = Invoke-WebRequest -Uri $uri -Method $method -Headers $Header
                }
            }
            $actualStatusCode = $azAPIRequest.StatusCode
            $actualStatusCodePhrase = 'OK'
        }
        catch {
            $rawException = $_
            if ($rawException.tostring() -eq 'No such host is known.' -or $rawException.tostring() -eq 'Connection timed out') {
                $tryCounterConnectionRelatedError++
                $connectionRelatedError = $true
                $connectionRelatedErrorPhrase = $rawException
            }
            else {
                if (-not [string]::IsNullOrWhiteSpace($rawException.Exception.Response.StatusCode)) {
                    if ([int32]($rawException.Exception.Response.StatusCode.Value__)) {
                        $actualStatusCode = $rawException.Exception.Response.StatusCode.Value__
                    }
                    else {
                        $actualStatusCode = 'n/a'
                    }
                    $actualStatusCodePhrase = $rawException.Exception.Response.StatusCode
                    #wait requested by the server (Retry-After and service-specific headers); used by the error handler
                    $retryAfterSeconds = azAPICallGetRetryAfterSeconds -Headers $rawException.Exception.Response.Headers
                }
                else {
                    $actualStatusCodePhrase = 'n/a'
                }

                try {
                    $catchResultPlain = $rawException.ErrorDetails.Message
                    if ($catchResultPlain) {
                        $catchResult = $catchResultPlain | ConvertFrom-Json -ErrorAction Stop
                    }
                }
                catch {
                    $catchResult = $catchResultPlain
                    $tryCounterUnexpectedError++
                    if ($targetEndpoint -eq 'Storage' -and $catchResult -like '*InvalidAuthenticationInfoServer*The token is expired.') {
                        $retryState.TokenRefresh++
                        if ($retryState.TokenRefresh -gt $throttleSettings.maxTokenRefresh) {
                            Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - token refresh budget exhausted ($($throttleSettings.maxTokenRefresh) refreshes, $targetEndpoint) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                            if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                                break
                            }
                            else {
                                throw 'Error - check the last console output for details'
                            }
                        }
                        Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - try #$tryCounter; returned: (StatusCode: '$($actualStatusCode)' ($($actualStatusCodePhrase))) '$($catchResult.error.code)' | '$($catchResult.error.message)' - requesting new bearer token ($targetEndpoint)"
                        createBearerToken -targetEndPoint $targetEndpoint -AzAPICallConfiguration $AzAPICallConfiguration
                        Start-Sleep -Seconds 2
                        $saTokenRefreshed = $true
                        $notTryCounter = $true
                    }
                    elseif ($targetEndpoint -eq 'Storage' -and ($catchResult -like '*AuthorizationFailure*' -or $catchResult -like '*AuthorizationPermissionDenied*' -or $catchResult -like '*AuthorizationPermissionMismatch*' -or $catchResult -like '*name or service not known*')) {
                        if ($catchResult -like '*AuthorizationPermissionDenied*' -or $catchResult -like '*AuthorizationPermissionMismatch*') {
                            if ($catchResult -like '*AuthorizationPermissionDenied*') {
                                Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $catchResult -> returning string 'AuthorizationPermissionDenied'"
                            }
                            if ($catchResult -like '*AuthorizationPermissionMismatch*') {
                                Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $catchResult -> returning string 'AuthorizationPermissionMismatch' - this error might occur due to only recently applied RBAC permissions"
                            }

                            if ($saResourceGroupName) {
                                Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - Contribution request: please verify if the Storage Account's ResourceGroup '$($saResourceGroupName)' is a managed Resource Group, if yes please check if the Resource Group Name is listed here: https://github.com/JulianHayward/AzSchnitzels/blob/main/info/managedResourceGroups.txt"
                            }

                            if ($catchResult -like '*AuthorizationPermissionDenied*') {
                                return 'AuthorizationPermissionDenied'
                            }
                            if ($catchResult -like '*AuthorizationPermissionMismatch*') {
                                return 'AuthorizationPermissionMismatch'
                            }
                        }

                        if ($catchResult -like '*AuthorizationFailure*') {
                            Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $catchResult -> returning string 'AuthorizationFailure'"
                            return 'AuthorizationFailure'
                        }
                        if ($catchResult -like '*name or service not known*') {
                            Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $catchResult -> returning string 'ResourceUnavailable'"
                            return 'ResourceUnavailable'
                        }
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterUnexpectedError) $($rawException)"
                        $unexpectedError = $true
                    }
                }
            }

        }
        $endAPICall = Get-Date
        $durationAPICall = New-TimeSpan -Start $startAPICall -End $endAPICall

        if (-not $notTryCounter) {
            $tryCounter++
        }
        $notTryCounter = $false

        #API Call Tracking
        $tstmp = (Get-Date -Format 'yyyyMMddHHmmssms')
        $null = $AzApiCallConfiguration['arrayAPICallTracking'].Add([PSCustomObject]@{
                CurrentTask                          = $currentTask
                TargetEndpoint                       = $targetEndpoint
                Uri                                  = $uri
                Method                               = $method
                TryCounter                           = $tryCounter
                TryCounterUnexpectedError            = $tryCounterUnexpectedError
                TryCounterConnectionRelatedError     = $tryCounterConnectionRelatedError
                RetryAuthorizationFailedCounter      = $(if ($retryState.AuthorizationFailed) { $retryState.AuthorizationFailed } else { $null })
                RestartDueToDuplicateNextlinkCounter = $restartDueToDuplicateNextlinkCounter
                TimeStamp                            = $tstmp
                Duration                             = $durationAPICall.TotalSeconds
                StatusCode                           = $actualStatusCode
                StatusCodePhrase                     = $actualStatusCodePhrase
                RawException                         = $rawException
            })

        if ($saTokenRefreshed) {
            $saTokenRefreshed = $false
        }
        else {
            $message = "try#$($tryCounter) processing: $($currenttask) uri: '$($uri)'"

            if ($body) {
                $message += " body: '$($body | Out-String)'"
            }

            debugAzAPICall -debugMessage $message
            if ($unexpectedError -eq $false -and $connectionRelatedError -eq $false) {
                debugAzAPICall -debugMessage 'unexpectedError: false'
                if ($actualStatusCode -notin 200..204) {
                    #if the token has exired it would only return statuscode 401 (ExpiredAuthenticationToken) and not the actual statuscode
                    if ($listenOn -eq 'StatusCode' -and ($actualStatusCode -ne 401 -and $catchResult.error.code -ne 'ExpiredAuthenticationToken')) {
                        return [int32]$actualStatusCode
                    }
                    else {
                        debugAzAPICall -debugMessage "apiStatusCode: '$($actualStatusCode)' ($($actualStatusCodePhrase))"
                        if ($skipOnErrorCode -and $actualStatusCode -in $skipOnErrorCode) {
                            debugAzAPICall -debugMessage "skipOnErrorCode: '$($skipOnErrorCode-join ', ')' == apiStatusCode: '$($actualStatusCode)' -> skip"
                            break
                        }

                        $function:AzAPICallErrorHandler = $AzAPICallConfiguration['AzAPICallRuleSet'].AzAPICallErrorHandler
                        $AzAPICallErrorHandlerResponse = AzAPICallErrorHandler #-AzAPICallConfiguration $AzAPICallConfiguration -uri $uri -catchResult $catchResult -currentTask $currentTask -tryCounter $tryCounter -retryAuthorizationFailed $retryAuthorizationFailed

                        if ($AzAPICallErrorHandlerResponse.action -eq 'refreshToken') {
                            $retryState.TokenRefresh++
                            $tokenRefreshLimit = $throttleSettings.maxTokenRefresh
                            if ($AzAPICallErrorHandlerResponse.tokenRefreshLimit) {
                                $tokenRefreshLimit = $AzAPICallErrorHandlerResponse.tokenRefreshLimit
                            }
                            if ($retryState.TokenRefresh -gt $tokenRefreshLimit) {
                                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - token refresh budget exhausted ($tokenRefreshLimit refreshes, $targetEndpoint) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                                if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                                    break
                                }
                                else {
                                    throw 'Error - check the last console output for details'
                                }
                            }
                            if ($AzAPICallErrorHandlerResponse.retryAfterSeconds -gt 0) {
                                Start-Sleep -Milliseconds ([int]([double]$AzAPICallErrorHandlerResponse.retryAfterSeconds * 1000))
                            }
                            if ($targetEndpoint -eq 'Kusto') {
                                createBearerToken -targetEndPoint 'Kusto' -TargetCluster $targetCluster -AzAPICallConfiguration $AzAPICallConfiguration
                            }
                            elseif ($targetEndpoint -like 'ARM*') {
                                createBearerToken -targetEndPoint 'ARM' -AzAPICallConfiguration $AzAPICallConfiguration
                            }
                            else {
                                createBearerToken -targetEndPoint $targetEndpoint -AzAPICallConfiguration $AzAPICallConfiguration
                            }
                        }
                        elseif ($AzAPICallErrorHandlerResponse.action -eq 'retry' -or $AzAPICallErrorHandlerResponse.action -eq 'break' -or $AzAPICallErrorHandlerResponse.action -eq 'return' -or $AzAPICallErrorHandlerResponse.action -eq 'returnCollection') {
                            if ($AzAPICallErrorHandlerResponse.action -eq 'retry') {
                                debugAzAPICall -debugMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - retry"
                                #the error handler returns the delay instead of sleeping itself
                                if ($AzAPICallErrorHandlerResponse.retryAfterSeconds -gt 0) {
                                    $retryWaitSeconds = [double]$AzAPICallErrorHandlerResponse.retryAfterSeconds
                                    if ($retryWaitSeconds -gt $throttleSettings.maxWaitSeconds) {
                                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - requested wait $retryWaitSeconds seconds capped at maxWaitSeconds $($throttleSettings.maxWaitSeconds)"
                                        $retryWaitSeconds = $throttleSettings.maxWaitSeconds
                                    }
                                    if ($AzAPICallErrorHandlerResponse.throttled) {
                                        #throttle budget: consecutive throttled retries (0 = unlimited) and cumulative throttle wait per call
                                        $retryState.Throttle++
                                        $retryState.ThrottleWaitSeconds += $retryWaitSeconds
                                        $throttleBudgetExhausted = $null
                                        if ($throttleSettings.maxThrottleRetries -gt 0 -and $retryState.Throttle -gt $throttleSettings.maxThrottleRetries) {
                                            $throttleBudgetExhausted = "maxThrottleRetries $($throttleSettings.maxThrottleRetries) reached"
                                        }
                                        elseif ($throttleSettings.maxThrottleWaitSeconds -gt 0 -and $retryState.ThrottleWaitSeconds -gt $throttleSettings.maxThrottleWaitSeconds) {
                                            $throttleBudgetExhausted = "cumulative throttle wait would exceed maxThrottleWaitSeconds $($throttleSettings.maxThrottleWaitSeconds)"
                                        }
                                        if ($throttleBudgetExhausted) {
                                            Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - throttle budget exhausted ($throttleBudgetExhausted; throttled retries: $($retryState.Throttle - 1); waited: $($retryState.ThrottleWaitSeconds - $retryWaitSeconds) seconds) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                                            if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                                                break
                                            }
                                            else {
                                                throw 'Error - check the last console output for details'
                                            }
                                        }
                                    }
                                    if ($AzAPICallErrorHandlerResponse.throttled -and $throttleState -and $throttleSettings.shareCooldown) {
                                        #publish the cool-down for this quota scope (keep the later one); the gate before the next attempt waits
                                        $notBeforeTicks = (azAPICallUtcNowTicks) + [long]($retryWaitSeconds * [TimeSpan]::TicksPerSecond)
                                        [System.Threading.Monitor]::Enter($throttleState.SyncRoot)
                                        try {
                                            if (-not ([long]$throttleState[$throttleScope] -ge $notBeforeTicks)) {
                                                $throttleState[$throttleScope] = $notBeforeTicks
                                            }
                                        }
                                        finally {
                                            [System.Threading.Monitor]::Exit($throttleState.SyncRoot)
                                        }
                                    }
                                    else {
                                        Start-Sleep -Milliseconds ([int]($retryWaitSeconds * 1000))
                                    }
                                }
                            }
                            if ($AzAPICallErrorHandlerResponse.action -eq 'break') {
                                break
                            }
                            if ($AzAPICallErrorHandlerResponse.action -eq 'return') {
                                return $AzAPICallErrorHandlerResponse.returnVar
                            }
                            if ($AzAPICallErrorHandlerResponse.action -eq 'returnCollection') {
                                return $apiCallResultsCollection
                            }
                        }
                        else {
                            Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] `$AzAPICallErrorHandlerResponse.action unexpected (`$AzAPICallErrorHandlerResponse.action = '$($AzAPICallErrorHandlerResponse.action)') - breaking" -logMessageForegroundColor 'darkred'
                            break
                        }

                    }
                }
                else {
                    debugAzAPICall -debugMessage "apiStatusCode: '$actualStatusCode' ($($actualStatusCodePhrase))"
                    #a successful response resets the consecutive budgets (the AuthorizationFailed budget is kept per invocation)
                    $retryState.TokenRefresh = 0
                    $retryState.Throttle = 0

                    if ($targetEndPoint -eq 'Storage') {
                        try {
                            $azAPIRequestConvertedFromJson = ($azAPIRequest.Content | ConvertFrom-Json)
                        }
                        catch {
                            $azAPIRequestConvertedFromJson = ($azAPIRequest.Content)
                            try {
                                $storageResponseXML = [xml]($azAPIRequestConvertedFromJson -replace '^.*?<', '<')
                            }
                            catch {
                                debugAzAPICall -debugMessage "non JSON object; return as is ($((($azAPIRequestConvertedFromJson).gettype()).Name))"
                            }
                        }
                    }
                    else {
                        try {
                            $azAPIRequestConvertedFromJson = ($azAPIRequest.Content | ConvertFrom-Json)
                        }
                        catch {
                            if ($_.Exception.Message -like '*different casing*') {
                                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Command 'ConvertFrom-Json' failed: $($_.Exception.Message)" -logMessageForegroundColor 'darkred'
                                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Trying command 'ConvertFrom-Json -AsHashtable'" -logMessageForegroundColor 'darkred'
                                try {
                                    $azAPIRequestConvertedFromJsonAsHashTable = ($azAPIRequest.Content | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Command 'ConvertFrom-Json -AsHashtable' succeeded. Please file an issue at the AzGovViz GitHub repository (aka.ms/AzGovViz) and provide a dump (scrub subscription Id and company identifyable names) of the resource (portal JSOn view) - Thank you!" -logMessageForegroundColor 'darkred'
                                    #$azAPIRequestConvertedFromJsonAsHashTable | ConvertTo-Json -Depth 99
                                    if ($currentTask -like 'Getting Resource Properties*') {
                                        return 'convertfromJSONError'
                                    }
                                    throw 'throwing - Command ConvertFrom-Json failed (*different casing*)'
                                }
                                catch {
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Command 'ConvertFrom-Json -AsHashtable' failed" -logMessageForegroundColor 'darkred'
                                    #$_
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Command 'ConvertFrom-Json -AsHashtable' failed. Please file an issue at the AzGovViz GitHub repository (aka.ms/AzGovViz) and provide a dump (scrub subscription Id and company identifyable names) of the resource (portal JSOn view) - Thank you!" -logMessageForegroundColor 'darkred'
                                    #$azAPIRequest.Content
                                    if ($currentTask -like 'Getting Resource Properties*') {
                                        return 'convertfromJSONError'
                                    }
                                    throw 'throwing - Command ConvertFrom-Json -AsHashtable failed (*different casing*)'
                                }
                            }
                            else {
                                # Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Command 'ConvertFrom-Json' failed (not *different casing*). Please file an issue at the AzGovViz GitHub repository (aka.ms/AzGovViz) and provide a dump (scrub subscription Id and company identifyable names) of the resource (portal JSOn view) - Thank you!" -logMessageForegroundColor 'darkred'
                                # Write-Host $_.Exception.Message
                                # Write-Host $_

                                #Throw 'throwing - Command ConvertFrom-Json failed (not *different casing*)'
                                $contentTypeName = 'unknown'
                                if ($azAPIRequest.Content.GetType()) {
                                    $contentTypeName = "$($azAPIRequest.Content.GetType().Name) ($($azAPIRequest.Content.GetType().BaseType))"
                                }
                                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] '$currentTask' uri='$uri' Returning response content (`$azAPIRequest.Content) as is [$contentTypeName]" -logMessageForegroundColor 'DarkGray'
                                return $azAPIRequest.Content
                            }
                        }
                    }

                    if ($listenOn -eq 'Headers') {
                        debugAzAPICall -debugMessage "listenOn=Headers ($((($azAPIRequest.Headers)).count))"
                        $null = $apiCallResultsCollection.Add($azAPIRequest.Headers)
                    }
                    elseif ($listenOn -eq 'Content') {
                        debugAzAPICall -debugMessage "listenOn=Content ($((($azAPIRequestConvertedFromJson)).count))"
                        if ($uri -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/*") {
                            $null = $apiCallResultsCollection.AddRange($azAPIRequestConvertedFromJson.data)
                        }
                        else {
                            $null = $apiCallResultsCollection.Add($azAPIRequestConvertedFromJson)
                        }
                    }
                    elseif ($listenOn -eq 'StatusCode') {
                        debugAzAPICall -debugMessage "listenOn=StatusCode ($actualStatusCode)"
                        #$null = $apiCallResultsCollection.Add($actualStatusCode)
                        return [int32]$actualStatusCode
                    }
                    elseif ($listenOn -eq 'ContentProperties') {
                        debugAzAPICall -debugMessage "listenOn=ContentProperties ($(($azAPIRequestConvertedFromJson.properties.rows).count))"
                        if (($azAPIRequestConvertedFromJson.properties.rows).Count -gt 0) {
                            $null = $apiCallResultsCollection.Add($azAPIRequestConvertedFromJson)
                        }
                    }
                    elseif ($listenOn -eq 'Raw') {
                        debugAzAPICall -debugMessage "listenOn=Raw ($(($azAPIRequest).count))"
                        $null = $apiCallResultsCollection.Add($azAPIRequest)
                    }
                    else {
                        if (($azAPIRequestConvertedFromJson).value) {
                            debugAzAPICall -debugMessage "listenOn=Default(Value) value exists ($((($azAPIRequestConvertedFromJson).value).count))"
                            foreach ($entry in $azAPIRequestConvertedFromJson.value) {
                                $null = $apiCallResultsCollection.Add($entry)
                            }
                        }
                        else {
                            debugAzAPICall -debugMessage 'listenOn=Default(Value) value not exists; return empty array'
                        }
                    }

                    $isMore = $false
                    if (-not $noPaging) {
                        if (-not [string]::IsNullOrWhiteSpace($azAPIRequestConvertedFromJson.nextLink)) {
                            $isMore = $true
                            if ($uri -eq $azAPIRequestConvertedFromJson.nextLink) {
                                if ($restartDueToDuplicateNextlinkCounter -gt 3) {
                                    Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask restartDueToDuplicateNextlinkCounter: #$($restartDueToDuplicateNextlinkCounter) - Please report this error/exit"
                                    throw 'Error - check the last console output for details'
                                }
                                else {
                                    $restartDueToDuplicateNextlinkCounter++
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri is equal to nextLinkUri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri: $uri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: nextLinkUri: $($azAPIRequestConvertedFromJson.nextLink)"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: re-starting (#$($restartDueToDuplicateNextlinkCounter)) '$currentTask'"
                                    $apiCallResultsCollection = [System.Collections.ArrayList]@()
                                    $uri = $initialUri
                                    Start-Sleep -Seconds 10
                                }
                            }
                            else {
                                $uri = $azAPIRequestConvertedFromJson.nextLink
                                $notTryCounter = $true
                                if ($uri -match ':443') {
                                    $uri = $uri.replace(':443', '')
                                }
                            }
                            debugAzAPICall -debugMessage "nextLink: $Uri"
                        }
                        elseif ($azAPIRequestConvertedFromJson.'$skipToken' -and $uri -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/*") {
                            $isMore = $true
                            if ($body) {
                                $bodyHt = $body | ConvertFrom-Json -AsHashtable
                                if ($bodyHt.options) {
                                    if ($bodyHt.options.'$skiptoken') {
                                        if ($bodyHt.options.'$skiptoken' -eq $azAPIRequestConvertedFromJson.'$skipToken') {
                                            if ($restartDueToDuplicateNextlinkCounter -gt 3) {
                                                Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask restartDueToDuplicateSkipTokenCounter: #$($restartDueToDuplicateNextlinkCounter) - Please report this error/exit"
                                                throw 'Error - check the last console output for details'
                                            }
                                            else {
                                                $restartDueToDuplicateNextlinkCounter++
                                                debugAzAPICall -debugMessage "skipTokenLog: `$skipToken: $($azAPIRequestConvertedFromJson.'$skipToken') is equal to previous skipToken"
                                                debugAzAPICall -debugMessage 'skipTokenLog: re-starting'
                                                $apiCallResultsCollection = [System.Collections.ArrayList]@()
                                                $bodyht.options.remove('$skiptoken')
                                                debugAzAPICall -debugMessage "`$body: $($bodyHt | ConvertTo-Json -Depth 99 | Out-String)"
                                            }
                                        }
                                        else {
                                            $bodyHt.options.'$skiptoken' = $azAPIRequestConvertedFromJson.'$skipToken'
                                        }
                                    }
                                    else {
                                        $bodyHt.options.'$skiptoken' = $azAPIRequestConvertedFromJson.'$skipToken'
                                    }
                                }
                                else {
                                    $bodyHt.options = @{}
                                    $bodyHt.options.'$skiptoken' = $azAPIRequestConvertedFromJson.'$skipToken'
                                }
                                debugAzAPICall -debugMessage "`$body: $($bodyHt | ConvertTo-Json -Depth 99 | Out-String)"
                                $body = $bodyHt | ConvertTo-Json -Depth 99
                            }

                            $notTryCounter = $true
                            debugAzAPICall -debugMessage "`$skipToken: $($azAPIRequestConvertedFromJson.'$skipToken')"
                        }
                        elseif (-not [string]::IsNullOrWhiteSpace($azAPIRequestConvertedFromJson.'@oData.nextLink')) {
                            $isMore = $true
                            if ($uri -eq $azAPIRequestConvertedFromJson.'@odata.nextLink') {
                                if ($restartDueToDuplicateNextlinkCounter -gt 3) {
                                    Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask restartDueToDuplicate@odataNextlinkCounter: #$($restartDueToDuplicateNextlinkCounter) - Please report this error/exit"
                                    throw 'Error - check the last console output for details'
                                }
                                else {
                                    $restartDueToDuplicateNextlinkCounter++
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri is equal to @odata.nextLinkUri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri: $uri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: @odata.nextLinkUri: $($azAPIRequestConvertedFromJson.'@odata.nextLink')"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: re-starting (#$($restartDueToDuplicateNextlinkCounter)) '$currentTask'"
                                    $apiCallResultsCollection = [System.Collections.ArrayList]@()
                                    $uri = $initialUri
                                    Start-Sleep -Seconds 10
                                }
                            }
                            else {
                                $uri = $azAPIRequestConvertedFromJson.'@odata.nextLink'
                                $notTryCounter = $true
                            }
                            debugAzAPICall -debugMessage "@oData.nextLink: $Uri"
                        }
                        elseif ($azAPIRequestConvertedFromJson.properties.nextLink) {
                            $isMore = $true
                            if ($uri -eq $azAPIRequestConvertedFromJson.properties.nextLink) {
                                if ($restartDueToDuplicateNextlinkCounter -gt 3) {
                                    Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask restartDueToDuplicateNextlinkCounter: #$($restartDueToDuplicateNextlinkCounter) - Please report this error/exit"
                                    throw 'Error - check the last console output for details'
                                }
                                else {
                                    $restartDueToDuplicateNextlinkCounter++
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri is equal to nextLinkUri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri: $uri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: nextLinkUri: $($azAPIRequestConvertedFromJson.properties.nextLink)"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: re-starting (#$($restartDueToDuplicateNextlinkCounter)) '$currentTask'"
                                    $apiCallResultsCollection = [System.Collections.ArrayList]@()
                                    $uri = $initialUri
                                    Start-Sleep -Seconds 10
                                }
                            }
                            else {
                                $uri = $azAPIRequestConvertedFromJson.properties.nextLink
                                $notTryCounter = $true
                            }
                            debugAzAPICall -debugMessage "nextLink: $Uri"
                        }
                        elseif ($storageResponseXML.EnumerationResults.NextMarker) {
                            debugAzAPICall -debugMessage "NextMarker found: $($storageResponseXML.EnumerationResults.NextMarker)"
                        }
                        else {
                            debugAzAPICall -debugMessage 'NextLink/skipToken/NextMarker: none'
                        }
                    }
                }
            }
            else {


                if ($connectionRelatedError) {
                    debugAzAPICall -debugMessage 'connectionRelatedError: true'
                    $maxtryCounterConnectionRelatedError = 6
                    if ($tryCounterConnectionRelatedError -lt ($maxtryCounterConnectionRelatedError + 1)) {
                        $sleepSecConnectionRelatedError = @(1, 1, 2, 4, 8, 16, 32, 64, 128)[$tryCounterConnectionRelatedError]
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterConnectionRelatedError) 'connectionRelatedError' occurred '$connectionRelatedErrorPhrase' (trying $maxtryCounterConnectionRelatedError times); sleep $sleepSecConnectionRelatedError seconds"
                        #Logging -preventWriteOutput $true -logMessage $catchResult
                        Start-Sleep -Seconds $sleepSecConnectionRelatedError
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterConnectionRelatedError) 'connectionRelatedError' occurred '$connectionRelatedErrorPhrase' (tried $($tryCounterConnectionRelatedError - 1) times) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                        if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                            break
                        }
                        else {
                            throw 'Error - check the last console output for details'
                        }
                    }
                }

                if ($unexpectedError) {
                    debugAzAPICall -debugMessage 'unexpectedError: true'
                    $maxtryUnexpectedError = 6
                    if ($tryCounterUnexpectedError -lt ($maxtryUnexpectedError + 1)) {
                        $sleepSecUnexpectedError = @(1, 1, 2, 4, 8, 16, 32, 64, 128)[$tryCounterUnexpectedError]
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterUnexpectedError) 'unexpectedError' occurred (trying $maxtryUnexpectedError times); sleep $sleepSecUnexpectedError seconds"
                        Logging -preventWriteOutput $true -logMessage $catchResult
                        Start-Sleep -Seconds $sleepSecUnexpectedError
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterUnexpectedError) 'unexpectedError' occurred (tried $($tryCounterUnexpectedError - 1) times) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                        if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                            break
                        }
                        else {
                            throw 'Error - check the last console output for details'
                        }
                    }
                }
            }
        }
    }
    until(
        ($actualStatusCode -in 200..204 -and -not $isMore ) -or
        ($Method -eq 'HEAD' -and $actualStatusCode -eq 404)
    )
    azAPICallUnroll -collection $apiCallResultsCollection
}