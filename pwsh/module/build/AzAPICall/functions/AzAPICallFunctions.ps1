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
    PS C:\> $aadgroups = AzAPICall -uri "https://graph.microsoft.com/v1.0/groups?`$top=999&`$filter=(mailEnabled eq false and securityEnabled eq true)&`$select=id,createdDateTime,displayName,description&`$orderby=displayName asc" -method "GET" -currentTask "Microsoft Graph API: Get - Groups" -listenOn "Value" -consistencyLevel "eventual" -noPaging

    .NOTES
    General notes
    #>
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
        $saResourceGroupName,

        #internal (AzAPICallBatch): filled with how the call ended (Outcome, StatusCode, Tries, Pages, ErrorBody, Reason)
        [Parameter(DontShow)]
        [hashtable]
        $internalCallInfo
    )

    #internal helper functions: defined in the module; in a runspace that only has the AzAPICall function text
    #(getAzAPICallFunctions) they are defined here, in this call's scope, from the configuration
    if (-not (Test-Path -LiteralPath 'function:azAPICallUnroll') -and $AzAPICallConfiguration['AzAPICallInternalFunctions']) {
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



    #Set defaults
    #Invoke-WebRequest accepts 'PUT ' as PUT; the comparisons of the method below do not
    $method = $method.Trim()
    if (-not $method) { $method = 'GET' }
    #a read: GET, HEAD, an envelope of AzAPICallBatch, or a POST that only reads; everything else is treated as a write
    function testIsRead {
        return ($method -in @('GET', 'HEAD') -or ($method -eq 'POST' -and ($internalCallInfo.ReadOnlyEnvelope -eq $true -or (azAPICallGetReadOnlyPostKind -uri $uri -AzAPICallConfiguration $AzAPICallConfiguration))))
    }
    #a request body can be large (up to megabytes for an ingestion or an envelope), and the body of a write can hold secrets (a
    #password, a key): log lines carry the first characters and the length of a read's body, and only the length of a write's
    #body; with debug enabled (DebugAzAPICall) the whole body is logged
    function describeBody {
        param ([string]$text)
        if (-not (testIsRead)) { return "($($text.Length) characters)" }
        if ($text.Length -gt 200) { return "$($text.Substring(0, 200))... ($($text.Length) characters)" }
        return $text
    }
    if (-not $currentTask) {
        $currentTask = $method + ' ' + $uri
        if ($body -and (testIsRead)) {
            $currentTask += ' ' + (describeBody -text $body)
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
    #request settings (created by initAzAPICall; defaults apply for configurations without them): timeoutSeconds 0 = no timeout
    $requestSettings = @{
        timeoutSeconds = 0
    }
    if ($AzAPICallConfiguration['requestSettings']) {
        foreach ($requestSettingKey in @($AzAPICallConfiguration['requestSettings'].Keys)) {
            $requestSettings[$requestSettingKey] = $AzAPICallConfiguration['requestSettings'][$requestSettingKey]
        }
    }
    #whole seconds, rounded up (0 would mean no timeout); 2147483 is the longest timeout .NET accepts
    $timeoutSeconds = 0
    if (-not [string]::IsNullOrWhiteSpace($requestSettings.timeoutSeconds)) {
        $timeoutValue = 0.0
        if ($requestSettings.timeoutSeconds -is [bool] -or -not [double]::TryParse("$($requestSettings.timeoutSeconds)", [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$timeoutValue) -or -not ($timeoutValue -le 2147483)) {
            throw "Error - requestSettings.timeoutSeconds must be a number of seconds up to 2147483 (0: no timeout), not '$($requestSettings.timeoutSeconds)'"
        }
        if ($timeoutValue -gt 0) { $timeoutSeconds = [int][Math]::Ceiling($timeoutValue) }
    }
    #shared cool-downs (quota scope -> UTC ticks); $null for configurations created before 2.0.0
    $throttleState = $AzAPICallConfiguration['throttleState']
    #retry budgets for this invocation; a hashtable so the error handler (child scope) can update it
    $retryState = @{
        AuthorizationFailed = 0     #AuthorizationFailed retries; limit $retryAuthorizationFailed; kept across pages
        TokenRefresh        = 0     #consecutive token refreshes; reset on success
        Throttle            = 0     #consecutive throttled retries; reset on success
        ThrottleWaitSeconds = 0.0   #throttle wait since the last success; reset on success (so each page of a list has the full budget)
    }
    $apiCallResultsCollection = [System.Collections.ArrayList]@()
    $initialUri = $uri
    #internal (AzAPICallBatch): how this call ended; Outcome Success, Returned (a value returned instead of the
    #result), Skipped (skipOnErrorCode) or Failed (unhandled error under Continue/ContinueQuiet, or a budget ran out)
    if ($null -ne $internalCallInfo) {
        $internalCallInfo.Outcome = $null
        $internalCallInfo.StatusCode = $null
        $internalCallInfo.Tries = 0
        $internalCallInfo.Pages = 0
        $internalCallInfo.ErrorBody = $null
        $internalCallInfo.Reason = $null
    }
    function setCallInfo {
        param ([Parameter(Mandatory)][string]$outcome, [string]$reason)
        if ($null -ne $internalCallInfo) {
            $internalCallInfo.Outcome = $outcome
            if ($reason) { $internalCallInfo.Reason = $reason }
        }
    }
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
        $noHttpResponse = $false
        $storageExit = $null
        $rawException = $null
        $azAPIRequest = $null
        $actualStatusCode = $null
        $actualStatusCodePhrase = $null
        $storageResponseXML = $null
        $retryAfterSeconds = $null
        $targetCluster = $null

        #an invalid uri (for example an empty host) can never succeed: stop instead of retrying it as a response-less error
        $parsedUri = $null
        if ($uri -notlike 'https://*' -or -not [uri]::TryCreate($uri, [System.UriKind]::Absolute, [ref]$parsedUri)) {
            Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> check uri: '$uri' - EXIT"
            throw "Error - check uri: '$(azAPICallCleanText -text $uri)'"
        }
        #the default port written out (https://management.azure.com:443/...) is the same uri: removed from the host part, so the
        #error rules, the paging and the read-only checks, which compare uris as text, see it as written without the port
        $uri = $uri -replace '^(https://[^/?#:@]+):443(?=[/?#]|$)', '$1'

        $targetEndpoint = azAPICallGetTargetEndpoint -uri $uri -AzAPICallConfiguration $AzAPICallConfiguration

        if ($targetEndpoint -eq 'Kusto') {
            #scheme and host only (a query or fragment right after the host is not part of the cluster, the token audience)
            #(taken from the uri as written: the token store is case sensitive, [uri].Host would be lower case)
            $targetCluster = [regex]::Match($uri, '^https://[^/?#]+').Value
            if (-not $AzAPICallConfiguration['htBearerAccessToken'].($targetCluster)) {
                $null = createBearerToken -targetEndPoint $targetEndpoint -TargetCluster $targetCluster -AzAPICallConfiguration $AzAPICallConfiguration
            }
        }
        else {
            if ($targetEndPoint -like 'ARM*' -and $targetEndPoint -ne 'ARM') {
                if (-not $AzAPICallConfiguration['htBearerAccessToken'].ARM) {
                    $null = createBearerToken -targetEndPoint 'ARM' -AzAPICallConfiguration $AzAPICallConfiguration
                }
            }
            else {
                if (-not $AzAPICallConfiguration['htBearerAccessToken'].($targetEndpoint)) {
                    $null = createBearerToken -targetEndPoint $targetEndpoint -AzAPICallConfiguration $AzAPICallConfiguration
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
                #added to the header above, which already carries the right token (regional ARM and Kusto store theirs elsewhere)
                $Header['ConsistencyLevel'] = "$consistencyLevel"
            }
        }

        #shared throttle cool-down: wait if this quota scope was throttled (by this or another call/runspace)
        $throttleScope = azAPICallGetThrottleScope -Uri $uri -Method $method -TargetEndpoint $targetEndpoint -TargetCluster $targetCluster
        if ($throttleState -and $throttleSettings.shareCooldown) {
            $coolDownMilliseconds = azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope $throttleScope
            if ($coolDownMilliseconds -gt 0) {
                if ($throttleSettings.jitterMilliseconds -gt 0) {
                    $coolDownMilliseconds += Get-Random -Minimum 0 -Maximum ([int]$throttleSettings.jitterMilliseconds + 1)
                }
                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - throttle cool-down '$throttleScope': waiting $([Math]::Round($coolDownMilliseconds / 1000, 1)) seconds"
                Start-Sleep -Milliseconds ([int]$coolDownMilliseconds)
            }
        }

        $startAPICall = Get-Date
        $rawException = $null
        $saTokenRefreshed = $false
        #Debug: with -Debug (or DebugPreference 'Continue'), Invoke-WebRequest would print the request, including the bearer token
        $requestParameters = @{ Uri = $uri; Method = $method; Headers = $Header; Debug = $false }
        if ($body) { $requestParameters.Body = $body }
        if ($AzApiCallConfiguration['htParameters'].codeRunPlatform -eq 'AzureAutomation') { $requestParameters.UseBasicParsing = $true }
        if ($timeoutSeconds -gt 0) {
            #TimeoutSec ends a request whose answer does not start (until the response headers); OperationTimeoutSeconds
            #(PowerShell 7.4 and later) ends one whose answer stalls on the way. Both are needed.
            $requestParameters.TimeoutSec = $timeoutSeconds
            if ($PSVersionTable.PSVersion -ge [version]'7.4') { $requestParameters.OperationTimeoutSeconds = $timeoutSeconds }
        }
        $requestIsRead = testIsRead
        #a redirect is followed for reads only
        if (-not $requestIsRead) { $requestParameters.MaximumRedirection = 0 }
        try {
            $azAPIRequest = Invoke-WebRequest @requestParameters
            $actualStatusCode = $azAPIRequest.StatusCode
            $actualStatusCodePhrase = 'OK'
        }
        catch {
            $rawException = $_
            #the exception keeps the request it was thrown for, including the bearer token: remove the token at once (the exception
            #stays in $Error and is kept in the API call tracking, which callers export, for example with ConvertTo-Json)
            #only an HttpResponseException has a Response (Set-StrictMode would stop at the property of another exception)
            $requestMessages = @($rawException.TargetObject)
            if ($rawException.Exception -is [Microsoft.PowerShell.Commands.HttpResponseException] -and $rawException.Exception.Response) { $requestMessages += $rawException.Exception.Response.RequestMessage }
            foreach ($requestMessage in $requestMessages) {
                if ($requestMessage -is [System.Net.Http.HttpRequestMessage]) {
                    $null = $requestMessage.Headers.Remove('Authorization')
                }
            }
            if ($rawException.tostring() -eq 'No such host is known.' -or $rawException.tostring() -eq 'Connection timed out') {
                $tryCounterConnectionRelatedError++
                $connectionRelatedError = $true
                $connectionRelatedErrorPhrase = $rawException
                $noHttpResponse = $true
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
                    $noHttpResponse = $true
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
                    #PowerShell 7.4 and later keep the XML tags of the error body, earlier versions remove them: match the texts only
                    if ($targetEndpoint -eq 'Storage' -and $catchResult -like '*InvalidAuthenticationInfo*' -and $catchResult -like '*The token is expired*') {
                        $retryState.TokenRefresh++
                        if ($retryState.TokenRefresh -gt $throttleSettings.maxTokenRefresh) {
                            Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - token refresh budget exhausted ($($throttleSettings.maxTokenRefresh) refreshes, $targetEndpoint) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                            #ends the call after this attempt is tracked (below)
                            $storageExit = 'TokenRefreshBudgetExhausted'
                        }
                        else {
                            Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - try #$tryCounter; returned: (StatusCode: '$($actualStatusCode)' ($($actualStatusCodePhrase))) '$($catchResult.error.code)' | '$($catchResult.error.message)' - requesting new bearer token ($targetEndpoint)"
                            $null = createBearerToken -targetEndPoint $targetEndpoint -AzAPICallConfiguration $AzAPICallConfiguration
                            Start-Sleep -Seconds 2
                            $saTokenRefreshed = $true
                            $notTryCounter = $true
                        }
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

                            #returned after this attempt is tracked (below)
                            if ($catchResult -like '*AuthorizationPermissionDenied*') {
                                $storageExit = 'AuthorizationPermissionDenied'
                            }
                            elseif ($catchResult -like '*AuthorizationPermissionMismatch*') {
                                $storageExit = 'AuthorizationPermissionMismatch'
                            }
                        }
                        elseif ($catchResult -like '*AuthorizationFailure*') {
                            Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $catchResult -> returning string 'AuthorizationFailure'"
                            $storageExit = 'AuthorizationFailure'
                        }
                        elseif ($catchResult -like '*name or service not known*') {
                            Logging -preventWriteOutput $true -logMessage "  [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Forced DEBUG: $currentTask -> $catchResult -> returning string 'ResourceUnavailable'"
                            $storageExit = 'ResourceUnavailable'
                        }
                    }
                    elseif ($actualStatusCode -eq 429 -or $actualStatusCode -eq 529) {
                        #throttling whose body is not JSON (for example a gateway's text or HTML page): the error handler's
                        #throttle rule matches on the status alone, so it waits (Retry-After, shared cool-down) as for a JSON body
                        $tryCounterUnexpectedError--
                    }
                    elseif ($validateAccess -and $actualStatusCode -eq 403) {
                        #an access test denied with a body that is not JSON (for example a proxy's page): the error handler returns 'failed'
                        $tryCounterUnexpectedError--
                    }
                    elseif (-not $requestIsRead -and $actualStatusCode -in 300..399) {
                        #a write answered with a redirect (its body is usually a page, not JSON): ends the call below
                        $tryCounterUnexpectedError--
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterUnexpectedError) $($rawException)"
                        $unexpectedError = $true
                    }
                }
            }

        }
        #a write answered with any 2xx was accepted (for example 207): sent again, it would run twice
        $requestSucceeded = $actualStatusCode -in 200..204 -or (-not $requestIsRead -and $actualStatusCode -in 205..299)
        $endAPICall = Get-Date
        $durationAPICall = New-TimeSpan -Start $startAPICall -End $endAPICall

        #a successful response keeps its request too (returned as is with -listenOn Raw): remove the token there as well
        if ($azAPIRequest.BaseResponse.RequestMessage -is [System.Net.Http.HttpRequestMessage]) {
            $null = $azAPIRequest.BaseResponse.RequestMessage.Headers.Remove('Authorization')
        }

        if (-not $notTryCounter) {
            $tryCounter++
        }
        $notTryCounter = $false

        #API Call Tracking
        $tstmp = (Get-Date -Format 'yyyyMMddHHmmssfff')
        if ($null -ne $internalCallInfo) {
            #internal (AzAPICallBatch): last status, attempts and error body of this call
            $internalCallInfo.StatusCode = $actualStatusCode
            $internalCallInfo.Tries = $tryCounter
            $internalCallInfo.ErrorBody = $(if ($requestSucceeded) { $null } else { $catchResult })
        }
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

        #Storage answers that end the call (see the catch block above), now that the attempt is tracked
        if ($storageExit -eq 'TokenRefreshBudgetExhausted') {
            if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                setCallInfo -outcome 'Failed' -reason "token refresh budget exhausted ($($throttleSettings.maxTokenRefresh) refreshes, $targetEndpoint)"
                break
            }
            else {
                throw 'Error - check the last console output for details'
            }
        }
        elseif ($storageExit) {
            setCallInfo -outcome 'Returned'
            return $storageExit
        }

        #no HTTP response (the connection was closed or reset, the request timed out): the server may have executed the request.
        #A read is sent again by the paths below (the error rules, or the 'unexpectedError' path when the exception carries a
        #text). A write is sent again only if it provably never left (the name was not resolved, the connection or the TLS
        #session was not established); otherwise it ends here, as an unhandled error: sent again, it could run twice
        if ($noHttpResponse -and -not $requestIsRead) {
            #HttpRequestError exists on .NET 8 and later (PowerShell 7.4); without it nothing is known, and the write is not sent again
            #(the English text is what older .NET versions offer for a name that was not resolved)
            #the exception must be about this request: after a redirect, it is about the next one, and this one was received
            $failedRequest = $rawException.TargetObject
            $isThisRequest = $failedRequest -isnot [System.Net.Http.HttpRequestMessage] -or ("$($failedRequest.Method)" -eq $method -and $failedRequest.RequestUri -eq [uri]$uri)
            $neverSent = $isThisRequest -and ("$($rawException.Exception.HttpRequestError)" -in @('NameResolutionError', 'ConnectionError', 'SecureConnectionError', 'ProxyTunnelError') -or $rawException.ToString() -eq 'No such host is known.')
            if (-not $neverSent) {
                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$tryCounter; uri:`"$uri`"; no HTTP response ($rawException) - $method is not sent again: the request may have been executed; check before you repeat it - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                    setCallInfo -outcome 'Failed' -reason "no HTTP response; $method is not sent again, because the request may have been executed: $rawException"
                    break
                }
                else {
                    throw 'Error - check the last console output for details'
                }
            }
        }

        if ($saTokenRefreshed) {
            $saTokenRefreshed = $false
        }
        else {
            $message = "try#$($tryCounter) processing: $($currenttask) uri: '$($uri)'"

            if ($body) {
                $message += " body: '$(if ($doDebugAzAPICall) { $body | Out-String } else { describeBody -text $body })'"
            }

            debugAzAPICall -debugMessage $message
            if ($unexpectedError -eq $false -and $connectionRelatedError -eq $false) {
                debugAzAPICall -debugMessage 'unexpectedError: false'
                if (-not $requestSucceeded) {
                    #if the token has exired it would only return statuscode 401 (ExpiredAuthenticationToken) and not the actual statuscode
                    #an exception without an HTTP response has no status to return: it goes to the error rules (retried, then per unhandledErrorAction)
                    if ($listenOn -eq 'StatusCode' -and $actualStatusCode -is [int] -and ($actualStatusCode -ne 401 -and $catchResult.error.code -ne 'ExpiredAuthenticationToken')) {
                        setCallInfo -outcome 'Success'
                        return [int32]$actualStatusCode
                    }
                    else {
                        debugAzAPICall -debugMessage "apiStatusCode: '$($actualStatusCode)' ($($actualStatusCodePhrase))"
                        if ($skipOnErrorCode -and $actualStatusCode -in $skipOnErrorCode) {
                            debugAzAPICall -debugMessage "skipOnErrorCode: '$($skipOnErrorCode-join ', ')' == apiStatusCode: '$($actualStatusCode)' -> skip"
                            setCallInfo -outcome 'Skipped'
                            break
                        }
                        #HEAD 404: the answer (does not exist) is final; there is no body for an error rule to look at
                        if ($method -eq 'HEAD' -and $actualStatusCode -eq 404) {
                            setCallInfo -outcome 'Success'
                            break
                        }
                        #a write answered with a redirect: not followed (see MaximumRedirection above) and not sent again, as the
                        #answer would be the same
                        if (-not $requestIsRead -and $actualStatusCode -in 300..399) {
                            Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$tryCounter; uri:`"$uri`"; answered with a redirect ($actualStatusCode), which is not followed for $method - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                            if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                                setCallInfo -outcome 'Failed' -reason "answered with a redirect ($actualStatusCode), which is not followed for $method"
                                break
                            }
                            else {
                                throw 'Error - check the last console output for details'
                            }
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
                                    setCallInfo -outcome 'Failed' -reason "token refresh budget exhausted ($tokenRefreshLimit refreshes, $targetEndpoint)"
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
                                $null = createBearerToken -targetEndPoint 'Kusto' -TargetCluster $targetCluster -AzAPICallConfiguration $AzAPICallConfiguration
                            }
                            elseif ($targetEndpoint -like 'ARM*') {
                                $null = createBearerToken -targetEndPoint 'ARM' -AzAPICallConfiguration $AzAPICallConfiguration
                            }
                            else {
                                $null = createBearerToken -targetEndPoint $targetEndpoint -AzAPICallConfiguration $AzAPICallConfiguration
                            }
                        }
                        elseif ($AzAPICallErrorHandlerResponse.action -eq 'retry' -or $AzAPICallErrorHandlerResponse.action -eq 'break' -or $AzAPICallErrorHandlerResponse.action -eq 'return' -or $AzAPICallErrorHandlerResponse.action -eq 'returnCollection') {
                            if ($AzAPICallErrorHandlerResponse.action -eq 'retry') {
                                debugAzAPICall -debugMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - retry"
                                #the error handler returns the delay instead of sleeping itself
                                if ($AzAPICallErrorHandlerResponse.retryAfterSeconds -gt 0) {
                                    $retryWaitSeconds = [double]$AzAPICallErrorHandlerResponse.retryAfterSeconds
                                    #0 = no cap (a cap of 0 seconds would retry without any wait, and the throttle budget, which adds up the waits, would never end it)
                                    if ($throttleSettings.maxWaitSeconds -gt 0 -and $retryWaitSeconds -gt $throttleSettings.maxWaitSeconds) {
                                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - requested wait $retryWaitSeconds seconds capped at maxWaitSeconds $($throttleSettings.maxWaitSeconds)"
                                        $retryWaitSeconds = $throttleSettings.maxWaitSeconds
                                    }
                                    if ($AzAPICallErrorHandlerResponse.throttled) {
                                        #throttle budget: consecutive throttled retries (0 = unlimited) and cumulative throttle wait since the last success (0 = unlimited)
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
                                                setCallInfo -outcome 'Failed' -reason "throttle budget exhausted ($throttleBudgetExhausted)"
                                                break
                                            }
                                            else {
                                                throw 'Error - check the last console output for details'
                                            }
                                        }
                                    }
                                    if ($AzAPICallErrorHandlerResponse.throttled -and $throttleState -and $throttleSettings.shareCooldown) {
                                        #publish the cool-down for this quota scope (keep the later one); the gate before the next attempt waits
                                        $null = azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope $throttleScope -setSeconds $retryWaitSeconds
                                    }
                                    else {
                                        Start-Sleep -Milliseconds ([int]($retryWaitSeconds * 1000))
                                    }
                                }
                            }
                            if ($AzAPICallErrorHandlerResponse.action -eq 'break') {
                                setCallInfo -outcome 'Failed'
                                break
                            }
                            if ($AzAPICallErrorHandlerResponse.action -eq 'return') {
                                setCallInfo -outcome 'Returned'
                                return $AzAPICallErrorHandlerResponse.returnVar
                            }
                            if ($AzAPICallErrorHandlerResponse.action -eq 'returnCollection') {
                                setCallInfo -outcome 'Returned'
                                #AzAPICallBatch: the output is the collection of pages, not a value of the error rule
                                if ($null -ne $internalCallInfo) { $internalCallInfo.ReturnedCollection = $true }
                                return $apiCallResultsCollection
                            }
                        }
                        else {
                            Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] `$AzAPICallErrorHandlerResponse.action unexpected (`$AzAPICallErrorHandlerResponse.action = '$($AzAPICallErrorHandlerResponse.action)') - breaking" -logMessageForegroundColor 'darkred'
                            setCallInfo -outcome 'Failed' -reason "unexpected error handler action $($AzAPICallErrorHandlerResponse.action)"
                            break
                        }

                    }
                }
                else {
                    debugAzAPICall -debugMessage "apiStatusCode: '$actualStatusCode' ($($actualStatusCodePhrase))"
                    #a successful response resets the consecutive budgets (the AuthorizationFailed budget is kept per invocation)
                    $retryState.TokenRefresh = 0
                    $retryState.Throttle = 0
                    $retryState.ThrottleWaitSeconds = 0.0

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
                                        setCallInfo -outcome 'Returned'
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
                                        setCallInfo -outcome 'Returned'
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
                                setCallInfo -outcome 'Success'
                                return $azAPIRequest.Content
                            }
                        }
                    }

                    if ($listenOn -eq 'StatusCode') {
                        debugAzAPICall -debugMessage "listenOn=StatusCode ($actualStatusCode)"
                        setCallInfo -outcome 'Success'
                        return [int32]$actualStatusCode
                    }
                    $addResponseSplat = @{
                        listenOn        = $listenOn
                        collection      = $apiCallResultsCollection
                        content         = $azAPIRequestConvertedFromJson
                        rawResponse     = $azAPIRequest
                        isResourceGraph = ($uri -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/*")
                    }
                    debugAzAPICall -debugMessage (azAPICallAddResponseToCollection @addResponseSplat)
                    if ($null -ne $internalCallInfo) { $internalCallInfo.Pages++ }

                    $isMore = $false
                    #a PUT, PATCH or DELETE has no next page
                    if (-not $noPaging -and $method -in @('GET', 'HEAD', 'POST')) {
                        $nextPageSplat = @{
                            content            = $azAPIRequestConvertedFromJson
                            uri                = $uri
                            body               = $body
                            isResourceGraph    = ($uri -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/*")
                            storageResponseXML = $storageResponseXML
                        }
                        $nextPage = azAPICallGetNextPage @nextPageSplat
                        if ($nextPage.kind -eq 'skipToken') {
                            $isMore = $true
                            if ($nextPage.isDuplicate) {
                                if ($restartDueToDuplicateNextlinkCounter -gt 3) {
                                    Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask restartDueToDuplicateSkipTokenCounter: #$($restartDueToDuplicateNextlinkCounter) - Please report this error/exit"
                                    throw 'Error - check the last console output for details'
                                }
                                else {
                                    $restartDueToDuplicateNextlinkCounter++
                                    debugAzAPICall -debugMessage "skipTokenLog: `$skipToken: $($nextPage.skipToken) is equal to previous skipToken"
                                    debugAzAPICall -debugMessage 'skipTokenLog: re-starting'
                                    $apiCallResultsCollection = [System.Collections.ArrayList]@()
                                    if ($null -ne $internalCallInfo) { $internalCallInfo.Pages = 0 }
                                }
                            }
                            if ($null -ne $nextPage.body) {
                                debugAzAPICall -debugMessage "`$body: $(if ($doDebugAzAPICall) { $nextPage.body } else { describeBody -text $nextPage.body })"
                                $body = $nextPage.body
                            }
                            $notTryCounter = $true
                            debugAzAPICall -debugMessage $nextPage.debugMessage
                        }
                        elseif ($nextPage.kind -in @('nextLink', 'odataNextLink', 'propertiesNextLink')) {
                            #a link is followed only if it stays on the service of the request
                            $nextLinkIssue = azAPICallGetNextLinkIssue -uri $uri -nextUri $nextPage.uri -method $method -AzAPICallConfiguration $AzAPICallConfiguration
                            if ($nextLinkIssue) {
                                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - next page link not followed: $nextLinkIssue; uri:`"$uri`" - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                                if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                                    setCallInfo -outcome 'Failed' -reason "next page link not followed: $nextLinkIssue"
                                    break
                                }
                                else {
                                    throw 'Error - check the last console output for details'
                                }
                            }
                            $isMore = $true
                            if ($nextPage.isDuplicate) {
                                $duplicateCounterName = @{ nextLink = 'restartDueToDuplicateNextlinkCounter'; odataNextLink = 'restartDueToDuplicate@odataNextlinkCounter'; propertiesNextLink = 'restartDueToDuplicateNextlinkCounter' }[$nextPage.kind]
                                $nextLinkName = @{ nextLink = 'nextLinkUri'; odataNextLink = '@odata.nextLinkUri'; propertiesNextLink = 'nextLinkUri' }[$nextPage.kind]
                                if ($restartDueToDuplicateNextlinkCounter -gt 3) {
                                    Logging -preventWriteOutput $true -logMessage " [AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask $($duplicateCounterName): #$($restartDueToDuplicateNextlinkCounter) - Please report this error/exit"
                                    throw 'Error - check the last console output for details'
                                }
                                else {
                                    $restartDueToDuplicateNextlinkCounter++
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri is equal to $nextLinkName"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: uri: $uri"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: $($nextLinkName): $($nextPage.uri)"
                                    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] nextLinkLog: re-starting (#$($restartDueToDuplicateNextlinkCounter)) '$currentTask'"
                                    $apiCallResultsCollection = [System.Collections.ArrayList]@()
                                    $uri = $initialUri
                                    if ($null -ne $internalCallInfo) { $internalCallInfo.Pages = 0 }
                                    Start-Sleep -Seconds 10
                                }
                            }
                            else {
                                $uri = $nextPage.uri
                                $notTryCounter = $true
                            }
                            debugAzAPICall -debugMessage $nextPage.debugMessage
                        }
                        elseif ($nextPage.kind -eq 'storageNextMarker') {
                            #Storage XML listings: continue with the marker until NextMarker is empty
                            debugAzAPICall -debugMessage $nextPage.debugMessage
                            if ($nextPage.isDuplicate) {
                                Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask - Storage NextMarker repeats the current marker - the listing cannot be completed - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                                if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                                    setCallInfo -outcome 'Failed' -reason 'Storage NextMarker repeats the current marker - the listing cannot be completed'
                                    break
                                }
                                else {
                                    throw 'Error - check the last console output for details'
                                }
                            }
                            $isMore = $true
                            $uri = $nextPage.uri
                            $notTryCounter = $true
                        }
                        else {
                            debugAzAPICall -debugMessage $nextPage.debugMessage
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
                            setCallInfo -outcome 'Failed' -reason "'connectionRelatedError' occurred (tried $($tryCounterConnectionRelatedError - 1) times): $connectionRelatedErrorPhrase"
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
                        #a wait the server asks for (Retry-After) is honoured; like any other single wait, capped at maxWaitSeconds
                        if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds -gt $sleepSecUnexpectedError) {
                            $sleepSecUnexpectedError = [double]$retryAfterSeconds
                        }
                        if ($throttleSettings.maxWaitSeconds -gt 0) {
                            $sleepSecUnexpectedError = [Math]::Min([double]$sleepSecUnexpectedError, [double]$throttleSettings.maxWaitSeconds)
                        }
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterUnexpectedError) 'unexpectedError' occurred (trying $maxtryUnexpectedError times); sleep $sleepSecUnexpectedError seconds"
                        Logging -preventWriteOutput $true -logMessage $catchResult
                        Start-Sleep -Seconds $sleepSecUnexpectedError
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounterUnexpectedError) 'unexpectedError' occurred (tried $($tryCounterUnexpectedError - 1) times) - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
                        if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
                            setCallInfo -outcome 'Failed' -reason "'unexpectedError' occurred (tried $($tryCounterUnexpectedError - 1) times)"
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
        ($requestSucceeded -and -not $isMore ) -or
        ($Method -eq 'HEAD' -and $actualStatusCode -eq 404)
    )
    if ($null -ne $internalCallInfo -and -not $internalCallInfo.Outcome) { $internalCallInfo.Outcome = 'Success' }
    azAPICallUnroll -collection $apiCallResultsCollection
}
function azAPICallAddResponseToCollection {
    #adds one successful response to the result collection according to listenOn (all modes except StatusCode,
    #which returns immediately in the caller); returns a short debug message
    param (
        [Parameter(Mandatory)]
        [string]
        $listenOn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [System.Collections.ArrayList]
        $collection,

        [Parameter()]
        [object]
        $content,

        [Parameter()]
        [object]
        $rawResponse,

        [Parameter()]
        [bool]
        $isResourceGraph
    )

    if ($listenOn -eq 'Headers') {
        $null = $collection.Add($rawResponse.Headers)
        return "listenOn=Headers ($((($rawResponse.Headers)).count))"
    }
    if ($listenOn -eq 'Content') {
        if ($isResourceGraph) {
            #rows (resultFormat objectArray) are added one by one; a table (resultFormat table: columns and rows) is added as
            #one object; no data adds nothing
            if ($content.data -is [System.Collections.ICollection]) {
                $null = $collection.AddRange($content.data)
            }
            elseif ($null -ne $content.data) {
                $null = $collection.Add($content.data)
            }
        }
        else {
            $null = $collection.Add($content)
        }
        return "listenOn=Content ($((($content)).count))"
    }
    if ($listenOn -eq 'ContentProperties') {
        if (($content.properties.rows).Count -gt 0) {
            $null = $collection.Add($content)
        }
        return "listenOn=ContentProperties ($(($content.properties.rows).count))"
    }
    if ($listenOn -eq 'Raw') {
        $null = $collection.Add($rawResponse)
        return "listenOn=Raw ($(($rawResponse).count))"
    }
    if (($content).value) {
        foreach ($entry in $content.value) {
            $null = $collection.Add($entry)
        }
        return "listenOn=Default(Value) value exists ($((($content).value).count))"
    }
    return 'listenOn=Default(Value) value not exists; return empty array'
}
function AzAPICallBatch {
    <#
    .SYNOPSIS
    Runs many AzAPICall requests in one call; Microsoft Graph requests travel in $batch envelopes (up to 20 per envelope).

    .DESCRIPTION
    Returns, per request, what AzAPICall would return for it. Microsoft Graph GET requests (except raw content: a $value segment) and read-only Graph actions
    (POST with a body to getByIds, getMemberGroups, getMemberObjects, checkMemberGroups, checkMemberObjects; v1.0 and
    beta; listenOn Value, Content, ContentProperties or StatusCode) are sent in $batch envelopes; items are shaped,
    paged, retried and error-handled like AzAPICall does. All other requests, including every other POST, PUT, PATCH
    and DELETE, are sent once with AzAPICall (route 'Single'), never in an envelope. A batch saves HTTP round trips;
    each item still counts against the service's limits.

    .PARAMETER requests
    Hashtables or objects with: id (required, unique string; the result is indexed by it), uri (required, absolute https),
    and optionally method, body (must be JSON for requests that can travel in an envelope),
    listenOn, consistencyLevel, noPaging, validateAccess, skipOnErrorCode, currentTask, unhandledErrorAction, caller,
    saResourceGroupName (same meaning as the AzAPICall parameters).

    .PARAMETER unhandledErrorAction
    Default for requests that do not set their own: Stop (the first unhandled error throws, as AzAPICall does),
    Continue or ContinueQuiet (the request ends with Outcome 'Failed' and the results collected so far).

    .PARAMETER maxBatchSize
    Requests per envelope. Microsoft Graph envelopes are capped at 20. ARM accepts up to 500, but more than 20 makes
    ARM answer asynchronously (polled; slower in practice), so 20 is the default.

    .PARAMETER enableARMBatch
    Also send Azure Resource Manager GET requests, Azure Resource Graph queries and read-only ARM actions (POST to
    policyStates/latest/summarize, Microsoft.Management/getEntities, serviceGroups/{id}/listAncestors and
    Microsoft.Carbon/carbonEmissionReports) to the global host in ARM /batch envelopes.
    ARM /batch is not a documented API: if envelopes fail twice in a row, ARM batching is switched off for the
    session ($AzAPICallConfiguration['batchState']) and ARM requests are sent with AzAPICall one by one.

    .PARAMETER noFallback
    When a whole envelope fails, do not send its requests with AzAPICall one by one: they end as unhandled errors
    (Outcome 'Failed' under Continue/ContinueQuiet; with Stop, the first one throws).

    .OUTPUTS
    Ordered dictionary in input order: id -> [PSCustomObject]@{ Id; Uri; Result; Outcome; StatusCode; Error; Pages; Tries; Via }
    Result is what AzAPICall returns. Outcome: Success, Returned (error handler returned a value), Skipped (skipOnErrorCode),
    Failed (unhandled error under Continue/ContinueQuiet, or a retry budget ran out); also for requests sent with
    AzAPICall (Via 'Single'). Via is the route of the last attempt. Error is empty when the request succeeded with a 2xx
    answer, and filled when it ended Returned, Skipped or Failed (also after a 2xx answer); with listenOn StatusCode, a non-2xx status gives Outcome 'Success' with Error filled. Pages counts the
    pages in Result.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]
        $requests,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration,

        [Parameter()]
        [string]
        $currentTask = 'AzAPICallBatch',

        [Parameter()]
        [string]
        [ValidateSet('Stop', 'Continue', 'ContinueQuiet')]
        $unhandledErrorAction = 'Stop',

        [Parameter()]
        [ValidateRange(1, 500)]
        [int]
        $maxBatchSize = 20,

        [Parameter()]
        [switch]
        $noFallback,

        [Parameter()]
        [switch]
        $enableARMBatch
    )

    #internal helper functions (see AzAPICall)
    if (-not (Test-Path -LiteralPath 'function:azAPICallUnroll') -and $AzAPICallConfiguration['AzAPICallInternalFunctions']) {
        foreach ($internalFunction in $AzAPICallConfiguration['AzAPICallInternalFunctions'].GetEnumerator()) {
            if (-not (Test-Path -LiteralPath "function:$($internalFunction.Key)")) {
                Set-Item -LiteralPath "function:$($internalFunction.Key)" -Value $internalFunction.Value
            }
        }
    }
    if (-not (Test-Path -LiteralPath 'function:azAPICallUnroll')) {
        throw 'Error - AzAPICall internal functions are missing: use a configuration created by initAzAPICall of the same AzAPICall version'
    }

    $azAPICallBatchInfo = "[AzAPICallBatch $($AzAPICallConfiguration['htParameters'].azAPICallModuleVersion)]"
    $doDebug = $AzAPICallConfiguration['htParameters'].debugAzAPICall -eq $true
    function debugAzAPICallBatch {
        param ([Parameter(Mandatory)][string]$debugMessage)
        if ($doDebug) {
            Logging -preventWriteOutput $true -logMessage "  $azAPICallBatchInfo DEBUGTASK: $currentTask -> $debugMessage" -logMessageWriteMethod $AzAPICallConfiguration['htParameters'].debugWriteMethod
        }
    }

    #throttle and retry settings, as in AzAPICall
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
    $useSharedCooldown = [bool]($AzAPICallConfiguration['throttleState'] -and $throttleSettings.shareCooldown)
    $graphUrl = $AzAPICallConfiguration['azAPIEndpointUrls'].MicrosoftGraph
    $armUrl = $AzAPICallConfiguration['azAPIEndpointUrls'].ARM
    #ARM /batch circuit breaker, shared across runspaces through the configuration (created by initAzAPICall)
    $batchState = $AzAPICallConfiguration['batchState']
    if ($null -eq $batchState) { $batchState = @{ ARMBatchOuterFailures = 0; ARMBatchDisabled = $false } }
    if ($enableARMBatch) {
        debugAzAPICallBatch -debugMessage "ARM /batch enabled (opt-in; switched off for this session: $($batchState.ARMBatchDisabled))"
    }
    $armBatchPollTimeoutSeconds = 120
    if ($batchState.ARMBatchPollTimeoutSeconds) { $armBatchPollTimeoutSeconds = $batchState.ARMBatchPollTimeoutSeconds }
    $resourceGraphQueriesPerRound = 15
    if ($batchState.ARGQueriesPerRound) { $resourceGraphQueriesPerRound = $batchState.ARGQueriesPerRound }
    #item records (created by initAzAPICall); envelopes are tracked by AzAPICall in arrayAPICallTracking
    $batchItemTracking = $AzAPICallConfiguration['arrayAPICallTrackingBatchItems']
    $batchableListenOn = @('Value', 'Content', 'ContentProperties', 'StatusCode')
    #POSTs that only read (safe to resend) are listed in azAPICallGetReadOnlyPostKind: Microsoft Graph read-only actions
    #travel in Graph $batch envelopes; Resource Graph queries and ARM read-only actions (with or without a body) in ARM
    #/batch envelopes with -enableARMBatch. Any other POST, and every PUT, PATCH and DELETE, is sent once with AzAPICall
    #(route 'Single'), never in an envelope.

    #region validate input (nothing is sent before every request is valid)
    $knownFields = @('id', 'uri', 'method', 'body', 'listenOn', 'consistencyLevel', 'noPaging', 'validateAccess', 'skipOnErrorCode', 'currentTask', 'unhandledErrorAction', 'caller', 'saResourceGroupName')
    $validListenOn = @('StatusCode', 'Headers', 'Content', 'ContentProperties', 'Raw', 'Value')
    $workItems = [System.Collections.ArrayList]@()
    $results = [ordered]@{}
    $index = 0
    foreach ($request in $requests) {
        $fields = @{}
        if ($request -is [System.Collections.IDictionary]) {
            foreach ($key in $request.Keys) { $fields["$key"] = $request[$key] }
        }
        elseif ($null -ne $request) {
            foreach ($property in $request.PSObject.Properties) { $fields[$property.Name] = $property.Value }
        }
        $requestLabel = "request #$index"
        foreach ($fieldName in $fields.Keys) {
            if ($fieldName -notin $knownFields) { throw "Error - AzAPICallBatch: $requestLabel has an unknown field '$fieldName' (known: $($knownFields -join ', '))" }
        }
        if ([string]::IsNullOrWhiteSpace([string]$fields['id'])) { throw "Error - AzAPICallBatch: $requestLabel has no id" }
        #the result is indexed by id: an [int] index on an ordered dictionary selects by position, not by key
        if ($fields['id'] -isnot [string]) { throw "Error - AzAPICallBatch: $requestLabel has an id of type [$($fields['id'].GetType().Name)]; ids must be strings (the result is indexed by id)" }
        $id = [string]$fields['id']
        $idText = azAPICallCleanText -text $id
        if ($results.Contains($id)) { throw "Error - AzAPICallBatch: duplicate id '$idText'" }
        $parsedUri = $null
        if ([string]$fields['uri'] -notlike 'https://*' -or -not [uri]::TryCreate([string]$fields['uri'], [System.UriKind]::Absolute, [ref]$parsedUri)) { throw "Error - AzAPICallBatch: request '$idText' needs a valid absolute https uri (got: '$(azAPICallCleanText -text $fields['uri'])')" }
        #the default port written out is the same uri: removed from the host part, as AzAPICall does (envelope routing,
        #read-only checks and error rules compare uris as text); $fields is a copy, the caller's request is unchanged
        $fields['uri'] = ([string]$fields['uri']) -replace '^(https://[^/?#:@]+):443(?=[/?#]|$)', '$1'
        #a host AzAPICall does not know would make AzAPICall throw later, after other requests (also writes) ran
        try { $null = azAPICallGetTargetEndpoint -uri ([string]$fields['uri']) -AzAPICallConfiguration $AzAPICallConfiguration }
        catch { throw "Error - AzAPICallBatch: request '$idText' - $($_.Exception.Message)" }
        $itemListenOn = if ($fields['listenOn']) { [string]$fields['listenOn'] } else { 'Value' }
        if ($itemListenOn -notin $validListenOn) { throw "Error - AzAPICallBatch: request '$idText' has an invalid listenOn '$itemListenOn' (valid: $($validListenOn -join ', '))" }
        $itemUnhandledErrorAction = if ($fields['unhandledErrorAction']) { [string]$fields['unhandledErrorAction'] } else { $unhandledErrorAction }
        if ($itemUnhandledErrorAction -notin @('Stop', 'Continue', 'ContinueQuiet')) { throw "Error - AzAPICallBatch: request '$idText' has an invalid unhandledErrorAction '$itemUnhandledErrorAction'" }
        $itemMethod = if ($fields['method']) { ([string]$fields['method']).Trim().ToUpper() } else { 'GET' }
        $readOnlyPostKind = azAPICallGetReadOnlyPostKind -uri ([string]$fields['uri']) -AzAPICallConfiguration $AzAPICallConfiguration
        $isResourceGraph = $readOnlyPostKind -eq 'ResourceGraph'
        $isGraphReadOnlyPost = [bool]($itemMethod -eq 'POST' -and $fields['body'] -and $readOnlyPostKind -eq 'GraphAction')
        $isArmReadOnlyPost = [bool]($itemMethod -eq 'POST' -and $readOnlyPostKind -eq 'ARMAction')
        if ($fields['body'] -and ($isResourceGraph -or $isGraphReadOnlyPost -or $isArmReadOnlyPost)) {
            #a body that can travel in an envelope is embedded as is, so it must be strict JSON (RFC 8259: no comments, no single
            #quotes, not empty or whitespace only, which ConvertFrom-Json would accept); other bodies go to AzAPICall unchanged
            $bodyIsJson = $false
            $bodyText = ([string]$fields['body']).Trim()
            if ($bodyText) {
                try {
                    #the nesting depth ConvertFrom-Json accepts (the default of JsonDocument is 64)
                    $jsonDocumentOptions = [System.Text.Json.JsonDocumentOptions]::new()
                    $jsonDocumentOptions.MaxDepth = 1024
                    $jsonDocument = [System.Text.Json.JsonDocument]::Parse($bodyText, $jsonDocumentOptions)
                    $jsonDocument.Dispose()
                    $bodyIsJson = $true
                }
                catch {
                    $bodyIsJson = $false
                }
            }
            if (-not $bodyIsJson) { throw "Error - AzAPICallBatch: request '$idText' has a body that is not JSON" }
        }
        if ($itemMethod -ne 'GET' -and -not $isResourceGraph -and -not $isGraphReadOnlyPost -and -not $isArmReadOnlyPost) {
            debugAzAPICallBatch -debugMessage "[$id] $itemMethod is sent once with AzAPICall (only GET, Azure Resource Graph queries and read-only actions travel in envelopes)"
        }

        $workItem = @{
            Id                    = $id
            OriginalUri           = [string]$fields['uri']
            Uri                   = [string]$fields['uri']
            IsResourceGraph       = $isResourceGraph
            IsGraphReadOnlyPost   = $isGraphReadOnlyPost
            IsArmReadOnlyPost     = $isArmReadOnlyPost
            Method                = $itemMethod
            Body                  = $fields['body']
            OriginalBody          = $fields['body']
            ListenOn              = $itemListenOn
            ConsistencyLevel      = $fields['consistencyLevel']
            NoPaging              = ([bool]$fields['noPaging'] -or [bool]$fields['validateAccess'])
            ValidateAccess        = [bool]$fields['validateAccess']
            SkipOnErrorCode       = $fields['skipOnErrorCode']
            CurrentTask           = $(if ($fields['currentTask']) { [string]$fields['currentTask'] } else { "$currentTask [$id]" })
            UnhandledErrorAction  = $itemUnhandledErrorAction
            Caller                = $fields['caller']
            SaResourceGroupName   = $fields['saResourceGroupName']
            Collection            = [System.Collections.ArrayList]@()
            Pages                 = 0
            TryCounter            = 0
            NextIsPage            = $false
            UnexpectedErrorCount  = 0
            MissingResponseCount  = 0
            DuplicateLinkRestarts = 0
            ForceSingle           = $false
            NotBeforeTicks        = [long]0
            FirstThrottledRound   = 0
            RetryState            = @{ AuthorizationFailed = 0; TokenRefresh = 0; Throttle = 0; ThrottleWaitSeconds = 0.0 }
            Done                  = $false
        }
        $null = $workItems.Add($workItem)
        $results[$id] = [PSCustomObject]@{
            Id         = $id
            Uri        = $workItem.OriginalUri
            Result     = $null
            Outcome    = $null
            StatusCode = $null
            Error      = $null
            Pages      = 0
            Tries      = 0
            Via        = $null
        }
        $index++
    }
    #endregion validate input

    #region helpers
    function getRoute {
        param ([Parameter(Mandatory)][hashtable]$workItem)
        if ($workItem.ForceSingle -or $workItem.ListenOn -notin $batchableListenOn) {
            return 'Single'
        }
        #ARM /batch (opt-in): only the global host exactly as configured (a regional host or a port in any item
        #makes ARM reject the whole envelope)
        $armBatchAvailable = $enableARMBatch -and -not $batchState.ARMBatchDisabled -and $armUrl -and
        $workItem.Uri.StartsWith("$armUrl/", [System.StringComparison]::OrdinalIgnoreCase)
        if ($workItem.IsResourceGraph) {
            #Azure Resource Graph queries (POST with a body) travel in ARM /batch envelopes
            if ($armBatchAvailable -and $workItem.Method -eq 'POST' -and $workItem.Body) { return 'ARMBatch' }
            return 'Single'
        }
        if ($workItem.IsArmReadOnlyPost) {
            #read-only ARM action (POST, with or without a body)
            if ($armBatchAvailable) { return 'ARMBatch' }
            return 'Single'
        }
        if ($workItem.IsGraphReadOnlyPost) {
            #read-only Microsoft Graph action (POST with a body); the action decides, also for its next pages
            if ($workItem.Uri -match "^$([regex]::Escape($graphUrl))/(v1\.0|beta)/") { return "GraphBatch:$($Matches[1])" }
            return 'Single'
        }
        if ($workItem.Method -ne 'GET' -or $workItem.Body) {
            #writes and other non-GET requests: sent once with AzAPICall, never in an envelope
            return 'Single'
        }
        if ($graphUrl -and $workItem.Uri -match ('^' + [regex]::Escape($graphUrl) + '/[^?#]*/(\$|%24)value([/?#]|$)')) {
            #raw content ($value: photos, MIME messages, file content) comes back base64-encoded inside $batch, where
            #AzAPICall returns it as is: always sent with AzAPICall
            return 'Single'
        }
        if ($graphUrl -and $workItem.Uri -match "^$([regex]::Escape($graphUrl))/(v1\.0|beta)(/.*)$") {
            return "GraphBatch:$($Matches[1])"
        }
        if ($armBatchAvailable) {
            return 'ARMBatch'
        }
        return 'Single'
    }

    function getRouteEndpoint {
        #target endpoint of a batch route (for the error handler, throttle scopes and token refresh); $null for 'Single'
        param ([Parameter(Mandatory)][string]$route)
        if ($route -like 'GraphBatch:*') { return 'MicrosoftGraph' }
        if ($route -eq 'ARMBatch') { return 'ARM' }
        return $null
    }

    function setFinal {
        #ends a work item; Result as AzAPICall would return it
        param (
            [Parameter(Mandatory)][hashtable]$workItem,
            [Parameter(Mandatory)][string]$outcome,
            [Parameter()][switch]$resultFromCollection
        )
        $itemResult = $results[$workItem.Id]
        if ($resultFromCollection) {
            $itemResult.Result = azAPICallUnroll -collection $workItem.Collection
        }
        $itemResult.Outcome = $outcome
        $itemResult.Pages = $workItem.Pages
        $itemResult.Tries = $workItem.TryCounter
        $workItem.Done = $true
    }

    function setItemError {
        param ([Parameter(Mandatory)][hashtable]$workItem, $statusCode, $errorBody, [string]$message)
        $code = $null
        $text = $message
        if ($errorBody -and $errorBody -isnot [string]) {
            if ($errorBody.error.code) { $code = $errorBody.error.code } elseif ($errorBody.code) { $code = $errorBody.code }
            if (-not $text) { if ($errorBody.error.message) { $text = $errorBody.error.message } elseif ($errorBody.message) { $text = $errorBody.message } }
        }
        elseif ($errorBody -and -not $text) {
            $text = [string]$errorBody
        }
        $results[$workItem.Id].Error = [PSCustomObject]@{ StatusCode = $statusCode; Code = $code; Message = $text; Body = $errorBody }
    }

    function stopOrFail {
        #ends a work item that cannot continue: Stop throws (as AzAPICall does), Continue/ContinueQuiet mark it Failed
        param ([Parameter(Mandatory)][hashtable]$workItem, [Parameter(Mandatory)][string]$reason)
        Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $($workItem.CurrentTask) - $reason - unhandledErrorAction: $($workItem.UnhandledErrorAction)" -logMessageForegroundColor 'DarkRed'
        #the reason is the message; the last server error (if any) stays as Body and Code
        $previousError = $results[$workItem.Id].Error
        setItemError -workItem $workItem -statusCode $results[$workItem.Id].StatusCode -errorBody $(if ($previousError) { $previousError.Body }) -message $reason
        if ($workItem.UnhandledErrorAction -eq 'Stop') {
            setFinal -workItem $workItem -outcome 'Failed' -resultFromCollection
            throw 'Error - check the last console output for details'
        }
        setFinal -workItem $workItem -outcome 'Failed' -resultFromCollection
    }

    function getSingleCallParameters {
        param ([Parameter(Mandatory)][hashtable]$workItem)
        $singleCall = @{
            AzAPICallConfiguration = $AzAPICallConfiguration
            uri                    = $workItem.Uri
            method                 = $workItem.Method
            listenOn               = $workItem.ListenOn
            currentTask            = $workItem.CurrentTask
            unhandledErrorAction   = $workItem.UnhandledErrorAction
        }
        if ($workItem.Body) { $singleCall.body = $workItem.Body }
        if ($workItem.ConsistencyLevel) { $singleCall.consistencyLevel = $workItem.ConsistencyLevel }
        if ($workItem.NoPaging) { $singleCall.noPaging = $true }
        if ($workItem.ValidateAccess) { $singleCall.validateAccess = $true }
        if ($workItem.SkipOnErrorCode) { $singleCall.skipOnErrorCode = $workItem.SkipOnErrorCode }
        if ($workItem.Caller) { $singleCall.caller = $workItem.Caller }
        if ($workItem.SaResourceGroupName) { $singleCall.saResourceGroupName = $workItem.SaResourceGroupName }
        return $singleCall
    }

    function setFromCallInfo {
        #StatusCode, Error and Tries of a request that AzAPICall finished, from its callInfo
        param ([Parameter(Mandatory)][hashtable]$workItem, [Parameter(Mandatory)][hashtable]$callInfo)
        $itemResult = $results[$workItem.Id]
        if ($null -ne $callInfo.StatusCode) { $itemResult.StatusCode = $callInfo.StatusCode }
        #as in the envelope route: an error object whenever the last answer was not a success, or the request did not succeed
        $lastAnswerFailed = $null -ne $callInfo.StatusCode -and $callInfo.StatusCode -notin 200..204 -and -not ($callInfo.Outcome -eq 'Success' -and $callInfo.StatusCode -in 205..299)
        if ($callInfo.ErrorBody -or $callInfo.Reason -or $lastAnswerFailed -or $callInfo.Outcome -in @('Failed', 'Skipped', 'Returned')) {
            setItemError -workItem $workItem -statusCode $callInfo.StatusCode -errorBody $callInfo.ErrorBody -message $callInfo.Reason
        }
        else {
            $itemResult.Error = $null
        }
        $workItem.TryCounter += [int]$callInfo.Tries
    }

    function invokeAzAPICallForItem {
        #AzAPICall for one request; an exception ends this request as Failed under Continue/ContinueQuiet (as the
        #request's own result), and is passed on under Stop; returns $true when AzAPICall returned
        param ([Parameter(Mandatory)][hashtable]$workItem, [Parameter(Mandatory)][hashtable]$singleCall, [Parameter(Mandatory)][hashtable]$callInfo, [Parameter(Mandatory)][ref]$output)
        try {
            $output.Value = AzAPICall @singleCall -internalCallInfo $callInfo
            return $true
        }
        catch {
            if ($workItem.UnhandledErrorAction -eq 'Stop') { throw }
            $exceptionMessage = $_.Exception.Message
            Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $($workItem.CurrentTask) - AzAPICall failed: $exceptionMessage - unhandledErrorAction: $($workItem.UnhandledErrorAction)" -logMessageForegroundColor 'DarkRed'
            if ($null -ne $callInfo.StatusCode) { $results[$workItem.Id].StatusCode = $callInfo.StatusCode }
            setItemError -workItem $workItem -statusCode $callInfo.StatusCode -errorBody $callInfo.ErrorBody -message $exceptionMessage
            $workItem.TryCounter += [int]$callInfo.Tries
            setFinal -workItem $workItem -outcome 'Failed' -resultFromCollection
            return $false
        }
    }

    function invokeSingleCall {
        #the whole request as one AzAPICall call: full parity, any endpoint, any listenOn
        param ([Parameter(Mandatory)][hashtable]$workItem)
        $singleCall = getSingleCallParameters -workItem $workItem
        $itemResult = $results[$workItem.Id]
        $itemResult.Via = 'Single'
        $callInfo = @{}
        $output = $null
        if (-not (invokeAzAPICallForItem -workItem $workItem -singleCall $singleCall -callInfo $callInfo -output ([ref]$output))) { return }
        $itemResult.Result = $output
        setFromCallInfo -workItem $workItem -callInfo $callInfo
        $workItem.Pages = [int]$callInfo.Pages
        setFinal -workItem $workItem -outcome $callInfo.Outcome
    }

    function invokeTailHandOff {
        #the remaining pages of a request that already has pages: AzAPICall with listenOn Raw returns one response per page
        param ([Parameter(Mandatory)][hashtable]$workItem)
        if ($workItem.IsResourceGraph) {
            #a repeated skip token makes AzAPICall restart the query from its first page, which would duplicate the rows
            #collected so far: the whole query is sent again with AzAPICall instead
            debugAzAPICallBatch -debugMessage "[$($workItem.Id)] Azure Resource Graph query sent again as a whole via AzAPICall"
            $workItem.Collection = [System.Collections.ArrayList]@()
            $workItem.Pages = 0
            $workItem.Uri = $workItem.OriginalUri
            $workItem.Body = $workItem.OriginalBody
            invokeSingleCall -workItem $workItem
            return
        }
        debugAzAPICallBatch -debugMessage "[$($workItem.Id)] remaining pages via AzAPICall: $($workItem.Uri)"
        $results[$workItem.Id].Via = 'Single'
        $singleCall = getSingleCallParameters -workItem $workItem
        $singleCall.listenOn = 'Raw'
        $singleCall.Remove('noPaging')
        $callInfo = @{}
        $pages = $null
        if (-not (invokeAzAPICallForItem -workItem $workItem -singleCall $singleCall -callInfo $callInfo -output ([ref]$pages))) { return }
        setFromCallInfo -workItem $workItem -callInfo $callInfo
        if ($callInfo.Outcome -eq 'Returned' -and -not $callInfo.ReturnedCollection) {
            #a value returned by the error handler replaces the result, as in a single call (all its elements, not only the first);
            #returnCollection hands back the pages collected so far, which are added below like any other pages
            $results[$workItem.Id].Result = $pages
            setFinal -workItem $workItem -outcome 'Returned'
            return
        }
        foreach ($page in @($pages)) {
            if ($null -eq $page) { continue }
            if ($page.PSObject.Properties['StatusCode'] -and $page.PSObject.Properties['Content']) {
                $pageContent = $page.Content
                try { $pageContent = $page.Content | ConvertFrom-Json -ErrorAction Stop } catch { $pageContent = $page.Content }
                $workItem.Pages++
                $null = azAPICallAddResponseToCollection -listenOn $workItem.ListenOn -collection $workItem.Collection -content $pageContent -rawResponse $page -isResourceGraph $workItem.IsResourceGraph
            }
            else {
                #a 2xx answer that is not JSON: AzAPICall returns its content as is (Success), and so does a single call
                $results[$workItem.Id].Result = $page
                setFinal -workItem $workItem -outcome $callInfo.Outcome
                return
            }
        }
        #a page that failed under Continue/ContinueQuiet or was skipped (skipOnErrorCode) ends the list early
        setFinal -workItem $workItem -outcome $callInfo.Outcome -resultFromCollection
    }

    function invokeItemErrorHandler {
        #runs the error handler for one batch item; the parameters are the variables the handler reads (CONTRIBUTING.md)
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Read by AzAPICallErrorHandler, which runs in a child scope')]
        param (
            $AzAPICallConfiguration, $uri, $method, $body, $listenOn, $currentTask, $targetEndpoint, $targetCluster, $validateAccess,
            $unhandledErrorAction, $actualStatusCode, $actualStatusCodePhrase, $catchResult, $rawException, $retryAfterSeconds,
            $tryCounter, $retryAuthorizationFailed, $retryState, $throttleSettings
        )
        $function:AzAPICallErrorHandler = $AzAPICallConfiguration['AzAPICallRuleSet'].AzAPICallErrorHandler
        return AzAPICallErrorHandler
    }

    function convertHeaders {
        #item headers (object from JSON) -> hashtable
        param ($headers)
        $headerTable = @{}
        if ($null -ne $headers) {
            foreach ($property in $headers.PSObject.Properties) { $headerTable[$property.Name] = [string]$property.Value }
        }
        return $headerTable
    }

    function shareThrottleBudget {
        #a request used up its throttle budget, and no request on its quota succeeded while it waited: the other requests on this
        #quota waited just as long (for the quota, unsent), so they take over the used budget. Each is sent once more; throttled
        #again, it ends at once. Otherwise every envelope would start the whole wait anew, one after the other
        param ([Parameter(Mandatory)][hashtable]$workItem, [Parameter(Mandatory)][string]$endpoint)
        if (-not $useSharedCooldown) { return }
        $throttleScope = azAPICallGetThrottleScope -Uri $workItem.Uri -Method $workItem.Method -TargetEndpoint $endpoint
        #once per round and quota is enough (and looking through all requests for each one would take long)
        if ([int]$scopeSuccessRound[$throttleScope] -ge $workItem.FirstThrottledRound -or $scopeBudgetSharedRound[$throttleScope] -eq $round) { return }
        $scopeBudgetSharedRound[$throttleScope] = $round
        foreach ($otherItem in $workItems) {
            if ($otherItem.Done -or $otherItem -eq $workItem -or (getRouteEndpoint -route (getRoute -workItem $otherItem)) -ne $endpoint) { continue }
            if ((azAPICallGetThrottleScope -Uri $otherItem.Uri -Method $otherItem.Method -TargetEndpoint $endpoint) -ne $throttleScope) { continue }
            $otherItem.RetryState.Throttle = [Math]::Max($otherItem.RetryState.Throttle, $workItem.RetryState.Throttle)
            $otherItem.RetryState.ThrottleWaitSeconds = [Math]::Max($otherItem.RetryState.ThrottleWaitSeconds, $workItem.RetryState.ThrottleWaitSeconds)
        }
    }

    function processItemResponse {
        #one item of a $batch response, handled like AzAPICall handles one response
        param ([Parameter(Mandatory)][hashtable]$workItem, [Parameter(Mandatory)][int]$status, $headers, $body, [Parameter(Mandatory)][string]$endpoint)
        $itemResult = $results[$workItem.Id]
        $itemResult.StatusCode = $status
        $nowTicks = azAPICallUtcNowTicks

        #region success
        if ($status -ge 200 -and $status -le 204) {
            #an error of an earlier attempt does not describe a request that succeeded
            $itemResult.Error = $null
            $workItem.RetryState.TokenRefresh = 0
            $workItem.RetryState.Throttle = 0
            $workItem.RetryState.ThrottleWaitSeconds = 0.0
            $workItem.FirstThrottledRound = 0
            $tokenRefreshCount[$endpoint] = 0
            if ($useSharedCooldown) {
                $scopeSuccessRound[(azAPICallGetThrottleScope -Uri $workItem.Uri -Method $workItem.Method -TargetEndpoint $endpoint)] = $round
            }
            if ($workItem.IsResourceGraph -and $useSharedCooldown) {
                #Azure Resource Graph quota used up: wait for its reset instead of sending queries that would be throttled
                $quotaHeaders = convertHeaders -headers $headers
                if ($quotaHeaders['x-ms-user-quota-remaining'] -eq '0') {
                    $quotaResetSeconds = azAPICallGetRetryAfterSeconds -Headers @{ 'x-ms-user-quota-resets-after' = $quotaHeaders['x-ms-user-quota-resets-after'] }
                    if ($quotaResetSeconds) {
                        $null = azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope 'ARG' -setSeconds $quotaResetSeconds
                    }
                }
            }
            if ($workItem.ListenOn -eq 'StatusCode') {
                $itemResult.Result = [int32]$status
                setFinal -workItem $workItem -outcome 'Success'
                return
            }
            $content = $body
            if ($body -is [string]) {
                try {
                    $content = $body | ConvertFrom-Json -ErrorAction Stop
                }
                catch {
                    #AzAPICall returns content that is not JSON as is
                    $itemResult.Result = $body
                    setFinal -workItem $workItem -outcome 'Success'
                    return
                }
            }
            $workItem.Pages++
            debugAzAPICallBatch -debugMessage "[$($workItem.Id)] $(azAPICallAddResponseToCollection -listenOn $workItem.ListenOn -collection $workItem.Collection -content $content -rawResponse $null -isResourceGraph $workItem.IsResourceGraph)"
            if ($workItem.NoPaging) {
                setFinal -workItem $workItem -outcome 'Success' -resultFromCollection
                return
            }
            $nextPage = azAPICallGetNextPage -content $content -uri $workItem.Uri -body $workItem.Body -isResourceGraph $workItem.IsResourceGraph
            if ($nextPage.kind -eq 'skipToken' -and $null -ne $nextPage.body) {
                #Azure Resource Graph: the next page is requested with the skip token in the body
                if ($nextPage.isDuplicate) {
                    if ($workItem.DuplicateLinkRestarts -gt 3) {
                        stopOrFail -workItem $workItem -reason "the skip token repeats the previous one (restarted $($workItem.DuplicateLinkRestarts) times)"
                        return
                    }
                    $workItem.DuplicateLinkRestarts++
                    debugAzAPICallBatch -debugMessage "[$($workItem.Id)] skip token equals the previous one - re-starting (#$($workItem.DuplicateLinkRestarts))"
                    $workItem.Collection = [System.Collections.ArrayList]@()
                    $workItem.Pages = 0
                }
                $workItem.Body = $nextPage.body
                $workItem.NextIsPage = $true
                return
            }
            if ($nextPage.kind -in @('nextLink', 'odataNextLink', 'propertiesNextLink')) {
                #as in AzAPICall: a link is followed only if it stays on the service of the request
                $nextLinkIssue = azAPICallGetNextLinkIssue -uri $workItem.Uri -nextUri $nextPage.uri -method $workItem.Method -AzAPICallConfiguration $AzAPICallConfiguration
                if ($nextLinkIssue) {
                    stopOrFail -workItem $workItem -reason "next page link not followed: $nextLinkIssue"
                    return
                }
                if ($nextPage.isDuplicate) {
                    if ($workItem.DuplicateLinkRestarts -gt 3) {
                        stopOrFail -workItem $workItem -reason "the next page link repeats the request (restarted $($workItem.DuplicateLinkRestarts) times)"
                        return
                    }
                    $workItem.DuplicateLinkRestarts++
                    Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $($workItem.CurrentTask) - next page link equals the request uri - re-starting (#$($workItem.DuplicateLinkRestarts)) in 10 seconds"
                    $workItem.Collection = [System.Collections.ArrayList]@()
                    $workItem.Pages = 0
                    $workItem.Uri = $workItem.OriginalUri
                    $workItem.NotBeforeTicks = $nowTicks + 10 * [TimeSpan]::TicksPerSecond
                }
                else {
                    $workItem.Uri = $nextPage.uri
                    $workItem.NextIsPage = $true
                }
                return
            }
            setFinal -workItem $workItem -outcome 'Success' -resultFromCollection
            return
        }
        #endregion success

        $catchResult = $body
        $nonJsonError = $false
        if ($body -is [string]) {
            try { $catchResult = $body | ConvertFrom-Json -ErrorAction Stop }
            catch { $catchResult = $body; $nonJsonError = $true }
        }

        if ($workItem.ListenOn -eq 'StatusCode' -and ($status -ne 401 -and $catchResult.error.code -ne 'ExpiredAuthenticationToken')) {
            setItemError -workItem $workItem -statusCode $status -errorBody $catchResult
            $itemResult.Result = [int32]$status
            setFinal -workItem $workItem -outcome 'Success'
            return
        }
        if ($workItem.SkipOnErrorCode -and $status -in $workItem.SkipOnErrorCode) {
            setItemError -workItem $workItem -statusCode $status -errorBody $catchResult
            setFinal -workItem $workItem -outcome 'Skipped' -resultFromCollection
            return
        }
        setItemError -workItem $workItem -statusCode $status -errorBody $catchResult

        #throttling (429, 529) and a denied access test (403) with a body that is not JSON go to the error handler, as in AzAPICall
        if ($nonJsonError -and $status -ne 429 -and $status -ne 529 -and -not ($workItem.ValidateAccess -and $status -eq 403)) {
            #as AzAPICall's unexpected-error path: up to 6 retries after 1, 1, 2, 4, 8, 16 seconds
            $workItem.UnexpectedErrorCount++
            if ($workItem.UnexpectedErrorCount -lt 7) {
                $waitSeconds = @(1, 1, 2, 4, 8, 16, 32, 64, 128)[$workItem.UnexpectedErrorCount]
                #a wait the server asks for (Retry-After) is honoured; like any other single wait, capped at maxWaitSeconds
                $unexpectedRetryAfterSeconds = azAPICallGetRetryAfterSeconds -Headers (convertHeaders -headers $headers)
                if ($throttleSettings.honourRetryAfter -and $unexpectedRetryAfterSeconds -gt $waitSeconds) {
                    $waitSeconds = [double]$unexpectedRetryAfterSeconds
                }
                if ($throttleSettings.maxWaitSeconds -gt 0) {
                    $waitSeconds = [Math]::Min([double]$waitSeconds, [double]$throttleSettings.maxWaitSeconds)
                }
                Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $($workItem.CurrentTask) try #$($workItem.UnexpectedErrorCount) 'unexpectedError' occurred (trying 6 times); wait $waitSeconds seconds"
                $workItem.NotBeforeTicks = $nowTicks + [long]($waitSeconds * [TimeSpan]::TicksPerSecond)
                return
            }
            stopOrFail -workItem $workItem -reason "'unexpectedError' occurred (tried 6 times): $body"
            return
        }

        $headerTable = convertHeaders -headers $headers
        $itemRetryAfterSeconds = azAPICallGetRetryAfterSeconds -Headers $headerTable
        $handlerCall = @{
            AzAPICallConfiguration   = $AzAPICallConfiguration
            uri                      = $workItem.Uri
            method                   = $workItem.Method
            body                     = $workItem.Body
            listenOn                 = $workItem.ListenOn
            currentTask              = $workItem.CurrentTask
            targetEndpoint           = $endpoint
            targetCluster            = $null
            validateAccess           = $workItem.ValidateAccess
            unhandledErrorAction     = $workItem.UnhandledErrorAction
            actualStatusCode         = $status
            actualStatusCodePhrase   = $(try { [string][System.Net.HttpStatusCode]$status } catch { 'n/a' })
            catchResult              = $catchResult
            rawException             = $null
            retryAfterSeconds        = $itemRetryAfterSeconds
            tryCounter               = $workItem.TryCounter
            retryAuthorizationFailed = 5
            retryState               = $workItem.RetryState
            throttleSettings         = $throttleSettings
        }
        $handlerResponse = invokeItemErrorHandler @handlerCall
        $action = $handlerResponse.action

        if ($action -eq 'retry') {
            $waitSeconds = 0.0
            if ($handlerResponse.retryAfterSeconds -gt 0) {
                $waitSeconds = [double]$handlerResponse.retryAfterSeconds
                #0 = no cap, as in AzAPICall
                if ($throttleSettings.maxWaitSeconds -gt 0) { $waitSeconds = [Math]::Min($waitSeconds, [double]$throttleSettings.maxWaitSeconds) }
            }
            if ($handlerResponse.throttled -or $status -eq 429) {
                $workItem.RetryState.Throttle++
                $workItem.RetryState.ThrottleWaitSeconds += $waitSeconds
                if ($workItem.FirstThrottledRound -eq 0) { $workItem.FirstThrottledRound = $round }
                if ($throttleSettings.maxThrottleRetries -gt 0 -and $workItem.RetryState.Throttle -gt $throttleSettings.maxThrottleRetries) {
                    shareThrottleBudget -workItem $workItem -endpoint $endpoint
                    stopOrFail -workItem $workItem -reason "throttle budget exhausted (maxThrottleRetries $($throttleSettings.maxThrottleRetries) reached)"
                    return
                }
                if ($throttleSettings.maxThrottleWaitSeconds -gt 0 -and $workItem.RetryState.ThrottleWaitSeconds -gt $throttleSettings.maxThrottleWaitSeconds) {
                    shareThrottleBudget -workItem $workItem -endpoint $endpoint
                    stopOrFail -workItem $workItem -reason "throttle budget exhausted (cumulative throttle wait would exceed maxThrottleWaitSeconds $($throttleSettings.maxThrottleWaitSeconds))"
                    return
                }
                if ($useSharedCooldown) {
                    $throttleScope = azAPICallGetThrottleScope -Uri $workItem.Uri -Method $workItem.Method -TargetEndpoint $endpoint
                    $null = azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope $throttleScope -setSeconds $waitSeconds
                }
            }
            $workItem.NotBeforeTicks = $nowTicks + [long]($waitSeconds * [TimeSpan]::TicksPerSecond)
            return
        }
        if ($action -eq 'refreshToken') {
            $workItem.RetryState.TokenRefresh++
            $tokenRefreshLimit = $throttleSettings.maxTokenRefresh
            if ($handlerResponse.tokenRefreshLimit) { $tokenRefreshLimit = $handlerResponse.tokenRefreshLimit }
            if ($workItem.RetryState.TokenRefresh -gt $tokenRefreshLimit) {
                stopOrFail -workItem $workItem -reason "token refresh budget exhausted ($tokenRefreshLimit refreshes, $endpoint)"
                return
            }
            if ([int]$tokenRefreshCount[$endpoint] -ge $tokenRefreshLimit) {
                #the budget counts for the endpoint: the requests of other envelopes were sent with the same rejected tokens
                stopOrFail -workItem $workItem -reason "token refresh budget exhausted ($tokenRefreshLimit refreshes, $endpoint; no request succeeded since)"
                return
            }
            $workItem.NotBeforeTicks = $nowTicks + [long]([double]$handlerResponse.retryAfterSeconds * [TimeSpan]::TicksPerSecond)
            $tokenRefreshNotBefore[$endpoint] = [Math]::Max([long]$tokenRefreshNotBefore[$endpoint], $workItem.NotBeforeTicks)
            return
        }
        if ($action -eq 'return') {
            $itemResult.Result = Write-Output $handlerResponse.returnVar
            setFinal -workItem $workItem -outcome 'Returned'
            return
        }
        if ($action -eq 'returnCollection') {
            setFinal -workItem $workItem -outcome 'Returned' -resultFromCollection
            return
        }
        #'break' (unhandled error under Continue/ContinueQuiet, or a rule that skips the request) and unexpected answers
        setFinal -workItem $workItem -outcome 'Failed' -resultFromCollection
    }

    function processEnvelopeItems {
        #item responses of one envelope (@{ Key; Status; Headers; Body }) -> per-item handling, tracking, missing responses
        param (
            [Parameter(Mandatory)][hashtable]$itemsByKey,
            [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$itemResponses,
            [Parameter(Mandatory)][string]$via,
            [Parameter(Mandatory)][string]$endpoint,
            [Parameter(Mandatory)][string]$batchUri,
            [Parameter(Mandatory)][double]$durationSeconds
        )
        $answered = @{}
        foreach ($itemResponse in $itemResponses) {
            $key = [string]$itemResponse.Key
            $workItem = $itemsByKey[$key]
            if ($null -eq $workItem -or $answered.ContainsKey($key)) { continue }
            $answered[$key] = $true
            $results[$workItem.Id].Via = $via
            $itemStatus = [int]$itemResponse.Status
            if ($null -ne $batchItemTracking) {
                $null = $batchItemTracking.Add([PSCustomObject]@{
                        CurrentTask                          = $workItem.CurrentTask
                        TargetEndpoint                       = $endpoint
                        Uri                                  = $workItem.Uri
                        Method                               = $workItem.Method
                        TryCounter                           = $workItem.TryCounter
                        TryCounterUnexpectedError            = $workItem.UnexpectedErrorCount
                        TryCounterConnectionRelatedError     = 0
                        RetryAuthorizationFailedCounter      = $(if ($workItem.RetryState.AuthorizationFailed) { $workItem.RetryState.AuthorizationFailed } else { $null })
                        RestartDueToDuplicateNextlinkCounter = $workItem.DuplicateLinkRestarts
                        TimeStamp                            = (Get-Date -Format 'yyyyMMddHHmmssfff')
                        Duration                             = $durationSeconds
                        StatusCode                           = $itemStatus
                        StatusCodePhrase                     = $(try { [string][System.Net.HttpStatusCode]$itemStatus } catch { 'n/a' })
                        RawException                         = $null
                        BatchItemId                          = $workItem.Id
                        BatchRound                           = $round
                        BatchUri                             = $batchUri
                        Via                                  = $via
                    })
            }
            processItemResponse -workItem $workItem -status $itemStatus -headers $itemResponse.Headers -body $itemResponse.Body -endpoint $endpoint
        }
        foreach ($key in $itemsByKey.Keys) {
            if (-not $answered.ContainsKey($key)) {
                $workItem = $itemsByKey[$key]
                $workItem.MissingResponseCount++
                debugAzAPICallBatch -debugMessage "[$($workItem.Id)] no response in the envelope (#$($workItem.MissingResponseCount))"
                if ($workItem.MissingResponseCount -ge 2) { $workItem.ForceSingle = $true }
            }
        }
    }

    function useEnvelopeFallback {
        #a failed envelope: its requests are sent one by one (or fail with -noFallback)
        param ([Parameter(Mandatory)][object[]]$chunk, [Parameter(Mandatory)][string]$what, [Parameter(Mandatory)][string]$reason, [Parameter(Mandatory)][bool]$fallbackToSingleCalls)
        Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $currentTask - $what envelope failed ($reason) - $(if ($fallbackToSingleCalls) { 'sending its requests one by one' } else { 'requests fail (-noFallback)' })" -logMessageForegroundColor 'Yellow'
        foreach ($workItem in $chunk) {
            if (-not $fallbackToSingleCalls) {
                stopOrFail -workItem $workItem -reason "$what envelope failed ($reason)"
            }
            else {
                $workItem.ForceSingle = $true
            }
        }
    }

    function getEnvelopeKeys {
        #per-chunk keys '0'..'n'; caller ids are never sent, so they cannot make the envelope invalid
        param ([Parameter(Mandatory)][object[]]$chunk)
        $itemsByKey = @{}
        for ($i = 0; $i -lt $chunk.Count; $i++) {
            $itemsByKey["$i"] = $chunk[$i]
            if ($chunk[$i].NextIsPage) { $chunk[$i].NextIsPage = $false } else { $chunk[$i].TryCounter++ }
        }
        return $itemsByKey
    }

    function invokeGraphEnvelope {
        #sends up to 20 Microsoft Graph requests in one $batch envelope
        param ([Parameter(Mandatory)][string]$version, [Parameter(Mandatory)][object[]]$chunk, [Parameter(Mandatory)][bool]$fallbackToSingleCalls)
        $versionRoot = "$graphUrl/$version"
        $itemsByKey = getEnvelopeKeys -chunk $chunk
        $envelopeRequests = foreach ($key in ($itemsByKey.Keys | Sort-Object { [int]$_ })) {
            $workItem = $itemsByKey[$key]
            $envelopeRequest = [ordered]@{ id = $key; method = $workItem.Method; url = $workItem.Uri.Substring($versionRoot.Length) }
            $itemHeaders = [ordered]@{}
            if ($workItem.ConsistencyLevel) { $itemHeaders.ConsistencyLevel = $workItem.ConsistencyLevel }
            if ($workItem.Body) { $itemHeaders.'Content-Type' = 'application/json' }
            if ($itemHeaders.Count -gt 0) { $envelopeRequest.headers = $itemHeaders }
            $requestJson = $envelopeRequest | ConvertTo-Json -Depth 5 -Compress
            if ($workItem.Body) {
                #the caller's JSON body is embedded as is (no ConvertFrom-Json/ConvertTo-Json round trip that could change values)
                $requestJson = $requestJson.Substring(0, $requestJson.Length - 1) + ',"body":' + ([string]$workItem.Body).Trim() + '}'
            }
            $requestJson
        }
        $envelopeCall = @{
            AzAPICallConfiguration = $AzAPICallConfiguration
            uri                    = "$versionRoot/`$batch"
            method                 = 'POST'
            body                   = '{"requests":[' + (@($envelopeRequests) -join ',') + ']}'
            listenOn               = 'Content'
            noPaging               = $true
            unhandledErrorAction   = 'ContinueQuiet'
            currentTask            = "AzAPICallBatch envelope: Microsoft Graph $version `$batch ($($chunk.Count) requests, round $round) [$currentTask]"
            #the envelope carries reads only: the error handler may retry it on a 503/504 like a GET
            internalCallInfo       = @{ ReadOnlyEnvelope = $true }
        }
        $envelope = $null
        $envelopeError = $null
        $envelopeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $envelope = AzAPICall @envelopeCall
        }
        catch {
            $envelopeError = $_.Exception.Message
        }
        $envelopeStopwatch.Stop()

        if ($null -eq $envelope -or $envelope -is [string] -or $null -eq $envelope.PSObject.Properties['responses']) {
            $reason = if ($envelopeError) { $envelopeError } elseif ($envelope -is [string]) { "unexpected response '$envelope'" } else { 'no response' }
            useEnvelopeFallback -chunk $chunk -what "Microsoft Graph `$batch" -reason $reason -fallbackToSingleCalls $fallbackToSingleCalls
            return
        }
        $itemResponses = @(foreach ($response in @($envelope.responses)) { @{ Key = $response.id; Status = $response.status; Headers = $response.headers; Body = $response.body } })
        processEnvelopeItems -itemsByKey $itemsByKey -itemResponses $itemResponses -via 'GraphBatch' -endpoint 'MicrosoftGraph' -batchUri $envelopeCall.uri -durationSeconds $envelopeStopwatch.Elapsed.TotalSeconds
    }

    function getRawResponseParts {
        #status, parsed content and selected headers of a response returned by AzAPICall -listenOn Raw
        param ($response)
        $parts = @{ Status = $null; Content = $null; ParseError = $null; Location = $null; RetryAfter = $null }
        if ($null -eq $response -or $response -is [string] -or -not $response.PSObject.Properties['StatusCode']) { return $parts }
        $parts.Status = [int]$response.StatusCode
        if ($response.Headers) {
            foreach ($headerName in @($response.Headers.Keys)) {
                if ($headerName -eq 'Location') { $parts.Location = @($response.Headers[$headerName])[0] }
                if ($headerName -eq 'Retry-After') { $parts.RetryAfter = @($response.Headers[$headerName])[0] }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($response.Content)) {
            try { $parts.Content = $response.Content | ConvertFrom-Json -ErrorAction Stop }
            catch { $parts.ParseError = $_.Exception.Message }
        }
        return $parts
    }

    function invokeARMBatchPolling {
        #polls an asynchronous ARM /batch result (202 + Location); returns @{ Items } or @{ Failure }
        param ([Parameter(Mandatory)][string]$location, $retryAfter, [Parameter(Mandatory)][double]$timeoutSeconds)
        $linkIssue = azAPICallGetNextLinkIssue -uri "$armUrl/batch?api-version=2020-06-01" -nextUri $location -method 'GET' -AzAPICallConfiguration $AzAPICallConfiguration
        if ($linkIssue) { return @{ Failure = "polling location not followed: $linkIssue" } }
        $waitedSeconds = 0.0
        $firstWait = 2.0
        $retryAfterNumber = 0.0
        #culture independent ('0.5' is half a second also where the decimal separator is a comma); only finite values count
        if ([double]::TryParse([string]$retryAfter, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$retryAfterNumber) -and [double]::IsFinite($retryAfterNumber) -and $retryAfterNumber -ge 0) { $firstWait = [Math]::Min(2.0, $retryAfterNumber) }
        if ($firstWait -gt 0) { Start-Sleep -Milliseconds ([int]($firstWait * 1000)); $waitedSeconds += $firstWait }
        $pollWaits = @(1, 2, 3)
        $pollCount = 0
        $pollCall = @{
            AzAPICallConfiguration = $AzAPICallConfiguration
            method                 = 'GET'
            listenOn               = 'Raw'
            noPaging               = $true
            unhandledErrorAction   = 'ContinueQuiet'
            currentTask            = "AzAPICallBatch envelope: ARM /batch result (round $round) [$currentTask]"
        }
        while ($true) {
            $poll = getRawResponseParts -response (AzAPICall @pollCall -uri $location)
            if ($poll.Status -eq 202) {
                if ($waitedSeconds -ge $timeoutSeconds) { return @{ Failure = "no result after $timeoutSeconds seconds" } }
                $pollWait = if ($pollCount -lt $pollWaits.Count) { $pollWaits[$pollCount] } else { 5 }
                $pollCount++
                Start-Sleep -Seconds $pollWait
                $waitedSeconds += $pollWait
                continue
            }
            if ($poll.Status -ne 200 -or $null -eq $poll.Content) { return @{ Failure = "polling returned $(if ($poll.Status) { $poll.Status } else { 'no response' }) $($poll.ParseError)" } }
            $items = [System.Collections.ArrayList]@()
            $pageContent = $poll.Content
            $pageCount = 0
            while ($true) {
                foreach ($item in @($pageContent.value) + @($pageContent.responses)) { if ($null -ne $item) { $null = $items.Add($item) } }
                if (-not $pageContent.nextLink -or $pageCount -ge 50) { break }
                $linkIssue = azAPICallGetNextLinkIssue -uri $location -nextUri $pageContent.nextLink -method 'GET' -AzAPICallConfiguration $AzAPICallConfiguration
                if ($linkIssue) { return @{ Failure = "result page not followed: $linkIssue" } }
                $pageCount++
                $page = getRawResponseParts -response (AzAPICall @pollCall -uri $pageContent.nextLink)
                if ($page.Status -ne 200 -or $null -eq $page.Content) { return @{ Failure = "result page returned $(if ($page.Status) { $page.Status } else { 'no response' })" } }
                $pageContent = $page.Content
            }
            return @{ Items = @($items) }
        }
    }

    function invokeARMEnvelope {
        #sends ARM GET requests in one /batch envelope (undocumented API: failures fall back and feed the circuit breaker)
        param ([Parameter(Mandatory)][object[]]$chunk, [Parameter(Mandatory)][bool]$fallbackToSingleCalls, [Parameter(Mandatory)][double]$pollTimeoutSeconds)
        $itemsByKey = getEnvelopeKeys -chunk $chunk
        $envelopeRequests = foreach ($key in ($itemsByKey.Keys | Sort-Object { [int]$_ })) {
            $workItem = $itemsByKey[$key]
            $requestJson = [ordered]@{ httpMethod = $workItem.Method; name = $key; url = $workItem.Uri } | ConvertTo-Json -Compress
            if ($workItem.Body) {
                #the caller's JSON body is embedded as is (no ConvertFrom-Json/ConvertTo-Json round trip that could change values)
                $requestJson = $requestJson.Substring(0, $requestJson.Length - 1) + ',"content":' + ([string]$workItem.Body).Trim() + '}'
            }
            $requestJson
        }
        $envelopeCall = @{
            AzAPICallConfiguration = $AzAPICallConfiguration
            uri                    = "$armUrl/batch?api-version=2020-06-01"
            method                 = 'POST'
            body                   = '{"requests":[' + (@($envelopeRequests) -join ',') + ']}'
            listenOn               = 'Raw'
            noPaging               = $true
            unhandledErrorAction   = 'ContinueQuiet'
            currentTask            = "AzAPICallBatch envelope: ARM /batch ($($chunk.Count) requests, round $round) [$currentTask]"
            #the envelope carries reads only: the error handler may retry it on a 503/504 like a GET
            internalCallInfo       = @{ ReadOnlyEnvelope = $true }
        }
        $envelopeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $failure = $null
        $armItems = $null
        try {
            $envelope = getRawResponseParts -response (AzAPICall @envelopeCall)
            if ($envelope.Status -eq 200 -and $null -ne $envelope.Content) {
                if ($null -ne $envelope.Content.PSObject.Properties['responses']) { $armItems = @($envelope.Content.responses) }
                elseif ($null -ne $envelope.Content.PSObject.Properties['value']) { $armItems = @($envelope.Content.value) }
                else { $failure = 'unexpected response shape' }
            }
            elseif ($envelope.Status -eq 202 -and $envelope.Location) {
                $polled = invokeARMBatchPolling -location $envelope.Location -retryAfter $envelope.RetryAfter -timeoutSeconds $pollTimeoutSeconds
                if ($polled.Failure) { $failure = $polled.Failure } else { $armItems = $polled.Items }
            }
            else {
                $failure = "status $(if ($envelope.Status) { $envelope.Status } else { 'n/a' }) $($envelope.ParseError)"
            }
        }
        catch {
            $failure = $_.Exception.Message
        }
        $envelopeStopwatch.Stop()

        if ($failure) {
            #JSON keys that differ only by case in one item's content make the whole envelope unreadable: the content's
            #fault, not ARM /batch's, so it does not count toward switching ARM batching off
            if ($failure -notlike '*different casing*') {
                $batchState.ARMBatchOuterFailures++
                if ($batchState.ARMBatchOuterFailures -ge 2 -and -not $batchState.ARMBatchDisabled) {
                    $batchState.ARMBatchDisabled = $true
                    Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $currentTask - ARM /batch failed $($batchState.ARMBatchOuterFailures) times in a row - ARM batching is switched off for this session; ARM requests are sent one by one" -logMessageForegroundColor 'Yellow'
                }
            }
            useEnvelopeFallback -chunk $chunk -what 'ARM /batch' -reason $failure -fallbackToSingleCalls $fallbackToSingleCalls
            return
        }
        $batchState.ARMBatchOuterFailures = 0
        $itemResponses = @(foreach ($armItem in $armItems) { @{ Key = $armItem.name; Status = $armItem.httpStatusCode; Headers = $armItem.headers; Body = $armItem.content } })
        processEnvelopeItems -itemsByKey $itemsByKey -itemResponses $itemResponses -via 'ARMBatch' -endpoint 'ARM' -batchUri $envelopeCall.uri -durationSeconds $envelopeStopwatch.Elapsed.TotalSeconds
    }
    #endregion helpers

    #region scheduler: rounds until every request is done
    $tokenRefreshNotBefore = @{}    #endpoint -> UTC ticks: its token was rejected; requested again, and its requests sent, from then on
    $tokenRefreshCount = @{}        #endpoint -> token requests since the last success
    $scopeSuccessRound = @{}        #quota scope -> round of the last success
    $scopeBudgetSharedRound = @{}   #quota scope -> round in which its used-up throttle budget was last passed on
    $round = 0
    while ($true) {
        $pending = @($workItems | Where-Object { -not $_.Done })
        if ($pending.Count -eq 0) { break }

        #ready: the request's own wait has passed and its quota scope is not cooling down
        $nowTicks = azAPICallUtcNowTicks
        $ready = [System.Collections.ArrayList]@()
        $earliestWaitMilliseconds = [double]::MaxValue
        foreach ($workItem in $pending) {
            $waitMilliseconds = [Math]::Ceiling(($workItem.NotBeforeTicks - $nowTicks) / [TimeSpan]::TicksPerMillisecond)
            $itemEndpoint = getRouteEndpoint -route (getRoute -workItem $workItem)
            if ($useSharedCooldown -and $itemEndpoint) {
                $throttleScope = azAPICallGetThrottleScope -Uri $workItem.Uri -Method $workItem.Method -TargetEndpoint $itemEndpoint
                $waitMilliseconds = [Math]::Max($waitMilliseconds, (azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope $throttleScope))
            }
            if ($itemEndpoint -and $tokenRefreshNotBefore.ContainsKey($itemEndpoint)) {
                $waitMilliseconds = [Math]::Max($waitMilliseconds, [Math]::Ceiling(($tokenRefreshNotBefore[$itemEndpoint] - $nowTicks) / [TimeSpan]::TicksPerMillisecond))
            }
            if ($waitMilliseconds -le 0) { $null = $ready.Add($workItem) }
            elseif ($waitMilliseconds -lt $earliestWaitMilliseconds) { $earliestWaitMilliseconds = $waitMilliseconds }
        }
        if ($ready.Count -eq 0) {
            if ($throttleSettings.jitterMilliseconds -gt 0) { $earliestWaitMilliseconds += Get-Random -Minimum 0 -Maximum ([int]$throttleSettings.jitterMilliseconds + 1) }
            debugAzAPICallBatch -debugMessage "waiting $([Math]::Round($earliestWaitMilliseconds / 1000, 1)) seconds for $($pending.Count) pending requests"
            Start-Sleep -Milliseconds ([int]$earliestWaitMilliseconds)
            continue
        }

        $round++
        foreach ($endpoint in @($tokenRefreshNotBefore.Keys)) {
            if ($tokenRefreshNotBefore[$endpoint] -gt $nowTicks) { continue }
            Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $currentTask - requesting new bearer token ($endpoint)"
            $null = createBearerToken -targetEndPoint $endpoint -AzAPICallConfiguration $AzAPICallConfiguration
            $tokenRefreshCount[$endpoint] = [int]$tokenRefreshCount[$endpoint] + 1
            $tokenRefreshNotBefore.Remove($endpoint)
        }

        foreach ($routeGroup in @($ready | Group-Object -Property { getRoute -workItem $_ })) {
            $groupItems = @($routeGroup.Group)
            if ($routeGroup.Name -eq 'ARMBatch') {
                #Azure Resource Graph allows a few queries per user and window (default 15 per 5 seconds):
                #send at most that many per round, the others wait for a later round
                $resourceGraphItems = @($groupItems | Where-Object { $_.IsResourceGraph })
                if ($resourceGraphItems.Count -gt $resourceGraphQueriesPerRound) {
                    $deferred = @($resourceGraphItems | Select-Object -Skip $resourceGraphQueriesPerRound)
                    $groupItems = @($groupItems | Where-Object { $_ -notin $deferred })
                }
            }
            #one request alone gains nothing from an envelope (also the long tail of a paged list); except the next page
            #of an Azure Resource Graph query, which stays in an envelope (AzAPICall would restart a query whose skip
            #token repeats from its first page)
            $nextResourceGraphPageAlone = $routeGroup.Name -eq 'ARMBatch' -and $groupItems.Count -eq 1 -and $groupItems[0].IsResourceGraph -and $groupItems[0].Pages -gt 0
            if ($routeGroup.Name -eq 'Single' -or ($groupItems.Count -eq 1 -and -not $nextResourceGraphPageAlone)) {
                foreach ($workItem in $groupItems) {
                    if ($workItem.Pages -gt 0) { invokeTailHandOff -workItem $workItem } else { invokeSingleCall -workItem $workItem }
                }
                continue
            }
            $chunkSize = $maxBatchSize
            if ($routeGroup.Name -like 'GraphBatch:*') { $chunkSize = [Math]::Min($maxBatchSize, 20) }
            $routeEndpoint = getRouteEndpoint -route $routeGroup.Name
            for ($offset = 0; $offset -lt $groupItems.Count; $offset += $chunkSize) {
                $chunk = @($groupItems[$offset..([Math]::Min($offset + $chunkSize, $groupItems.Count) - 1)])
                #an earlier envelope of this round may have changed what is ready:
                #- its token was rejected: the remaining requests wait, too, until it is requested again
                if ($tokenRefreshNotBefore.ContainsKey($routeEndpoint)) { break }
                #- a quota is cooling down (throttled, or the Azure Resource Graph quota is used up): its requests wait for a later
                #  round instead of being sent into it; requests on other quotas are sent
                if ($useSharedCooldown) {
                    $chunk = @($chunk | Where-Object { (azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope (azAPICallGetThrottleScope -Uri $_.Uri -Method $_.Method -TargetEndpoint $routeEndpoint)) -le 0 })
                    if ($chunk.Count -eq 0) { continue }
                }
                if ($routeGroup.Name -eq 'ARMBatch') {
                    if ($batchState.ARMBatchDisabled) {
                        #the circuit breaker tripped in this round: the remaining requests are routed again ('Single') in the next round
                        break
                    }
                    invokeARMEnvelope -chunk $chunk -fallbackToSingleCalls (-not $noFallback) -pollTimeoutSeconds $armBatchPollTimeoutSeconds
                }
                else {
                    invokeGraphEnvelope -version ($routeGroup.Name -replace '^GraphBatch:') -chunk $chunk -fallbackToSingleCalls (-not $noFallback)
                }
            }
        }
    }
    #endregion scheduler

    return $results
}
function azAPICallCleanText {
    #text for an exception message: one line, without control or invisible characters and pipeline logging commands (see Logging)
    param (
        [Parameter()]
        [string]
        $text
    )

    return ($text -replace '\r\n?|[\n\x0B\f\x85\u2028\u2029]', ' ' -replace '[\p{Cc}\p{Cf}-[\t]]' -replace '##(?=(vso)?\[)', '# #' -replace '^(\s*):(?=:)', '$1: ')
}
function azAPICallGetNextLinkIssue {
    #reason why a next page link must not be followed; $null: it can be followed.
    #A link must stay on the host of the request (Azure Resource Manager: also its regional hosts), for a POST also on its path
    param (
        [Parameter(Mandatory)]
        [string]
        $uri,

        [Parameter()]
        [string]
        $nextUri,

        [Parameter()]
        [string]
        $method,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )

    $current = [uri]$uri
    $next = $null
    if ($nextUri -notlike 'https://*' -or -not [uri]::TryCreate($nextUri, [System.UriKind]::Absolute, [ref]$next) -or $next.UserInfo) {
        return 'it is not a valid https uri'
    }
    $ignoreCase = [System.StringComparison]::OrdinalIgnoreCase
    if (-not [string]::Equals($next.Authority, $current.Authority, $ignoreCase)) {
        $armHost = ([string]$AzAPICallConfiguration['azAPIEndpointUrls'].ARM) -replace '^https://'
        foreach ($authority in $current.Authority, $next.Authority) {
            if (-not $armHost -or -not ".$authority".EndsWith(".$armHost", $ignoreCase)) {
                return "it points to another host ('$($next.Authority)')"
            }
        }
    }
    if ($method -notin @('GET', 'HEAD')) {
        #AbsoluteUri and AbsolutePath: the uris as they are sent
        $readOnlyPostKind = azAPICallGetReadOnlyPostKind -uri $current.AbsoluteUri -AzAPICallConfiguration $AzAPICallConfiguration
        if (-not [string]::Equals($next.AbsolutePath.TrimEnd('/'), $current.AbsolutePath.TrimEnd('/'), $ignoreCase)) {
            #a query may continue with the same kind of query elsewhere. Not Resource Graph, which continues with a token in the
            #body and is recognised by the start of its path only
            if (-not $readOnlyPostKind -or $readOnlyPostKind -eq 'ResourceGraph' -or $readOnlyPostKind -ne (azAPICallGetReadOnlyPostKind -uri $next.AbsoluteUri -AzAPICallConfiguration $AzAPICallConfiguration)) {
                return "it points to another address, and a $method sent there could change something"
            }
        }
        elseif (-not $readOnlyPostKind -and $next.AbsoluteUri -eq $current.AbsoluteUri) {
            return "it repeats the request, and the $method would be sent again"
        }
    }
    return $null
}
function azAPICallGetNextPage {
    #detects how a successful response continues; the caller handles duplicates (restart) and follows the result
    #returns @{ kind; uri; body; skipToken; isDuplicate; debugMessage }
    #kind: nextLink | skipToken | odataNextLink | propertiesNextLink | storageNextMarker | none
    param (
        [Parameter()]
        [object]
        $content,

        [Parameter(Mandatory)]
        [string]
        $uri,

        [Parameter()]
        [string]
        $body,

        [Parameter()]
        [bool]
        $isResourceGraph,

        [Parameter()]
        [object]
        $storageResponseXML
    )

    #ARM sometimes writes the default port into the link (https://management.azure.com:443/...): remove it from the host part
    #only (never from the path or query), before the link is compared with the current uri
    $removeDefaultPort = { param([string]$link) $link -replace '^(https://[^/?#:]+):443(?=[/?#]|$)', '$1' }
    $currentUri = & $removeDefaultPort $uri

    if (-not [string]::IsNullOrWhiteSpace($content.nextLink)) {
        $nextUri = & $removeDefaultPort $content.nextLink
        return @{ kind = 'nextLink'; uri = $nextUri; isDuplicate = ($currentUri -eq $nextUri); debugMessage = "nextLink: $nextUri" }
    }

    if ($content.'$skipToken' -and $isResourceGraph) {
        #Azure Resource Graph: the token goes into the request body (options.$skiptoken)
        $nextPage = @{ kind = 'skipToken'; uri = $uri; body = $null; skipToken = $content.'$skipToken'; isDuplicate = $false; debugMessage = "`$skipToken: $($content.'$skipToken')" }
        if ($body) {
            $bodyHt = $body | ConvertFrom-Json -AsHashtable
            if ($bodyHt.options) {
                if ($bodyHt.options.'$skiptoken') {
                    if ($bodyHt.options.'$skiptoken' -eq $content.'$skipToken') {
                        $nextPage.isDuplicate = $true
                        $bodyHt.options.remove('$skiptoken')
                    }
                    else {
                        $bodyHt.options.'$skiptoken' = $content.'$skipToken'
                    }
                }
                else {
                    $bodyHt.options.'$skiptoken' = $content.'$skipToken'
                }
            }
            else {
                $bodyHt.options = @{}
                $bodyHt.options.'$skiptoken' = $content.'$skipToken'
            }
            $nextPage.body = $bodyHt | ConvertTo-Json -Depth 99
        }
        return $nextPage
    }

    if (-not [string]::IsNullOrWhiteSpace($content.'@oData.nextLink')) {
        $nextUri = & $removeDefaultPort $content.'@odata.nextLink'
        return @{ kind = 'odataNextLink'; uri = $nextUri; isDuplicate = ($currentUri -eq $nextUri); debugMessage = "@oData.nextLink: $nextUri" }
    }

    if ($content.properties.nextLink) {
        $nextUri = & $removeDefaultPort $content.properties.nextLink
        return @{ kind = 'propertiesNextLink'; uri = $nextUri; isDuplicate = ($currentUri -eq $nextUri); debugMessage = "nextLink: $nextUri" }
    }

    if ($storageResponseXML.EnumerationResults.NextMarker -is [string] -and $storageResponseXML.EnumerationResults.NextMarker) {
        #Storage XML listings: the opaque marker goes into the 'marker' query parameter (encoded once); other parameters stay
        $marker = $storageResponseXML.EnumerationResults.NextMarker
        $uriParts = $uri -split '\?', 2
        $queryParts = @()
        if ($uriParts.Count -gt 1) { $queryParts = @($uriParts[1] -split '&' | Where-Object { $_ }) }
        $currentMarker = $null
        $currentMarkerPart = $queryParts | Where-Object { $_ -like 'marker=*' } | Select-Object -First 1
        if ($currentMarkerPart) { $currentMarker = [uri]::UnescapeDataString($currentMarkerPart.Substring(7)) }
        $nextQuery = @($queryParts | Where-Object { $_ -notlike 'marker=*' }) + "marker=$([uri]::EscapeDataString($marker))"
        $nextUri = "$($uriParts[0])?$($nextQuery -join '&')"
        return @{ kind = 'storageNextMarker'; uri = $nextUri; isDuplicate = ($currentMarker -ceq $marker); debugMessage = "NextMarker found: $marker" }
    }

    return @{ kind = 'none'; uri = $null; isDuplicate = $false; debugMessage = 'NextLink/skipToken/NextMarker: none' }
}
function azAPICallGetReadOnlyPostKind {
    #kind of a POST that only reads, so that sending it again is safe; $null for any other uri:
    #  'ResourceGraph'  Azure Resource Graph query
    #  'GraphAction'    Microsoft Graph read-only action (getByIds, getMemberGroups, ...)
    #  'ARMAction'      Azure Resource Manager read-only action (policyStates/latest/summarize, getEntities, ...)
    #  'MonitorMetrics' Azure Monitor metrics batch query (metrics:getBatch)
    #  'CostManagementQuery', 'LogAnalyticsQuery', 'KustoQuery' (never in an envelope)
    #Used by AzAPICallBatch (which POSTs travel in envelopes: the first three kinds only), by AzAPICall (a request that got no HTTP
    #response is sent again only if it is a read) and by the error handler (which POSTs are retried on a 503 or 504 by status code).
    #Any other POST, and every PUT, PATCH and DELETE, is treated as a write.
    param (
        [Parameter(Mandatory)]
        [string]
        $uri,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )

    $graphUrl = [string]$AzAPICallConfiguration['azAPIEndpointUrls'].MicrosoftGraph
    $armUrl = [string]$AzAPICallConfiguration['azAPIEndpointUrls'].ARM
    if ($armUrl -and $uri -like "$armUrl/providers/Microsoft.ResourceGraph/*") {
        return 'ResourceGraph'
    }
    $graphReadOnlyActions = @('getByIds', 'getMemberGroups', 'getMemberObjects', 'checkMemberGroups', 'checkMemberObjects')
    if ($graphUrl -and $uri -match "^$([regex]::Escape($graphUrl))/(v1\.0|beta)/[^?#]*/(microsoft\.graph\.)?($($graphReadOnlyActions -join '|'))(\?.*)?$") {
        return 'GraphAction'
    }
    #Cost Management query is a kind of its own below: a read (safe to send again), but AzAPICallBatch does not put it into
    #envelopes (a strict quota of its own; envelopes would not save time)
    $armReadOnlyActionPaths = @(
        '(/[^?#]*)?/providers/Microsoft\.PolicyInsights/policyStates/latest/summarize'
        '/providers/Microsoft\.Management/getEntities'
        '/providers/Microsoft\.Management/serviceGroups/[^/?#]+/listAncestors'
        '/providers/Microsoft\.Carbon/carbonEmissionReports'
    )
    if ($armUrl -and $uri -match "^$([regex]::Escape($armUrl))($($armReadOnlyActionPaths -join '|'))(\?.*)?$") {
        return 'ARMAction'
    }
    if ($armUrl -and $uri -match "^$([regex]::Escape($armUrl))(/[^?#]*)?/providers/Microsoft\.CostManagement/query(\?.*)?$") {
        return 'CostManagementQuery'
    }
    $metricsSuffix = [string]$AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics
    if ($metricsSuffix -and $uri -match "^https://[^/?#]+$([regex]::Escape($metricsSuffix))/subscriptions/[^/?#]+/metrics:getBatch(\?.*)?$") {
        return 'MonitorMetrics'
    }
    $logAnalyticsUrl = [string]$AzAPICallConfiguration['azAPIEndpointUrls'].LogAnalytics
    if ($logAnalyticsUrl -and $uri -match "^$([regex]::Escape($logAnalyticsUrl))/[^?#]+/query(\?.*)?$") {
        return 'LogAnalyticsQuery'
    }
    #Kusto: the query endpoint only; management commands (/rest/mgmt) can write
    $kustoSuffix = [string]$AzAPICallConfiguration['azAPIEndpointUrls'].Kusto
    if ($kustoSuffix -and $uri -match "^https://[^/?#]+$([regex]::Escape($kustoSuffix))/v[12]/rest/query(\?.*)?$") {
        return 'KustoQuery'
    }
    return $null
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
                #Infinity and NaN parse as numbers too: only finite values count
                if ([double]::IsFinite($number) -and $number -ge 0) { $null = $candidates.Add($number) }
            }
            elseif ([DateTimeOffset]::TryParse($headerValue, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) {
                #the clock is read through azAPICallUtcNowTicks, like all throttle timing (tests replace it)
                $now = [DateTimeOffset]::new((azAPICallUtcNowTicks), [TimeSpan]::Zero)
                $null = $candidates.Add([Math]::Max(0.0, ($date - $now).TotalSeconds))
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
    #capped at one day before the cast: a huge value (9999999999, a far-future date) must not overflow [int] and end the call;
    #AzAPICall caps a single wait at maxWaitSeconds anyway
    $maximum = [Math]::Min(86400.0, [double]($candidates | Measure-Object -Maximum).Maximum)
    return [int][Math]::Max(1.0, [Math]::Ceiling($maximum))
}
function azAPICallGetTargetEndpoint {
    #target endpoint of a uri (Storage, MonitorIngest, MonitorMetrics, Kusto, ARM or a regional ARM endpoint, MicrosoftGraph, ...);
    #throws for a host that is not a known endpoint. Used by AzAPICall per attempt and by AzAPICallBatch to validate requests.
    param (
        [Parameter(Mandatory)]
        [string]
        $uri,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )

    $uriSplitted = $uri.split('/')
    #host and port only, without a query or fragment
    $uriSplitted[2] = ($uriSplitted[2] -split '[?#]', 2)[0]
    #the default port written out (ARM uses https://management.azure.com:443/... in some links) is the same host;
    #any other port stays part of the host, which no endpoint matches
    if ($uriSplitted[2] -match '^[^@]+:443$') { $uriSplitted[2] = $uriSplitted[2].Substring(0, $uriSplitted[2].Length - 4) }
    #the host must be a plain DNS name, the same as [uri] reads it: keep this check before any endpoint is matched
    $parsedUri = $null
    $hostAsSent = $null
    if ([uri]::TryCreate($uri, [System.UriKind]::Absolute, [ref]$parsedUri) -and $parsedUri.HostNameType -eq [System.UriHostNameType]::Dns -and -not $parsedUri.UserInfo) {
        $hostAsSent = "$($parsedUri.IdnHost)$(if (-not $parsedUri.IsDefaultPort) { ":$($parsedUri.Port)" })"
    }
    if (-not [string]::Equals($uriSplitted[2], $hostAsSent, [System.StringComparison]::OrdinalIgnoreCase)) {
        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint (the host is not a plain host name): '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
        throw (azAPICallCleanText -text "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'")
    }
    if ($AzAPICallConfiguration['azAPIEndpointUrls'].Storage.where({ -not [string]::IsNullOrWhiteSpace($_) -and [System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($_))" })) {
        return 'Storage'
    }
    #an empty suffix would match every host (-like '*'): without a configured suffix, the endpoint is never matched
    if (-not [string]::IsNullOrWhiteSpace($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngest) -and [System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngest))") {
        return 'MonitorIngest'
    }
    #defined for some clouds only (setAzureEnvironment); without the key, the host is unknown
    if (-not [string]::IsNullOrWhiteSpace($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics) -and $uriSplitted[2] -like "*$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics)") {
        return 'MonitorMetrics'
    }
    if (-not [string]::IsNullOrWhiteSpace($AzAPICallConfiguration['azAPIEndpointUrls'].Kusto) -and [System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($AzAPICallConfiguration['azAPIEndpointUrls'].Kusto))") {
        return 'Kusto'
    }
    if (($AzApiCallConfiguration['azAPIEndpoints']).($uriSplitted[2])) {
        return ($AzApiCallConfiguration['azAPIEndpoints']).($uriSplitted[2])
    }
    if ($uriSplitted[2] -like "*.$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM.replace('https://',''))") {
        $armUriSplitted = $uriSplitted[2].split('.')
        if ($armUriSplitted[0] -in $AzApiCallConfiguration['htParameters'].ARMLocations) {
            if (($AzApiCallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].ARM).replace('https://', '')))) {
                return ($AzApiCallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].ARM).replace('https://', '')))
            }
            throw (azAPICallCleanText -text "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'")
        }
        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
        Logging -preventWriteOutput $true -logMessage "!c712e5a2 Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository)" -logMessageForegroundColor 'Yellow'
        throw (azAPICallCleanText -text "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'")
    }
    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
    Logging -preventWriteOutput $true -logMessage "!ab981d8f Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository)" -logMessageForegroundColor 'Yellow'
    throw (azAPICallCleanText -text "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'")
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
        #ARM /batch envelopes and their results: a scope of their own (each item is metered by ARM per its own scope)
        if ($path -eq '/batch' -or $path -like '/batch/*') { return 'ARMBatch' }
        if ($path -like '*/providers/Microsoft.CostManagement/query*') { return 'ARMCostManagementQuery' }
        $operation = 'W'
        if ($Method -in @('GET', 'HEAD')) { $operation = 'R' }
        elseif ($Method -eq 'DELETE') { $operation = 'D' }
        #POST actions that ARM counts as reads (x-ms-ratelimit-remaining-subscription-reads, measured live)
        elseif ($path -like '*/providers/Microsoft.PolicyInsights/policyStates/latest/summarize') { $operation = 'R' }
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
function AzAPICallErrorHandler {
    #Logging -preventWriteOutput $true -logMessage ' * BuiltIn RuleSet'

    $doRetry = $false
    $defaultErrorInfo = "[AzAPICallErrorHandler $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask try #$($tryCounter); uri:`"$uri`"; return: (StatusCode: '$($actualStatusCode)' ($($actualStatusCodePhrase))) <.code: '$($catchResult.code)'> <.error.code: '$($catchResult.error.code)'> | <.message: '$($catchResult.message)'> <.error.message: '$($catchResult.error.message)'>"

    switch ($uri) {
        #ARM
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)*/providers/Microsoft.PolicyInsights/policyStates/latest/summarize*" } { $getARMPolicyComplianceStates = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)*/providers/Microsoft.Authorization/roleAssignmentScheduleInstances*" } { $getARMRoleAssignmentScheduleInstances = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/providers/Microsoft.Management/managementGroups/*/providers/microsoft.insights/diagnosticSettings*" } { $getARMDiagnosticSettingsMg = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)*/providers/microsoft.insights/diagnosticSettingsCategories*" } { $getARMDiagnosticSettingsResource = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)*/providers/Microsoft.CostManagement/query*" } { $getARMCostManagement = $true }
        #{ $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/*" } { $getARMARG = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/subscriptions/*/providers/Microsoft.Security/pricings*" } { $getARMMDfC = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/subscriptions/*/providers/Microsoft.Security/securescores*" } { $getARMMdFC = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/subscriptions/*/providers/Microsoft.Security/securityContacts*" } { $getARMMdFCSecurityContacts = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/subscriptions/*/providers/Microsoft.Security/settings*" } { $getARMMdFCSecuritySettings = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)*/federatedIdentityCredentials*" } { $getARMManagedIdentityUserAssignedFederatedIdentityCredentials = $true }
        #MicrosoftGraph
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].MicrosoftGraph)/v1.0/applications*" } { $getMicrosoftGraphApplication = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].MicrosoftGraph)/*/groups/*/transitiveMembers/`$count" } { $getMicrosoftGraphGroupMembersTransitiveCount = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].MicrosoftGraph)/v1.0/servicePrincipals/*/getMemberGroups" } { $getMicrosoftGraphServicePrincipalGetMemberGroups = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].MicrosoftGraph)/*/roleManagement/directory/roleAssignmentSchedules*" } { $getMicrosoftGraphRoleAssignmentSchedules = $true }
        { $_ -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].MicrosoftGraph)/*/roleManagement/directory/roleAssignmentScheduleInstances*" } { $getMicrosoftGraphRoleAssignmentScheduleInstances = $true }
    }

    #429 and 529 are throttling whatever their body code says (Microsoft Graph answers some 429s with 'UnknownError'): the throttle rule below takes them
    #(also skipped by the getTenantId and policy compliance rules)
    #a 403 of an access test (-validateAccess) is the answer 'failed', whatever its body code says (Microsoft Graph answers some
    #denied requests with 403 'UnknownError'): the -validateAccess rule below takes it. Other calls keep retrying such a 403
    if ($actualStatusCode -ne 429 -and $actualStatusCode -ne 529 -and -not ($validateAccess -and $actualStatusCode -eq 403) -and ($catchResult.error.code -like '*BadGateway*' -or $actualStatusCodePhrase -like '*BadGateway*' -or $catchResult.error.code -like '*GatewayTimeout*' -or $catchResult.error.code -like '*InvalidGatewayHost*' -or $catchResult.error.code -like '*ServerTimeout*' -or $catchResult.error.code -like '*ServiceUnavailable*' -or $catchResult.code -like '*ServiceUnavailable*' -or $catchResult.error.code -like '*MultipleErrorsOccurred*' -or $catchResult.code -like '*InternalServerError*' -or $catchResult.error.code -like '*InternalServerError*' -or $catchResult.error.code -like '*RequestTimeout*' -or $catchResult.code -like '*RequestTimeout*' -or $catchResult.error.code -like '*UnknownError*' -or $catchResult.error.code -eq 500 -or ($actualStatusCode -eq 500 -and $actualStatusCodePhrase -eq 'InternalServerError') -or $actualStatusCode -eq 502 -or $catchResult.error.code -eq 499)) {
        $maxTries = 15
        if ($tryCounter -gt $maxTries) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit (after $maxTries tries)"
            #Throw 'Error - check the last console output for details'
            $exitMsg = "AzAPICall: exit (after $maxTries tries)"
        }
        else {
            $sleepSeconds = $tryCounter
            if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds -gt $sleepSeconds) {
                $sleepSeconds = $retryAfterSeconds
            }
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: try again in $sleepSeconds second(s)"
            $doRetry = $true
            $response = @{
                action            = 'retry' #break or return or returnCollection or retry
                retryAfterSeconds = $sleepSeconds
            }
            return $response
        }
    }

    if ($catchResult.error.code -like '*ExpiredAuthenticationToken*' -or $catchResult.error.code -like '*Authentication_ExpiredToken*' -or $catchResult.error.code -like '*InvalidAuthenticationToken*' -or $catchResult.error.code -like '*TokenExpired*' -or ($actualStatusCode -eq 401 -and $catchResult.error.code -eq 'AuthenticationFailed')) {
        if ($catchResult.error.code -eq 'InvalidAuthenticationTokenTenant') {
            if ($currentTask -like "getTenantId for subscriptionId '*'") {
                #handeled in #region getTenantId for subscriptionId
            }
            else {
                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - Wrong tenant, skipping this request - break"
                $response = @{
                    action = 'break'
                }
                return $response
            }
        }
        else {
            $sleepSeconds = 3
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: requesting new bearer token ($targetEndpoint) - sleep $sleepSeconds second and try again"
            $doRetry = $true
            #AzAPICall refreshes the token (within its token-refresh budget) and waits
            $response = @{
                action            = 'refreshToken'
                retryAfterSeconds = $sleepSeconds
            }
            return $response
        }
    }

    #region getTenantId for subscriptionId
    #429 and 529 are throttling whatever their body says: this rule, the policy compliance rule and the transient 5xx rule
    #leave them to the throttle rule below
    if ($currentTask -like "getTenantId for subscriptionId '*'" -and $uri -like "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/subscriptions/*" -and $actualStatusCode -ne 429 -and $actualStatusCode -ne 529) {
        Logging -preventWriteOutput $true -logMessage "[AzAPICallErrorHandler $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] $currentTask"
        $return = [System.Collections.ArrayList]@()
        if ($catchResult.error.code -eq 'SubscriptionNotFound' -and $actualStatusCode -eq 404) {
            $null = $return.Add('SubscriptionNotFound Tenant unknown')
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return)'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = $return
            }
            return $response
        }
        elseif ($catchResult.error.code -eq 'AuthorizationFailed' -and $actualStatusCode -eq 403) {
            $null = $return.Add($AzApiCallConfiguration['checkcontext'].tenant.id)
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return)'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = $return
            }
            return $response
        }
        elseif ($catchResult.error.code -eq 'InvalidAuthenticationTokenTenant' -and $actualStatusCode -eq 401) {
            $pattern = "$($AzApiCallConfiguration['azAPIEndpointUrls'].ARM)/subscriptions/(.*?)\?api-version=2020-01-01"
            if ([regex]::Match($uri, $pattern).Groups[1].Value) {
                $ObjectGuid = [System.Guid]::empty
                if ([System.Guid]::TryParse([regex]::Match($uri, $pattern).Groups[1].Value, [System.Management.Automation.PSReference]$ObjectGuid)) {

                    if ($catchResult.error.message -like '*It must match the tenant*') {
                        $patternTenant = "It must match the tenant '$($AzAPICallConfiguration['azAPIEndpointUrls'].IssuerUri)/(.*?)/'"

                        if ([regex]::Match($catchResult.error.message, $patternTenant).Groups[1].Value) {
                            $null = $return.Add([regex]::Match($catchResult.error.message, $patternTenant).Groups[1].Value)
                            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return)'"
                            $response = @{
                                action    = 'return' #break or return or returnCollection
                                returnVar = $return
                            }
                            return $response
                        }
                    }

                    if ($catchResult.error.message -like '*It must match one of the tenants*') {
                        $patternTenants = "It must match one of the tenants '(.*?)'"
                        $result = [regex]::Match($catchResult.error.message, $patternTenants).Groups[1].Value
                        $results = $result -split ','
                        foreach ($resultTenants in $results) {
                            $pattern = "$($AzAPICallConfiguration['azAPIEndpointUrls'].IssuerUri)/(.*?)/"
                            if ([System.Guid]::TryParse([regex]::Match($resultTenants, $pattern).Groups[1].Value, [System.Management.Automation.PSReference]$ObjectGuid)) {
                                $null = $return.Add([regex]::Match($resultTenants, $pattern).Groups[1].Value)
                            }
                        }
                        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return -join ', ')'"
                        $response = @{
                            action    = 'return' #break or return or returnCollection
                            returnVar = $return
                        }
                        return $response
                    }
                }
                else {
                    $null = $return.Add('Tenant unknown')
                    Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return)'"
                    $response = @{
                        action    = 'return' #break or return or returnCollection
                        returnVar = $return
                    }
                    return $response
                }
            }
            else {
                $null = $return.Add("Tenant unknown - unexpected uri '$uri' for currentTask '$currentTask'")
                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return)'"
                $response = @{
                    action    = 'return' #break or return or returnCollection
                    returnVar = $return
                }
                return $response
            }
        }
        else {
            $null = $return.Add('unexpected')
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return '$($return)'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = $return
            }
            return $response
        }
    }
    #endregion getTenantId for subscriptionId

    if ($validateAccess -and ($catchResult.error.code -eq 'Authorization_RequestDenied' -or $actualStatusCode -eq 403 -or $actualStatusCode -eq 400)) {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'failed'" -logMessageForegroundColor 'DarkRed'
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'failed'
        }
        return $response
    }

    elseif (
        $getARMPolicyComplianceStates -and $actualStatusCode -ne 429 -and $actualStatusCode -ne 529 -and (
            $catchResult.error.code -like '*ResponseTooLarge*' -or
            -not $catchResult.error.code
        )
    ) {
        if ($catchResult.error.code -like '*ResponseTooLarge*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: Response too large, skipping this scope - return 'ResponseTooLarge'"
            $response = @{
                action    = 'return' #break or return
                returnVar = 'ResponseTooLarge'
            }
            return $response
        }
        if (-not $catchResult.error.code) {
            #a time-out or a cut-off answer, or a 503/504 without an error code (500 and 502 were retried by the rule above; a closed
            #connection and a body that is not JSON never come here, AzAPICall retries them itself as 'unexpectedError'):
            #this may be transient, so it is tried again twice before the scope is given up as too large
            if (($null -eq $actualStatusCode -or $actualStatusCode -ge 500) -and $tryCounter -lt 3) {
                $sleepSeconds = @(3, 7, 12)[$tryCounter]
                if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds -gt $sleepSeconds) {
                    $sleepSeconds = $retryAfterSeconds
                }
                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: no error code - try again in $sleepSeconds second(s) before handling it like 'Response too large'"
                $response = @{
                    action            = 'retry' #break or return or returnCollection or retry
                    retryAfterSeconds = $sleepSeconds
                }
                return $response
            }
            #seems API now returns null instead of 'ResponseTooLarge'
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: Response empty - handle like 'Response too large', skipping this scope - return 'ResponseTooLarge'"
            $response = @{
                action    = 'return' #break or return
                returnVar = 'ResponseTooLarge'
            }
            return $response
        }
    }

    elseif ($catchResult.error.code -eq 'DisallowedProvider') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: skipping Subscription - return 'DisallowedProvider'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'DisallowedProvider'
        }
        return $response
    }

    elseif ($catchResult.error.message -like '*The offer MS-AZR-0110P is not supported*') {
        #bounded like the transient rule: the answer does not change for ever
        $maxTries = 15
        if ($tryCounter -gt $maxTries) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit (after $maxTries tries)"
            $exitMsg = "AzAPICall: exit (after $maxTries tries)"
        }
        else {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: seems we´re hitting a malicious endpoint .. try again in $tryCounter second(s)"
            $doRetry = $true
            $response = @{
                action            = 'retry' #break or return or returnCollection or retry
                retryAfterSeconds = $tryCounter #AzAPICall waits
            }
            return $response
        }
    }

    #the error codes are part of the condition: any other error of this task (429, AuthorizationFailed, ...) goes to the rules below
    elseif ($currentTask -like 'Getting Resource Properties*' -and ($catchResult.error.code -eq 'ResourceGroupNotFound' -or $catchResult.error.code -eq 'ResourceNotFound')) {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - return 'ResourceOrResourcegroupNotFound'"
        $response = @{
            action    = 'return' #break or return
            returnVar = 'ResourceOrResourcegroupNotFound'
        }
        return $response
    }

    elseif ($catchResult.error.code -eq 'DenyAssignmentAuthorizationFailed') {
        #a deny assignment does not go away by waiting (unlike a role assignment that has not propagated yet, see the next rule):
        #not retried; ends per unhandledErrorAction, as the AuthorizationFailed rule does after its retries
        if ($validateAccess) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'failed'"
            $response = @{
                action    = 'return' #break or return
                returnVar = 'failed'
            }
            return $response
        }
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: denied by a deny assignment (not a missing role) - not retried"
        $exitMsg = 'AzAPICall: exit (denied by a deny assignment)'
    }

    elseif ($catchResult.error.code -like '*AuthorizationFailed*') {
        if ($validateAccess) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'failed'"
            $response = @{
                action    = 'return' #break or return
                returnVar = 'failed'
            }
            return $response
        }
        else {
            #per-invocation budget ($retryState is owned by the caller: AzAPICall)
            $retryState.AuthorizationFailed++
            if ($retryState.AuthorizationFailed -gt $retryAuthorizationFailed) {
                if ($unhandledErrorAction -ne 'ContinueQuiet') {
                    Logging -preventWriteOutput $true -logMessage '- - - - - - - - - - - - - - - - - - - - '
                    Logging -preventWriteOutput $true -logMessage "!1348780b Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository) and provide the following dump" -logMessageForegroundColor 'Yellow'
                    Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: $retryAuthorizationFailed retries failed - EXIT"
                    Logging -preventWriteOutput $true -logMessage 'Parameters:'
                    foreach ($htParameter in ($AzApiCallConfiguration['htParameters'].Keys | Sort-Object)) {
                        Logging -preventWriteOutput $true -logMessage "$($htParameter):$($AzApiCallConfiguration['htParameters'].($htParameter))"
                    }
                }
                #Throw 'Error: check the last console output for details'
                $exitMsg = 'AzAPICall: exit'
            }
            else {
                $doRetry = $true
                if ($retryState.AuthorizationFailed -gt 2) {
                    $sleepSecondsAuthorizationFailed = 5
                    if ($retryState.AuthorizationFailed -gt 3) {
                        $sleepSecondsAuthorizationFailed = 10
                    }
                    $response = @{
                        action            = 'retry' #break or return or returnCollection or retry
                        retryAfterSeconds = $sleepSecondsAuthorizationFailed
                    }
                    return $response
                }

                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: not reasonable, retry #$($retryState.AuthorizationFailed) of $retryAuthorizationFailed"
                $response = @{
                    action = 'retry' #break or return or returnCollection or retry
                }
                return $response
            }
        }
    }

    elseif (($getARMManagedIdentityUserAssignedFederatedIdentityCredentials -and $actualStatusCode -eq 405) -or ($getARMManagedIdentityUserAssignedFederatedIdentityCredentials -and $actualStatusCode -eq 404)) {
        if ($getARMManagedIdentityUserAssignedFederatedIdentityCredentials -and $actualStatusCode -eq 405) {
            #https://learn.microsoft.com/en-us/azure/active-directory/develop/workload-identity-federation-considerations#errors
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: skipping resource Managed Identity - return 'SupportForFederatedIdentityCredentialsNotEnabled'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'SupportForFederatedIdentityCredentialsNotEnabled'
            }
            return $response
        }
        if ($getARMManagedIdentityUserAssignedFederatedIdentityCredentials -and $actualStatusCode -eq 404) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: skipping resource Managed Identity (NotFound) - return 'NotFound'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'NotFound'
            }
            return $response
        }
    }

    elseif (
        $getARMCostManagement -and (
            $catchResult.error.code -eq 404 -or
            $catchResult.error.code -eq 'AccountCostDisabled' -or
            $catchResult.error.code -eq 'SubscriptionCostDisabled' -or
            $catchResult.error.message -like '*does not have any valid subscriptions*' -or
            $catchResult.error.code -eq 'Unauthorized' -or
            ($catchResult.error.code -eq 'NotFound' -and $catchResult.error.message -like '*have valid WebDirect/AIRS offer type*') -or
            ($catchResult.error.code -eq 'NotFound' -and $catchResult.error.message -like 'Cost management data is not supported for subscription(s)*') -or
            ($catchResult.error.code -eq 'NotFound' -and $catchResult.error.message -like '*returns null or empty list for id*') -or
            $catchResult.error.code -eq 'IndirectCostDisabled' -or
            ($catchResult.error.code -eq 'BadRequest' -and $catchResult.error.message -like '*The offer*is not supported*' -and $catchResult.error.message -notlike '*The offer MS-AZR-0110P is not supported*') -or
            ($catchResult.error.code -eq 'BadRequest' -and $catchResult.error.message -like 'Invalid query definition*') -or
            ($catchResult.error.code -eq 'BadRequest' -and $catchResult.error.message -like '*too many subscriptions*')
        )

    ) {
        if ($catchResult.error.code -eq 404) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems Subscriptions was created only recently - skipping"
            $response = @{
                action = 'returnCollection' #break or return or returnCollection
            }
            return $response
        }

        if ($catchResult.error.code -eq 'AccountCostDisabled') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems Access to cost data has been disabled for this Account - skipping CostManagement - return 'AccountCostDisabled'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'AccountCostDisabled'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'SubscriptionCostDisabled') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems Access to cost data has been disabled for this Subscription - skipping CostManagement for this Subscription - return 'SubscriptionCostDisabled'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'SubscriptionCostDisabled'
            }
            return $response
        }

        if ($catchResult.error.message -like '*does not have any valid subscriptions*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems there are no valid Subscriptions present - skipping CostManagement on MG level - return 'NoValidSubscriptions'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'NoValidSubscriptions'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'Unauthorized') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: Unauthorized - handling as exception - return 'Unauthorized'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'Unauthorized'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'BadRequest' -and $catchResult.error.message -like '*The offer*is not supported*' -and $catchResult.error.message -notlike '*The offer MS-AZR-0110P is not supported*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: Unauthorized - handling as exception - return 'OfferNotSupported'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'OfferNotSupported'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'BadRequest' -and $catchResult.error.message -like 'Invalid query definition*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: Unauthorized - handling as exception - return 'InvalidQueryDefinition'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'InvalidQueryDefinition'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'BadRequest' -and $catchResult.error.message -like '*too many subscriptions*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems there are too many Subscriptions present - skipping CostManagement on MG level - return 'tooManySubscriptions'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'tooManySubscriptions'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'NotFound' -and $catchResult.error.message -like '*have valid WebDirect/AIRS offer type*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: handling as exception - return 'NonValidWebDirectAIRSOfferType'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'NonValidWebDirectAIRSOfferType'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'NotFound' -and $catchResult.error.message -like 'Cost management data is not supported for subscription(s)*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: handling as exception - return 'NotFoundNotSupported'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'NotFoundNotSupported'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'NotFound' -and $catchResult.error.message -like '*returns null or empty list for id*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems Subscription is not onboarded to CostManagement yet (new/parked subscription) - skipping - return 'NotFoundNotSupported'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'NotFoundNotSupported'
            }
            return $response
        }

        if ($catchResult.error.code -eq 'IndirectCostDisabled') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: handling as exception - return 'IndirectCostDisabled'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'IndirectCostDisabled'
            }
            return $response
        }
    }

    elseif ($targetEndpoint -eq 'MicrosoftGraph' -and $catchResult.error.code -like '*Request_ResourceNotFound*') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: uncertain object status - skipping - return 'Request_ResourceNotFound'"
        $response = @{
            action    = 'return' #break or return
            returnVar = 'Request_ResourceNotFound'
        }
        return $response
    }

    elseif ($getMicrosoftGraphGroupMembersTransitiveCount -and $catchResult.error.message -like '*count is not currently supported*') {
        $maxTries = 7
        $sleepSec = @(1, 3, 5, 7, 10, 12, 20, 30, 40, 45)[$tryCounter]
        if ($tryCounter -gt $maxTries) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit (after $maxTries tries)"
            #Throw 'Error - check the last console output for details'
            $exitMsg = "AzAPICall: exit (after $maxTries tries)"
        }
        else {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: sleeping $($sleepSec) seconds"
            $doRetry = $true
            $response = @{
                action            = 'retry' #break or return or returnCollection or retry
                retryAfterSeconds = $sleepSec #AzAPICall waits
            }
            return $response
        }

    }

    elseif ($currentTask -eq 'Check AAD UserType' -and $targetEndpoint -eq 'MicrosoftGraph' -and $uri -like '*/v1.0/me?*' -and $catchResult.error.code -like '*Authorization_RequestDenied*') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: cannot get the executing user´s userType information (member/guest) - return 'unknown'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'unknown'
        }
        return $response
    }

    elseif ($getMicrosoftGraphApplication -and $catchResult.error.code -like '*Authorization_RequestDenied*') {
        if ($AzApiCallConfiguration['htParameters'].userType -eq 'Guest') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: skip Application | Guest not enough permissions - return 'skipApplications'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'skipApplications'
            }
            return $response
        }
        else {
            if ($unhandledErrorAction -ne 'ContinueQuiet') {
                Logging -preventWriteOutput $true -logMessage '- - - - - - - - - - - - - - - - - - - - '
                Logging -preventWriteOutput $true -logMessage "!841be622 Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository) and provide the following dump" -logMessageForegroundColor 'Yellow'
                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: EXIT"
                Logging -preventWriteOutput $true -logMessage 'Parameters:'
                foreach ($htParameter in ($AzApiCallConfiguration['htParameters'].Keys | Sort-Object)) {
                    Logging -preventWriteOutput $true -logMessage "$($htParameter):$($AzApiCallConfiguration['htParameters'].($htParameter))"
                }
            }
            #Throw 'Authorization_RequestDenied'
            $exitMsg = 'AzAPICall: Authorization_RequestDenied exit'
        }
    }

    elseif ($AzApiCallConfiguration['htParameters'].userType -eq 'Guest' -and $catchResult.error.code -eq 'Authorization_RequestDenied') {
        #https://docs.microsoft.com/en-us/azure/active-directory/enterprise-users/users-restrict-guest-permissions
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit"
        Logging -preventWriteOutput $true -logMessage 'Tenant seems hardened (AAD External Identities / Guest user access = most restrictive) -> https://docs.microsoft.com/en-us/azure/active-directory/enterprise-users/users-restrict-guest-permissions'
        Logging -preventWriteOutput $true -logMessage "AAD Role 'Directory readers' is required for your Guest User Account!"
        #Throw 'Error - check the last console output for details'
        $exitMsg = 'AzAPICall: Guest_Authorization_RequestDenied exit'
    }

    elseif ($catchResult.error.code -like '*BlueprintNotFound*') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: seems Blueprint definition is gone - skipping - return 'BlueprintNotFound'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'BlueprintNotFound'
        }
        return $response
    }

    elseif (($actualStatusCode -eq 429 -and $catchResult.error.code -eq 'OperationNotAllowed') -or
        $catchResult.error.code -eq 'ResourceRequestsThrottled' -or
        $catchResult.error.code -eq 429 -or
        $catchResult.error.code -eq 'RateLimiting' -or
        $catchResult.code -eq 'TooManyRequests' -or
        $actualStatusCode -eq 429 -or
        #529: Azure Monitor metrics batch API (metrics:getBatch) is overloaded; Microsoft asks for an exponential backoff
        $actualStatusCode -eq 529
    ) {
        $doRetry = $true
        #estimated wait (pre-2.0.0 formulas); used when the response carries no Retry-After or honourRetryAfter is off
        $sleepSeconds = 10
        if ($actualStatusCode -eq 529) {
            #exponential: 2, 4, 8, 16, 32, then 60 seconds (the exponent is capped: 2^31 would overflow [int])
            $sleepSeconds = [int][Math]::Min(60.0, [Math]::Pow(2.0, [double][Math]::Min(6, [Math]::Max(1, [int]$tryCounter))))
            $throttleRuleId = '5b29e7a1'
        }
        elseif ($actualStatusCode -eq 429 -and $catchResult.error.code -eq 'OperationNotAllowed') {
            $sleepSeconds = ($sleepSeconds + $tryCounter)
            $throttleRuleId = '08c926e7'
        }
        elseif ($catchResult.error.code -eq '429' -or $catchResult.error.code -eq 429 -or $actualStatusCode -eq 429) {
            if ($catchResult.error.message -like '*60 seconds*') {
                $sleepSeconds = (60 + $tryCounter)
            }
            else {
                $sleepSeconds = ($sleepSeconds + ($tryCounter * 10))
            }
            $throttleRuleId = '83f5e825'
        }
        elseif ($catchResult.error.code -eq 'ResourceRequestsThrottled' -or $catchResult.error.code -eq 'RateLimiting' -or $catchResult.code -eq 'TooManyRequests') {
            $sleepSeconds = (4 + ($tryCounter * 5))
            $throttleRuleId = '1cc3d413'
        }
        else {
            $sleepSeconds = ($sleepSeconds + $tryCounter)
            $throttleRuleId = '2b0e9fba'
        }
        $sleepSource = 'estimated'
        if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds) {
            $sleepSeconds = $retryAfterSeconds
            $sleepSource = 'Retry-After'
        }
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: throttled! ($throttleRuleId) sleeping $sleepSeconds seconds ($sleepSource)"
        #AzAPICall waits (and shares the wait with other calls on the same quota)
        $response = @{
            action            = 'retry' #break or return or returnCollection or retry
            retryAfterSeconds = $sleepSeconds
            throttled         = $true
        }
        return $response
    }

    elseif (
        (($getMicrosoftGraphRoleAssignmentSchedules) -and (
            ($catchResult.error.code -eq 'ResourceNotOnboarded') -or
            ($catchResult.error.code -eq 'TenantNotOnboarded') -or
            ($catchResult.error.code -eq 'InvalidResourceType') -or
            ($catchResult.error.code -eq 'InvalidResource')
        ) -or ($getMicrosoftGraphRoleAssignmentScheduleInstances -and $catchResult.error.code -eq 'InvalidResource')
                        )
    ) {
        if ($catchResult.error.code -eq 'ResourceNotOnboarded') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'ResourceNotOnboarded'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'ResourceNotOnboarded'
            }
            return $response
        }
        if ($catchResult.error.code -eq 'TenantNotOnboarded') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'TenantNotOnboarded'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'TenantNotOnboarded'
            }
            return $response
        }
        if ($catchResult.error.code -eq 'InvalidResourceType') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'InvalidResourceType'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'InvalidResourceType'
            }
            return $response
        }
        if ($catchResult.error.code -eq 'InvalidResource') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: return 'InvalidResource'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'InvalidResource'
            }
            return $response
        }
    }

    elseif ($getARMRoleAssignmentScheduleInstances -and ($actualStatusCode -eq 400 -or $actualStatusCode -eq 500)) {

        if ($catchResult.error.code -eq 'AadPremiumLicenseRequired') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: skipping - return 'AadPremiumLicenseRequired'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'AadPremiumLicenseRequired'
            }
            return $response
        }
        else {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: skipping - return 'RoleAssignmentScheduleInstancesError'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'RoleAssignmentScheduleInstancesError'
            }
            return $response
        }
    }

    elseif ($getARMDiagnosticSettingsMg -and $catchResult.error.code -eq 'InvalidResourceType') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: skipping - return 'InvalidResourceType'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'InvalidResourceType'
        }
        return $response
    }

    elseif ($catchResult.error.code -eq 'InsufficientPermissions' -or $catchResult.error.code -eq 'ClientCertificateValidationFailure' -or $catchResult.error.code -eq 'GatewayAuthenticationFailed' -or $catchResult.message -eq 'An error has occurred.' -or $catchResult.error.code -eq 'GeneralError') {
        $maxTries = 7
        $sleepSec = @(1, 3, 5, 7, 10, 12, 20, 30, 40, 45)[$tryCounter]
        if ($tryCounter -gt $maxTries) {
            #Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit"
            $exitMsg = "AzAPICall: exit (after $maxTries tries)"
            #Throw 'Error - check the last console output for details'
        }
        else {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: sleeping $($sleepSec) seconds"
            $doRetry = $true
            $response = @{
                action            = 'retry' #break or return or returnCollection or retry
                retryAfterSeconds = $sleepSec #AzAPICall waits
            }
            return $response
        }
    }

    elseif (($getARMMDfC -or $getARMMdFCSecurityContacts -or $getARMMdFCSecuritySettings) -and $catchResult.error.code -eq 'Subscription Not Registered') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: skipping Subscription - return 'SubscriptionNotRegistered'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'SubscriptionNotRegistered'
        }
        return $response
    }

    elseif ($getARMMdFCSecurityContacts -and $actualStatusCode -eq 400) {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: invalid MDfC Security Contacts configuration - return 'azgvzerrorMessage_$($catchResult.error.message)'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = "azgvzerrorMessage_$($catchResult.error.message)"
        }
        return $response
    }

    elseif ($getARMDiagnosticSettingsResource -and (
            ($catchResult.error.code -like '*ResourceNotFound*') -or
            ($catchResult.code -like '*ResourceNotFound*') -or
            ($catchResult.error.code -like '*ResourceGroupNotFound*') -or
            ($catchResult.code -like '*ResourceGroupNotFound*') -or
            ($catchResult.code -eq 'ResourceTypeNotSupported') -or
            ($catchResult.code -eq 'ResourceProviderNotSupported') -or
            ($catchResult.message -like '*invalid character*') -or
            ($actualStatusCode -eq 404 -and $catchResult.error.code -eq 'InvalidResourceType') #microsoft.datafactory/datafactories
        )
    ) {
        if (($actualStatusCode -eq 404 -and $catchResult.error.code -eq 'InvalidResourceType') -or $catchResult.message -like '*invalid character*' -or $catchResult.error.code -like '*ResourceNotFound*' -or $catchResult.code -like '*ResourceNotFound*' -or $catchResult.error.code -like '*ResourceGroupNotFound*' -or $catchResult.code -like '*ResourceGroupNotFound*') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: The resourceId '$($resourceId)' will be skipped - return 'skipResource'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'skipResource'
            }
            return $response
        }

        if ($catchResult.code -eq 'ResourceTypeNotSupported' -or $catchResult.code -eq 'ResourceProviderNotSupported') {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: return 'ResourceTypeOrResourceProviderNotSupported'"
            $response = @{
                action    = 'return' #break or return or returnCollection
                returnVar = 'ResourceTypeOrResourceProviderNotSupported'
            }
            return $response
        }
    }

    elseif ($getMicrosoftGraphServicePrincipalGetMemberGroups -and $catchResult.error.code -like '*Directory_ResultSizeLimitExceeded*') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: maximum number of groups exceeded, skipping; docs: https://docs.microsoft.com/pt-br/previous-versions/azure/ad/graph/api/functions-and-actions#getmembergroups-get-group-memberships-transitive-- - return 'Directory_ResultSizeLimitExceeded'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'Directory_ResultSizeLimitExceeded'
        }
        return $response
    }

    elseif ($catchResult.error.code -eq 'RoleDefinitionDoesNotExist') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: RBAC RoleDefinition does not exist - return 'RoleDefinitionDoesNotExist'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'RoleDefinitionDoesNotExist'
        }
        return $response
    }

    elseif ($catchResult.error.code -eq 'ClassicAdministratorListFailed') {
        Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: ClassicAdministrators not applicable - return 'ClassicAdministratorListFailed'"
        $response = @{
            action    = 'return' #break or return or returnCollection
            returnVar = 'ClassicAdministratorListFailed'
        }
        return $response
    }

    elseif ($targetEndPoint -eq 'Kusto' -and ($actualStatusCode -eq '401' -or $actualStatusCode -eq 401)) {
        $maxTries = 7
        if ($tryCounter -gt $maxTries) {
            #Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit"
            $exitMsg = "AzAPICall: exit (requesting new bearer token '$targetEndpoint' ($targetCluster) - max retry of '$maxTries' reached)"
            #Throw 'Error - check the last console output for details'
        }
        else {
            $sleepSeconds = 2
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: requesting new bearer token '$targetEndpoint' ($targetCluster) - sleep $sleepSeconds seconds and try again (max retry: $maxTries)"
            $doRetry = $true
            #AzAPICall refreshes the Kusto token for $targetCluster; Kusto keeps its own limit
            $response = @{
                action            = 'refreshToken'
                retryAfterSeconds = $sleepSeconds
                tokenRefreshLimit = $maxTries
            }
            return $response
        }
    }

    #503/504 with a JSON error body that no rule above took (answers without a body, or with a body that is not JSON, are
    #retried below for any method), for reads only: a write sent again could run twice (for example a Logs Ingestion POST).
    #Reads: GET, HEAD, the POSTs listed in azAPICallGetReadOnlyPostKind, and the envelopes of AzAPICallBatch (they carry reads only)
    elseif (($actualStatusCode -eq 503 -or $actualStatusCode -eq 504) -and $catchResult -and $catchResult -isnot [string] -and
        ($method -in @('GET', 'HEAD') -or ($method -eq 'POST' -and ($internalCallInfo.ReadOnlyEnvelope -eq $true -or (azAPICallGetReadOnlyPostKind -uri $uri -AzAPICallConfiguration $AzAPICallConfiguration))))) {
        $maxTries = 15
        if ($tryCounter -gt $maxTries) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: exit (after $maxTries tries)"
            $exitMsg = "AzAPICall: exit (after $maxTries tries)"
        }
        else {
            $sleepSeconds = $tryCounter
            if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds -gt $sleepSeconds) {
                $sleepSeconds = $retryAfterSeconds
            }
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - AzAPICall: try again in $sleepSeconds second(s)"
            $doRetry = $true
            $response = @{
                action            = 'retry' #break or return or returnCollection or retry
                retryAfterSeconds = $sleepSeconds
            }
            return $response
        }
    }

    else {
        if (-not $catchResult.code -and -not $catchResult.error.code -and -not $catchResult.message -and -not $catchResult.error.message -and -not $catchResult -and $tryCounter -lt 6) {
            if ($actualStatusCode -eq 204 -and $getARMCostManagement) {
                $response = @{
                    action = 'returnCollection' #break or return or returnCollection
                }
                return $response
            }
            else {
                $sleepSec = @(3, 7, 12, 20, 30, 45, 60)[$tryCounter]
                if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds -gt $sleepSec) {
                    $sleepSec = $retryAfterSeconds
                }
                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: try again in $sleepSec second(s)"
                $doRetry = $true
                $response = @{
                    action            = 'retry' #break or return or returnCollection or retry
                    retryAfterSeconds = $sleepSec #AzAPICall waits
                }
                return $response
            }
        }
        elseif (-not $catchResult.code -and -not $catchResult.error.code -and -not $catchResult.message -and -not $catchResult.error.message -and $catchResult -and $tryCounter -lt 6) {
            $sleepSec = @(3, 7, 12, 20, 30, 45, 60)[$tryCounter]
            if ($throttleSettings.honourRetryAfter -and $retryAfterSeconds -gt $sleepSec) {
                $sleepSec = $retryAfterSeconds
            }
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: try again in $sleepSec second(s)"
            $doRetry = $true
            $response = @{
                action            = 'retry' #break or return or returnCollection or retry
                retryAfterSeconds = $sleepSec #AzAPICall waits
            }
            return $response
        }
        else {
            if ($unhandledErrorAction -ne 'ContinueQuiet') {
                Logging -preventWriteOutput $true -logMessage '- - - - - - - - - - - - - - - - - - - - '
                Logging -preventWriteOutput $true -logMessage "!f97434b8 Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository) and provide the following dump" -logMessageForegroundColor 'Yellow'
                Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo - (plain : $catchResult) - AzAPICall: $unhandledErrorAction"
                Logging -preventWriteOutput $true -logMessage 'Parameters:'
                foreach ($htParameter in ($AzApiCallConfiguration['htParameters'].Keys | Sort-Object)) {
                    Logging -preventWriteOutput $true -logMessage "$($htParameter):$($AzApiCallConfiguration['htParameters'].($htParameter))"
                }
            }
            if ($getARMCostManagement) {
                Logging -preventWriteOutput $true -logMessage 'If Consumption data is not that important for you, do not use parameter: -DoAzureConsumption (however, please still report the issue - thank you)'
            }
        }
    }

    if ($doRetry -eq $false) {
        if ($unhandledErrorAction -in @('Continue', 'ContinueQuiet')) {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo $exitMsg - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'Green'
            $response = @{
                action = 'break'
            }
            return $response
        }
        else {
            Logging -preventWriteOutput $true -logMessage "$defaultErrorInfo $exitMsg - unhandledErrorAction: $unhandledErrorAction" -logMessageForegroundColor 'DarkRed'
            throw 'Error - check the last console output for details'
        }
    }

}
$script:funcAzAPICallErrorHandler = $function:AzAPICallErrorHandler.ToString()
function azAPICallThrottle {
    #shared throttle cool-down per quota scope ($AzAPICallConfiguration['throttleState']: scope -> UTC ticks)
    #-setSeconds >= 0 publishes 'not before now + setSeconds' (the later time wins)
    #always returns the milliseconds still to wait for the scope (0 = go); never sleeps
    param (
        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration,

        [Parameter(Mandatory)]
        [string]
        $scope,

        [Parameter()]
        [double]
        $setSeconds = -1
    )

    $throttleState = $AzAPICallConfiguration['throttleState']
    if (-not $throttleState) { return 0 }
    $nowTicks = azAPICallUtcNowTicks
    if ($setSeconds -ge 0) {
        $notBeforeTicks = $nowTicks + [long]($setSeconds * [TimeSpan]::TicksPerSecond)
        [System.Threading.Monitor]::Enter($throttleState.SyncRoot)
        try {
            if (-not ([long]$throttleState[$scope] -ge $notBeforeTicks)) {
                $throttleState[$scope] = $notBeforeTicks
            }
        }
        finally {
            [System.Threading.Monitor]::Exit($throttleState.SyncRoot)
        }
    }
    $currentNotBeforeTicks = $throttleState[$scope]
    if (-not $currentNotBeforeTicks) { return 0 }
    $waitMilliseconds = [Math]::Ceiling(([long]$currentNotBeforeTicks - $nowTicks) / [TimeSpan]::TicksPerMillisecond)
    if ($waitMilliseconds -lt 0) { return 0 }
    return $waitMilliseconds
}
function azAPICallUnroll {
    #output contract of AzAPICall in one place: an empty collection emits nothing ($null when assigned),
    #one element emits that element, more elements emit each element (Object[] when assigned)
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [System.Collections.ArrayList]
        $collection
    )

    return [PSCustomObject]$collection
}
function azAPICallUtcNowTicks {
    #the only place AzAPICall reads the clock for throttle cool-downs (tests substitute a fake clock)
    return [DateTime]::UtcNow.Ticks
}
function createBearerToken {

    param (
        [Parameter(Mandatory)]
        [string]
        $targetEndPoint,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration,

        [Parameter()]
        [string]
        $TargetCluster
    )

    if ($targetEndPoint -eq 'Storage') {
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' `"$($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)`" ($(($AzApiCallConfiguration['azAPIEndpointUrls']).StorageAuth))"
    }
    elseif ($targetEndPoint -in @('MonitorIngest', 'MonitorMetrics')) {
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' `"$($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)`" ($(($AzApiCallConfiguration['azAPIEndpointUrls']).("$($targetEndPoint)Auth")))"
    }
    elseif ($targetEndPoint -eq 'Kusto') {
        if (-not $TargetCluster) {
            Logging -preventWriteOutput $true -logMessage " -targetEndPoint: '$targetEndPoint'; -targetCluster undefined: '$TargetCluster'"
            throw " -targetEndPoint: '$targetEndPoint'; -targetCluster undefined: '$TargetCluster'"
        }
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' cluster '$TargetCluster'"
    }
    else {
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' `"$($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)`""
    }

    if (($AzApiCallConfiguration['azAPIEndpointUrls']).$targetEndPoint -or $targetEndPoint -eq 'Kusto') {
        function setBearerAccessToken {
            param (
                [Parameter(Mandatory)]
                [string]
                $createdBearerToken,

                [Parameter(Mandatory)]
                [string]
                $targetEndPoint,

                [Parameter(Mandatory)]
                [object]
                $AzAPICallConfiguration,

                [Parameter()]
                [string]
                $TargetCluster
            )

            if ($targetEndPoint -eq 'Kusto') {
                $AzApiCallConfiguration['htBearerAccessToken'].$TargetCluster = $createdBearerToken
            }
            else {
                $AzApiCallConfiguration['htBearerAccessToken'].$targetEndPoint = $createdBearerToken
            }

            $dateTimeTokenCreated = (Get-Date -Format 'MM/dd/yyyy HH:mm:ss')
            $bearerDetails = getJWTDetails -token $createdBearerToken
            $bearerAccessTokenExpiryDateTime = $bearerDetails.expiryDateTime
            $bearerAccessTokenTimeToExpiry = $bearerDetails.timeToExpiry

            if ($targetEndPoint -eq 'Storage') {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint' ($(($AzApiCallConfiguration['azAPIEndpointUrls']).StorageAuth)): [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
            elseif ($targetEndPoint -in @('MonitorIngest', 'MonitorMetrics')) {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint' ($(($AzApiCallConfiguration['azAPIEndpointUrls']).("$($targetEndPoint)Auth"))): [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
            elseif ($targetEndPoint -eq 'Kusto') {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint' ($TargetCluster): [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
            else {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint': [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
        }

        $azContext = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile.DefaultContext
        try {
            if ($targetEndPoint -eq 'Storage') {
                $tokenRequestEndPoint = ($AzApiCallConfiguration['azAPIEndpointUrls']).StorageAuth
                $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -AzAPICallConfiguration $AzAPICallConfiguration
            }
            elseif ($targetEndPoint -in @('MonitorIngest', 'MonitorMetrics')) {
                #the endpoint url is a host suffix; the token audience is the matching ...Auth url
                $tokenRequestEndPoint = ($AzApiCallConfiguration['azAPIEndpointUrls']).("$($targetEndPoint)Auth")
                $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -AzAPICallConfiguration $AzAPICallConfiguration
            }
            elseif ($targetEndPoint -eq 'Kusto') {
                $tokenRequestEndPoint = $TargetCluster
                $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -targetCluster $TargetCluster -AzAPICallConfiguration $AzAPICallConfiguration
            }
            else {
                try {
                    $tokenRequestEndPoint = ($AzApiCallConfiguration['azAPIEndpointUrls']).$targetEndPoint
                }
                catch {
                    Logging -preventWriteOutput $true -logMessage ' failed "tokenRequestEndPoint" dfc4ced5-695b-4b6f-8ec9-464c1d886322'
                    throw $_
                }

                try {
                    $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                }
                catch {
                    Logging -preventWriteOutput $true -logMessage ' failed "createdBearerToken" 724378c1-37ef-42e2-9a84-16581ee48cf6'
                    throw $_
                }

                try {
                    setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -AzAPICallConfiguration $AzAPICallConfiguration
                }
                catch {
                    Logging -preventWriteOutput $true -logMessage ' failed "setBearerAccessToken" 37bd83b0-0b72-4cd5-ba59-d7b77d2a5d94'
                    throw $_
                }
            }
        }
        catch {
            #sends a request of the OIDC fallback: up to 3 tries on a temporary failure (no answer, 408, 429, 5xx), then the error message.
            #A failed Invoke-RestMethod keeps its request in the error (also in $Error): the Authorization header is removed at once, as
            #AzAPICall does for its own requests. The request is already disposed then: its body can no longer be read, nor changed.
            #-Debug:$false: with -Debug (or DebugPreference 'Continue'), Invoke-RestMethod would print the tokens
            $invokeOidcRequest = {
                param([hashtable]$requestParameters, [string]$errorMessage)
                $maxTries = 3
                for ($try = 1; $try -le $maxTries; $try++) {
                    try {
                        return Invoke-RestMethod @requestParameters -ErrorAction Stop -Debug:$false
                    }
                    catch {
                        $errorRecord = $_
                        $response = if ($errorRecord.Exception -is [Microsoft.PowerShell.Commands.HttpResponseException]) { $errorRecord.Exception.Response }
                        $requestMessages = @($errorRecord.TargetObject)
                        if ($response) { $requestMessages += $response.RequestMessage }
                        foreach ($requestMessage in $requestMessages) {
                            if ($requestMessage -is [System.Net.Http.HttpRequestMessage]) {
                                $null = $requestMessage.Headers.Remove('Authorization')
                            }
                        }
                        $statusCode = if ($response) { [int]$response.StatusCode } else { 0 }
                        $isTemporary = $statusCode -eq 0 -or $statusCode -in @(408, 429) -or $statusCode -ge 500
                        if (-not $isTemporary -or $try -eq $maxTries) {
                            Logging -preventWriteOutput $true -logMessage " -ERROR: $errorMessage" -logMessageWriteMethod 'Error'
                            throw "Error - $errorMessage"
                        }
                        Logging -preventWriteOutput $true -logMessage " $errorMessage - try $try of $maxTries failed ($(if ($statusCode) { $statusCode } else { 'no response' })); trying again"
                        Start-Sleep -Seconds (2 * $try)
                    }
                }
            }

            function createBearerTokenFromLoginEndPoint {
                param (
                    [Parameter(Mandatory)]
                    [string]
                    $TokenRequestEndPoint,

                    [Parameter(Mandatory)]
                    $Token,

                    [Parameter(Mandatory)]
                    $CodeRunPlatform,

                    [Parameter(Mandatory)]
                    [object]
                    $AzAPICallConfiguration
                )

                $loginUri = "$(($AzApiCallConfiguration['azAPIEndpointUrls']).Login)/$(($AzApiCallConfiguration['checkContext']).Tenant.Id)/oauth2/v2.0/token"

                if ($CodeRunPlatform -eq 'GitHubActions') {
                    $body = "scope=$($TokenRequestEndPoint)/.default&client_id=$(($AzApiCallConfiguration['checkContext']).Account.Id)&grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=$(([System.Net.WebUtility]::UrlEncode($Token.Value)))"
                }
                elseif ($CodeRunPlatform -eq 'AzureDevOps') {
                    $body = "scope=$($TokenRequestEndPoint)/.default&client_id=$(($AzApiCallConfiguration['checkContext']).Account.Id)&grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=$($Token)"
                }
                else {
                    Logging -preventWriteOutput $true -logMessage " -ERROR: OIDC - Unknown codeRunPlatform '$CodeRunPlatform'" -logMessageWriteMethod 'Error'
                    throw "Error - OIDC - Unknown codeRunPlatform '$CodeRunPlatform'"
                }

                $bearerToken = & $invokeOidcRequest @{ Uri = $loginUri; Method = 'POST'; Body = $body; ContentType = 'application/x-www-form-urlencoded' } "OIDC - Failed to get Bearer Token from Login endpoint '$loginUri'"

                <# Output the token
                $payloadBearerToken = ($bearerToken.access_token -split '\.')[1]
                if (($payloadBearerToken.Length % 4) -ne 0) {
                    $payloadBearerToken = $payloadBearerToken.PadRight($payloadBearerToken.Length + 4 - ($payloadBearerToken.Length % 4), '=')
                }
                [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($payloadBearerToken)) | ConvertFrom-Json | ConvertTo-Json
                #>

                return $bearerToken.access_token
            }

            if (($AzApiCallConfiguration['htParameters']).codeRunPlatform -eq 'GitHubActions') {
                if (($AzApiCallConfiguration['htParameters']).accountType -eq 'ClientAssertion') {
                    if ($_ -like '*AADSTS700024*' -or $_ -like '*ClientAssertionCredential authentication failed*') {
                        Logging -preventWriteOutput $true -logMessage " Running on '$(($AzApiCallConfiguration['htParameters']).codeRunPlatform)' OIDC accountType: '$(($AzApiCallConfiguration['htParameters']).accountType)' - Getting Bearer Token from Login endpoint '$(($AzApiCallConfiguration['azAPIEndpointUrls']).Login)'"

                        $audience = ($AzApiCallConfiguration['azAPIEndpointUrls']).TokenExchangeAudience
                        $url = '{0}&audience={1}' -f $ENV:ACTIONS_ID_TOKEN_REQUEST_URL, $audience
                        $gitHubJWT = & $invokeOidcRequest @{ Uri = $url; Headers = @{ Authorization = ('bearer {0}' -f $ENV:ACTIONS_ID_TOKEN_REQUEST_TOKEN) } } 'OIDC GH - Could not get OIDC token from GitHub'

                        $createBearerTokenFromLoginEndPointSplat = @{
                            'TokenRequestEndPoint'   = $tokenRequestEndPoint
                            'AzAPICallConfiguration' = $AzAPICallConfiguration
                            'Token'                  = $gitHubJWT
                            'CodeRunPlatform'        = $(($AzApiCallConfiguration['htParameters']).codeRunPlatform)
                        }
                        $createdBearerToken = (createBearerTokenFromLoginEndPoint @createBearerTokenFromLoginEndPointSplat)
                        Start-Sleep -Seconds 2
                        setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -targetCluster $TargetCluster -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage " -ERROR: OIDC GH - Not 'ClientAssertionCredential authentication failed'. `$_: $($_)"
                        $dumpErrorProcessingNewBearerToken = $true
                    }
                }
                else {
                    $dumpErrorProcessingNewBearerToken = $true
                }
            }
            elseif (($AzApiCallConfiguration['htParameters']).codeRunPlatform -eq 'AzureDevOps') {
                if (($AzApiCallConfiguration['htParameters']).accountType -eq 'ClientAssertion') {
                    if ($_ -like '*AADSTS700024*' -or $_ -like '*ClientAssertionCredential authentication failed*') {
                        Logging -preventWriteOutput $true -logMessage " Running on '$(($AzApiCallConfiguration['htParameters']).codeRunPlatform)' OIDC accountType: '$(($AzApiCallConfiguration['htParameters']).accountType)' - Getting Bearer Token from Login endpoint '$(($AzApiCallConfiguration['azAPIEndpointUrls']).Login)'"

                        #region get token
                        if (-not $env:SYSTEM_ACCESSTOKEN -or [string]::IsNullOrWhiteSpace($env:SYSTEM_ACCESSTOKEN)) {
                            Logging -preventWriteOutput $true -logMessage "-ERROR: OIDC ADO - Could not find access token, check if the environment variable 'SYSTEM_ACCESSTOKEN' exists and has valid data. https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken" -logMessageWriteMethod 'Error'
                            throw "Error - OIDC ADO - Could not find access token, check if the environment variable 'SYSTEM_ACCESSTOKEN' exists and has valid data. https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken"
                        }

                        try {
                            $serviceConnectionId = (Get-ChildItem -ErrorAction Stop -Path Env: -Recurse -Include ENDPOINT_DATA_*)[0].Name.Split('_')[2]
                            $uri = "${env:SYSTEM_TEAMFOUNDATIONCOLLECTIONURI}${env:SYSTEM_TEAMPROJECTID}/_apis/distributedtask/hubs/build/plans/${env:SYSTEM_PLANID}/jobs/${env:SYSTEM_JOBID}/oidctoken?serviceConnectionId=${ServiceConnectionId}&api-version=7.1-preview.1"
                        }
                        catch {
                            Logging -preventWriteOutput $true -logMessage "-ERROR: OIDC ADO - Could not find service connection ID, check if the environment variable 'ENDPOINT_DATA_*' exists and has valid data" -logMessageWriteMethod 'Error'
                            throw "Error - OIDC ADO - Could not find service connection ID, check if the environment variable 'ENDPOINT_DATA_*' exists and has valid data"
                        }

                        $invokeSplat = @{
                            'Uri'         = $uri
                            'Method'      = 'POST'
                            'Headers'     = @{
                                'Authorization' = "Bearer $($env:SYSTEM_ACCESSTOKEN)"
                            }
                            'ContentType' = 'application/json'
                        }
                        $oidcToken = (& $invokeOidcRequest $invokeSplat 'OIDC ADO - Could not get OIDC token from Azure DevOps').oidcToken
                        #endregion get token

                        $createBearerTokenFromLoginEndPointSplat = @{
                            'TokenRequestEndPoint'   = $tokenRequestEndPoint
                            'AzAPICallConfiguration' = $AzAPICallConfiguration
                            'Token'                  = $oidcToken
                            'CodeRunPlatform'        = $(($AzApiCallConfiguration['htParameters']).codeRunPlatform)
                        }
                        $createdBearerToken = (CreateBearerTokenFromLoginEndPoint @createBearerTokenFromLoginEndPointSplat)
                        Start-Sleep -Seconds 2
                        setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -targetCluster $TargetCluster -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage " -ERROR: OIDC ADO - Not 'ClientAssertionCredential authentication failed'. `$_: $($_)"
                        $dumpErrorProcessingNewBearerToken = $true
                    }
                }
                else {
                    $dumpErrorProcessingNewBearerToken = $true
                }
            }
            else {
                $dumpErrorProcessingNewBearerToken = $true
            }

            if ($dumpErrorProcessingNewBearerToken) {
                Logging -preventWriteOutput $true -logMessage "Likely your Azure credentials have not been set up or have expired, please run 'Connect-AzAccount -tenantId <tenantId>'" -logMessageForegroundColor 'DarkRed'
                #Logging -preventWriteOutput $true -logMessage "It could also well be that there are multiple context in cache, please run 'Clear-AzContext' and then run 'Connect-AzAccount -tenantId <tenantId>'." -logMessageForegroundColor 'DarkRed'
                Logging -preventWriteOutput $true -logMessage "-ERROR processing new bearer token request ($(($AzApiCallConfiguration['htParameters']).codeRunPlatform)) for targetEndPoint '$targetEndPoint' ($($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)): $_" -logMessageWriteMethod 'Error'
                throw 'Error - check the last console output for details'
            }
        }
    }
    else {
        Logging -preventWriteOutput $true -logMessage "targetEndPoint: '$targetEndPoint' unknown" -logMessageWriteMethod 'Error'
        throw "targetEndPoint: '$targetEndPoint' unknown"
    }
}
function getARMLocations {
    [CmdletBinding()]param(
        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )

    $currentTask = 'Get ARM locations'
    Logging -preventWriteOutput $true -logMessage "  $currentTask"
    if (($AzAPICallConfiguration['checkContext']).Subscription.Id) {
        $uri = "$(($AzAPICallConfiguration['azAPIEndpointUrls']).ARM)/subscriptions/$(($AzAPICallConfiguration['checkContext']).Subscription.Id)/locations?api-version=2020-01-01"
        $method = 'GET'
        $getARMLocations = AzAPICall -uri $uri -method $method -currentTask $currentTask -AzAPICallConfiguration $AzAPICallConfiguration

        if ($getARMLocations.Count -gt 0) {
            Logging -preventWriteOutput $true -logMessage "   Get ARM locations succeeded (locations count: '$($getARMLocations.Count)')" -logMessageForegroundColor 'Green'
            $getARMLocationsPhysical = $getARMLocations.where({ $_.metadata.regiontype -eq 'physical' })
            if ($getARMLocationsPhysical.Count -gt 0) {
                Logging -preventWriteOutput $true -logMessage "    $($getARMLocationsPhysical.Count) physical ARM locations found" -logMessageForegroundColor 'Green'
                $AzApiCallConfiguration['htParameters'].ARMLocations = $getARMLocationsPhysical.name | Sort-Object
                foreach ($location in $getARMLocationsPhysical) {
                    $AzApiCallConfiguration['azAPIEndpointUrls']."ARM$($location.name.tolower())" = $AzApiCallConfiguration['azAPIEndpointUrls'].ARM -replace 'https://', "https://$($location.name)."
                    $AzApiCallConfiguration['azAPIEndpoints'].($AzApiCallConfiguration['azAPIEndpointUrls'].ARM -replace 'https://', "$($location.name).") = "ARM$($location.name.tolower())"
                }
            }
            else {
                Logging -preventWriteOutput $true -logMessage '   Could not find any physical ARM locations'
                throw 'Error - check the last console output for details'
            }
        }
        else {
            Logging -preventWriteOutput $true -logMessage "   Get ARM locations failed (locations count: '$($getARMLocations.Count)')"
            throw 'Error - check the last console output for details'
        }
    }
    else {
        Logging -preventWriteOutput $true -logMessage "   Get ARM locations not possible (no subscription in current context). Either use parameter -SubscriptionId4AzContext (initAzAPICall -SubscriptionId4AzContext 'subscriptionId') or if you do not have any subscriptions then you won´t be able to address regional endpoints e.g. 'https://westeurope.management.azure.com/' (info: parameter `$SkipAzContextSubscriptionValidation = $SkipAzContextSubscriptionValidation)"
        $AzApiCallConfiguration['htParameters'].ARMLocations = @()
    }
}
function getAzAPICallFunctions {
    $functions = @{
        funcAZAPICall         = $function:AzAPICall.ToString()
        funcCreateBearerToken = $function:createBearerToken.ToString()
        funcGetJWTDetails     = $function:getJWTDetails.ToString()
        funcLogging           = $function:Logging.ToString()
    }
    #AzAPICallBatch (2.1.0 and later); Test-Path also works when the function files are dot-sourced instead of imported
    if (Test-Path -LiteralPath 'function:AzAPICallBatch') {
        $functions.funcAzAPICallBatch = $function:AzAPICallBatch.ToString()
    }
    return $functions
}
function getAzAPICallInternalFunctions {
    #texts of the internal helper functions; initAzAPICall stores them in the configuration so that runspaces which
    #only define the AzAPICall function text (see getAzAPICallFunctions) can materialise them on demand
    $internalFunctionNames = @(
        'azAPICallUnroll'
        'azAPICallAddResponseToCollection'
        'azAPICallCleanText'
        'azAPICallGetNextLinkIssue'
        'azAPICallGetNextPage'
        'azAPICallGetReadOnlyPostKind'
        'azAPICallGetRetryAfterSeconds'
        'azAPICallGetTargetEndpoint'
        'azAPICallGetThrottleScope'
        'azAPICallThrottle'
        'azAPICallUtcNowTicks'
    )
    $internalFunctions = @{}
    foreach ($internalFunctionName in $internalFunctionNames) {
        $internalFunctions[$internalFunctionName] = (Get-Item -LiteralPath "function:$internalFunctionName").ScriptBlock.ToString()
    }
    return $internalFunctions
}
function getAzAPICallRuleSet {
    return $function:AzAPICallErrorHandler.ToString()
}
function getAzAPICallVersion { return '2.1.0' }
function getJWTDetails {
    <#
    .SYNOPSIS
    Short description

    .DESCRIPTION
    Long description

    .PARAMETER token
    AccessToken

    .EXAMPLE
    PS C:\> getJWTDetails -token $newBearerAccessTokenRequest.AccessToken

    .NOTES
    General notes
    #>
    param (
        [Parameter(Mandatory)]
        [string]
        $token
    )
    #JWTDetails https://www.powershellgallery.com/packages/JWTDetails/1.0.2
    #a JWT has three dot-separated parts and starts with the encoded '{"' of its header
    if ($token -notlike '*.*.*' -or -not $token.StartsWith('eyJ')) {
        Logging -preventWriteOutput $true -logMessage 'Invalid token' -logMessageWriteMethod 'Error'
        throw 'Error - getJWTDetails: invalid token (not a JWT)'
    }

    #Token
    foreach ($i in 0..1) {
        $data = $token.Split('.')[$i].Replace('-', '+').Replace('_', '/')
        switch ($data.Length % 4) {
            0 { break }
            2 { $data += '==' }
            3 { $data += '=' }
        }
    }

    $decodedToken = [System.Text.Encoding]::UTF8.GetString([convert]::FromBase64String($data)) | ConvertFrom-Json

    #Signature
    foreach ($i in 0..2) {
        $sig = $token.Split('.')[$i].Replace('-', '+').Replace('_', '/')
        switch ($sig.Length % 4) {
            0 { break }
            2 { $sig += '==' }
            3 { $sig += '=' }
        }
    }
    $decodedToken | Add-Member -Type NoteProperty -Name 'sig' -Value $sig

    #Convert Expiry time to PowerShell DateTime
    $orig = (Get-Date -Year 1970 -Month 1 -Day 1 -Hour 0 -Minute 0 -Second 0 -Millisecond 0)
    $timeZone = Get-TimeZone
    $utcTime = $orig.AddSeconds($decodedToken.exp)
    $offset = $timeZone.GetUtcOffset($(Get-Date)).TotalMinutes #Daylight saving needs to be calculated
    $localTime = $utcTime.AddMinutes($offset)     # Return local time,

    $decodedToken | Add-Member -Type NoteProperty -Name 'expiryDateTime' -Value $localTime

    #Time to Expiry
    $timeToExpiry = ($localTime - (Get-Date))
    $decodedToken | Add-Member -Type NoteProperty -Name 'timeToExpiry' -Value $timeToExpiry

    return $decodedToken
}
function initAzAPICall {

    [CmdletBinding()]
    param
    (
        [Parameter()]
        [bool]
        $DebugAzAPICall = $false,

        [Parameter()]
        [ValidateSet('Debug', 'Error', 'Host', 'Information', 'Output', 'Progress', 'Verbose', 'Warning')]
        $WriteMethod = 'Host',

        [Parameter()]
        [ValidateSet('Debug', 'Error', 'Host', 'Information', 'Output', 'Progress', 'Verbose', 'Warning')]
        $DebugWriteMethod = 'Host',

        [Parameter()]
        [string]
        $SubscriptionId4AzContext,

        [Parameter()]
        [string]
        $TenantId4AzContext,

        [Parameter()]
        [bool]
        $SkipAzContextSubscriptionValidation = $false,

        [Parameter()]
        [string]
        $GitHubRepository = 'aka.ms/AzAPICall',

        [Parameter()]
        [object]
        $AzAPICallCustomRuleSet
    )

    $AzAPICallConfiguration = @{}
    $AzAPICallConfiguration['htParameters'] = @{}
    $AzAPICallConfiguration['htParameters'].writeMethod = $WriteMethod
    $AzAPICallConfiguration['htParameters'].debugWriteMethod = $DebugWriteMethod

    $AzAPICallVersion = getAzAPICallVersion
    Logging -preventWriteOutput $true -logMessage " AzAPICall $AzAPICallVersion"

    $AzAccountsVersion = testAzModules

    $AzAPICallConfiguration['AzAPICallRuleSet'] = @{}
    if ($AzAPICallCustomRuleSet) {
        $AzAPICallConfiguration['AzAPICallRuleSet'].AzAPICallErrorHandler = $AzAPICallCustomRuleSet.AzAPICallErrorHandler
    }
    else {
        $AzAPICallConfiguration['AzAPICallRuleSet'].AzAPICallErrorHandler = $funcAzAPICallErrorHandler
    }
    #internal helper functions travel with the configuration (for runspaces that only define the AzAPICall function text)
    $AzAPICallConfiguration['AzAPICallInternalFunctions'] = getAzAPICallInternalFunctions

    $splatHtParameters = @{
        AzAccountsVersion                   = $AzAccountsVersion
        GitHubRepository                    = $GitHubRepository
        DebugAzAPICall                      = $DebugAzAPICall
        SubscriptionId4AzContext            = $SubscriptionId4AzContext
        TenantId4AzContext                  = $TenantId4AzContext
        SkipAzContextSubscriptionValidation = $SkipAzContextSubscriptionValidation
    }
    $AzAPICallConfiguration['htParameters'] += setHtParameters @splatHtParameters
    Logging -preventWriteOutput $true -logMessage ' AzAPICall htParameters:'
    Logging -preventWriteOutput $true -logMessage $($AzAPICallConfiguration['htParameters'] | Format-Table -AutoSize | Out-String)
    Logging -preventWriteOutput $true -logMessage '  Create htParameters succeeded' -logMessageForegroundColor 'Green'

    $AzAPICallConfiguration['arrayAPICallTracking'] = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    #one record per item of a batch envelope (AzAPICallBatch); arrayAPICallTracking keeps one record per HTTP request
    $AzAPICallConfiguration['arrayAPICallTrackingBatchItems'] = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    #AzAPICallBatch: ARM /batch circuit breaker (opt-in -enableARMBatch); shared by all runspaces using this configuration
    $AzAPICallConfiguration['batchState'] = [System.Collections.Hashtable]::Synchronized(@{ ARMBatchOuterFailures = 0; ARMBatchDisabled = $false; ARMBatchPollTimeoutSeconds = 120; ARGQueriesPerRound = 15 })
    $AzAPICallConfiguration['htBearerAccessToken'] = [System.Collections.Hashtable]::Synchronized((New-Object System.Collections.Hashtable))

    #throttling and retry behaviour; change values on the returned configuration, e.g. $conf['throttleSettings'].maxThrottleWaitSeconds = 3600
    $AzAPICallConfiguration['throttleSettings'] = @{
        honourRetryAfter       = $true #wait as long as the server asks (Retry-After); $false restores the pre-2.0.0 estimated waits
        shareCooldown          = $true #a throttled request makes other requests on the same quota (also in parallel runspaces) wait
        maxWaitSeconds         = 300 #cap for a single wait; 0 = no cap
        jitterMilliseconds     = 500 #random extra wait after a shared cool-down, so parallel callers do not retry at the same instant
        maxThrottleRetries     = 0 #consecutive throttled retries per call; 0 = unlimited
        maxThrottleWaitSeconds = 1800 #cumulative throttle wait until a request succeeds (each page of a list starts again); 0 = unlimited
        maxTokenRefresh        = 2 #consecutive token refreshes per call
    }
    #how requests are sent; change values on the returned configuration, e.g. $conf['requestSettings'].timeoutSeconds = 300
    $AzAPICallConfiguration['requestSettings'] = @{
        timeoutSeconds = 0 #seconds a request may take to start its answer, and may stall on the way; 0 = no timeout
    }
    #quota scope -> UTC ticks before which requests on that scope wait; shared across runspaces through the configuration
    $AzAPICallConfiguration['throttleState'] = [System.Collections.Hashtable]::Synchronized(@{})

    Logging -preventWriteOutput $true -logMessage ' Get Az context'
    try {
        $AzAPICallConfiguration['checkContext'] = Get-AzContext -ErrorAction Stop
        $AzAPICallConfiguration['htParameters'].azureCloudEnvironment = $AzAPICallConfiguration['checkContext'].environment.Name
        Logging -preventWriteOutput $true -logMessage "  Azure cloud environment: $($AzAPICallConfiguration['htParameters'].azureCloudEnvironment)"
    }
    catch {
        Logging -preventWriteOutput $true -logMessage "  Get Az context failed: $($_)" -logMessageWriteMethod 'Error'
        throw 'Error - check the last console output for details'
    }

    if (-not $AzAPICallConfiguration['checkContext']) {
        Logging -preventWriteOutput $true -logMessage '  Get Az context failed: No context found. Please connect to Azure (run: Connect-AzAccount -tenantId <tenantId>) and re-run the script' -logMessageWriteMethod 'Error'
        throw 'Error - check the last console output for details'
    }
    Logging -preventWriteOutput $true -logMessage '  Get Az context succeeded' -logMessageForegroundColor 'Green'

    $AzAPICallConfiguration = setAzureEnvironment -AzAPICallConfiguration $AzAPICallConfiguration

    Logging -preventWriteOutput $true -logMessage ' Check Az context'
    Logging -preventWriteOutput $true -logMessage "  Az context AccountId: '$($AzAPICallConfiguration['checkContext'].Account.Id)'" -logMessageForegroundColor 'Yellow'
    Logging -preventWriteOutput $true -logMessage "  Az context AccountType: '$($AzAPICallConfiguration['checkContext'].Account.Type)'" -logMessageForegroundColor 'Yellow'
    $AzApiCallConfiguration['htParameters'].accountType = $($AzAPICallConfiguration['checkContext'].Account.Type)

    Logging -preventWriteOutput $true -logMessage "  Az context related parameters: -SubscriptionId4AzContext=='$SubscriptionId4AzContext'; -TenantId4AzContext=='$TenantId4AzContext'; -SkipAzContextSubscriptionValidation=='$($SkipAzContextSubscriptionValidation)'"

    if ($SubscriptionId4AzContext -and $SubscriptionId4AzContext -notmatch ('^(\{){0,1}[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}(\}){0,1}$') -and $SubscriptionId4AzContext -ne 'undefined') {
        Logging -preventWriteOutput $true -logMessage "   Parameter -SubscriptionId4AzContext '$SubscriptionId4AzContext' is invalid, bypass use of the parameter" -logMessageForegroundColor 'Darkred'
        $SubscriptionId4AzContext = $null
    }
    if ($TenantId4AzContext -and $TenantId4AzContext -notmatch ('^(\{){0,1}[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}(\}){0,1}$') -and $TenantId4AzContext -ne 'undefined') {
        Logging -preventWriteOutput $true -logMessage "   Parameter -TenantId4AzContext '$TenantId4AzContext' is invalid, proceed with current Tenant Id: '$($AzAPICallConfiguration['checkContext'].Tenant.Id)'" -logMessageForegroundColor 'Darkred'
        $TenantId4AzContext = $null
    }

    $newAzContextSet = $false
    if ($SubscriptionId4AzContext -and $SubscriptionId4AzContext -match ('^(\{){0,1}[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}(\}){0,1}$')) {
        if ($AzAPICallConfiguration['checkContext'].Subscription.Id -ne $SubscriptionId4AzContext) {
            try {
                if ($TenantId4AzContext -and $TenantId4AzContext -match ('^(\{){0,1}[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}(\}){0,1}$')) {
                    if ($SkipAzContextSubscriptionValidation -eq $false) {
                        testSubscription -SubscriptionId4Test $SubscriptionId4AzContext -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                    Logging -preventWriteOutput $true -logMessage "  Setting Az context to SubscriptionId: '$SubscriptionId4AzContext', TenantId: '$TenantId4AzContext'"
                    $null = Set-AzContext -SubscriptionId $SubscriptionId4AzContext -TenantId $TenantId4AzContext -ErrorAction Stop
                    $newAzContextSet = $true
                    $AzAPICallConfiguration['checkContext'] = Get-AzContext -ErrorAction Stop
                }
                else {
                    if ($SkipAzContextSubscriptionValidation -eq $false) {
                        testSubscription -SubscriptionId4Test $SubscriptionId4AzContext -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                    Logging -preventWriteOutput $true -logMessage "  Setting Az context to SubscriptionId: '$SubscriptionId4AzContext'"
                    $null = Set-AzContext -SubscriptionId $SubscriptionId4AzContext -ErrorAction Stop
                    $newAzContextSet = $true
                    $AzAPICallConfiguration['checkContext'] = Get-AzContext -ErrorAction Stop
                }
            }
            catch {
                Logging -preventWriteOutput $true -logMessage $_
                throw 'Error - check the last console output for details'
            }
            if ($newAzContextSet) {
                Logging -preventWriteOutput $true -logMessage "  New Az context: Tenant:'$($AzAPICallConfiguration['checkContext'].Tenant.Id)' Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))'"
            }
            else {
                Logging -preventWriteOutput $true -logMessage "  Stay with current Az context: Tenant:'$($AzAPICallConfiguration['checkContext'].Tenant.Id)' Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))'"
            }
        }
        else {
            Logging -preventWriteOutput $true -logMessage "  Az context is already set to SubscriptionId: '$SubscriptionId4AzContext'"
            if ($SkipAzContextSubscriptionValidation -eq $false) {
                testSubscription -SubscriptionId4Test $SubscriptionId4AzContext -AzAPICallConfiguration $AzAPICallConfiguration
            }
            Logging -preventWriteOutput $true -logMessage "  Stay with current Az context: Tenant:'$($AzAPICallConfiguration['checkContext'].Tenant.Id)' Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))'"
        }
    }
    else {
        if ($TenantId4AzContext -and $TenantId4AzContext -match ('^(\{){0,1}[0-9a-fA-F]{8}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{4}\-[0-9a-fA-F]{12}(\}){0,1}$')) {
            try {
                if ($AzAPICallConfiguration['checkContext'].Tenant.Id -ne $TenantId4AzContext) {
                    Logging -preventWriteOutput $true -logMessage "  Setting Az context to TenantId: '$TenantId4AzContext'"
                    $null = Set-AzContext -TenantId $TenantId4AzContext -ErrorAction Stop
                    $newAzContextSet = $true
                    $AzAPICallConfiguration['checkContext'] = Get-AzContext -ErrorAction Stop
                    if (-not [string]::IsNullOrWhiteSpace($AzAPICallConfiguration['checkContext'].Subscription.Id) -and $SkipAzContextSubscriptionValidation -eq $false) {
                        testSubscription -SubscriptionId4Test $AzAPICallConfiguration['checkContext'].Subscription.Id -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                }
                else {
                    Logging -preventWriteOutput $true -logMessage "  Az context is already set to TenantId: '$TenantId4AzContext'"
                    if (-not [string]::IsNullOrWhiteSpace($AzAPICallConfiguration['checkContext'].Subscription.Id) -and $SkipAzContextSubscriptionValidation -eq $false) {
                        testSubscription -SubscriptionId4Test $AzAPICallConfiguration['checkContext'].Subscription.Id -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                }
            }
            catch {
                Logging -preventWriteOutput $true -logMessage $_
                throw 'Error - check the last console output for details'
            }
            if ($newAzContextSet) {
                Logging -preventWriteOutput $true -logMessage "  New Az context: Tenant:'$($AzAPICallConfiguration['checkContext'].Tenant.Id)' Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))'"
            }
            else {
                Logging -preventWriteOutput $true -logMessage "  Stay with current Az context: Tenant:'$($AzAPICallConfiguration['checkContext'].Tenant.Id)' Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))'"
            }
        }
        elseif (-not [string]::IsNullOrWhiteSpace($AzAPICallConfiguration['checkContext'].Subscription.Id) -and $SkipAzContextSubscriptionValidation -eq $false) {
            testSubscription -SubscriptionId4Test $AzAPICallConfiguration['checkContext'].Subscription.Id -AzAPICallConfiguration $AzAPICallConfiguration
        }
        else {
            Logging -preventWriteOutput $true -logMessage "  Stay with current Az context: Tenant:'$($AzAPICallConfiguration['checkContext'].Tenant.Id)' Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))'"
        }
    }

    if (-not $AzAPICallConfiguration['checkContext'].Subscription -and $SkipAzContextSubscriptionValidation -eq $false) {
        Logging -preventWriteOutput $true -logMessage "  Current context:$(($AzAPICallConfiguration['checkContext'] | Format-List | Out-String).TrimEnd())"
        Logging -preventWriteOutput $true -logMessage '  Check Az context failed: Az context is not set to any Subscription'
        Logging -preventWriteOutput $true -logMessage "  Set Az context to a subscription by running: Set-AzContext -subscription 'subscriptionId' (run Get-AzSubscription to get the list of available Subscriptions). When done re-run the script"
        Logging -preventWriteOutput $true -logMessage '  OR'
        Logging -preventWriteOutput $true -logMessage "  Use parameter -SubscriptionId4AzContext - e.g. initAzAPICall -SubscriptionId4AzContext 'subscriptionId'"
        Logging -preventWriteOutput $true -logMessage '  OR'
        Logging -preventWriteOutput $true -logMessage '  Use parameter -SkipAzContextSubscriptionValidation - e.g. initAzAPICall -SkipAzContextSubscriptionValidation $true'
        throw 'Error - check the last console output for details'
    }
    else {
        Logging -preventWriteOutput $true -logMessage "   Az context Tenant: '$($AzAPICallConfiguration['checkContext'].Tenant.Id)'" -logMessageForegroundColor 'Yellow'
        if ($SkipAzContextSubscriptionValidation -eq $false) {
            Logging -preventWriteOutput $true -logMessage "   Az context Subscription: '$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id))' (state: $($AzAPICallConfiguration['checkContext'].Subscription.State))" -logMessageForegroundColor 'Yellow'
        }
        else {
            if ($AzAPICallConfiguration['checkContext'].Subscription) {
                Logging -preventWriteOutput $true -logMessage "   Az context Subscription check skipped (`$SkipAzContextSubscriptionValidation==$($SkipAzContextSubscriptionValidation)); Subscription:'$($AzAPICallConfiguration['checkContext'].Subscription.Name) ($($AzAPICallConfiguration['checkContext'].Subscription.Id)); state: $($AzAPICallConfiguration['checkContext'].Subscription.State)'" -logMessageForegroundColor 'Yellow'
            }
            else {
                Logging -preventWriteOutput $true -logMessage "   Az context Subscription check skipped (`$SkipAzContextSubscriptionValidation==$($SkipAzContextSubscriptionValidation)) - no Subscription in context" -logMessageForegroundColor 'Yellow'
            }
        }
        Logging -preventWriteOutput $true -logMessage '  Az context check succeeded' -logMessageForegroundColor 'Green'
    }

    $userInformation = testUserType -AzApiCallConfiguration $AzAPICallConfiguration
    #a text: 'n/a' (not a user), 'unknown' (the user may not read its own object), or an answer that is no user object
    if ($userInformation -isnot [string]) {
        $AzApiCallConfiguration['htParameters'].userType = $userInformation.userType
        $AzApiCallConfiguration['htParameters'].userObjectId = $userInformation.id
    }
    elseif ($userInformation -eq 'n/a') {
        $AzApiCallConfiguration['htParameters'].userType = 'n/a'
    }
    else {
        $AzApiCallConfiguration['htParameters'].userType = 'unknown'
    }

    getARMLocations -AzApiCallConfiguration $AzAPICallConfiguration

    return $AzAPICallConfiguration
}
function Logging {
    param (
        [Parameter(Mandatory)]
        [string]
        $logMessage,

        [Parameter()]
        [string]
        $logMessageForegroundColor = $debugForeGroundColor,

        [Parameter()]
        [string]
        $logMessageWriteMethod = $AzAPICallConfiguration['htParameters'].writeMethod,

        [Parameter()]
        [bool]
        $preventWriteOutput
    )

    if (-not $logMessageForegroundColor) {
        $logMessageForegroundColor = 'Cyan'
    }

    if (-not $logMessageWriteMethod -or ($preventWriteOutput -and $logMessageWriteMethod -eq 'Output')) {
        $logMessageWriteMethod = 'Warning'
    }

    #clean the message: no control or invisible characters, no pipeline logging commands, further lines indented
    #(the same rules as azAPICallCleanText, here in full: a runspace may have the text of this function only)
    $logMessage = $logMessage -replace '\r\n?|[\n\x0B\f\x85\u2028\u2029]', "`n" -replace '[\p{Cc}\p{Cf}-[\t\n]]' -replace '##(?=(vso)?\[)', '# #' -replace '(?m)^(\s*):(?=:)', '$1: ' -replace '\n', "`n    "

    switch ($logMessageWriteMethod) {
        'Debug' { Write-Debug $logMessage }
        'Error' { Write-Error $logMessage }
        'Host' { Write-Host $logMessage -ForegroundColor $logMessageForegroundColor }
        'Information' { Write-Information $logMessage }
        'Output' { Write-Output $logMessage }
        'Progress' { Write-Progress $logMessage }
        'Verbose' { Write-Verbose $logMessage -Verbose }
        'Warning' { Write-Warning $logMessage }
        #'Throw' { throw $logMessage } #initazapicall validateset for -WriteMethod does not cover 'Throw'
        default { Write-Host $logMessage -ForegroundColor $logMessageForegroundColor }
    }
}
function setAzureEnvironment {
    param(
        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )
    #Region Test-Environment
    Logging -preventWriteOutput $true -logMessage ' Set environment endPoint url mapping'

    function testAvailable {
        [CmdletBinding()]param(
            [string]$EndpointUrl,
            [string]$Endpoint,
            [string]$EnvironmentKey
        )

        if ($Endpoint -eq 'Storage') {
            Logging -preventWriteOutput $true -logMessage "  Check endpoint: '$($Endpoint)'; endpoint url: '.$($EndpointUrl)'"
        }
        else {
            Logging -preventWriteOutput $true -logMessage "  Check endpoint: '$($Endpoint)'; endpoint url: '$($EndpointUrl)'"
        }
        if ([string]::IsNullOrWhiteSpace($EndpointUrl)) {
            if ($Endpoint -eq 'MicrosoftGraph') {
                Logging -preventWriteOutput $true -logMessage "  Older Az.Accounts version in use (`$AzApiCallConfiguration.checkContext.Environment.$($EnvironmentKey) not existing). AzureEnvironmentRelatedUrls -> Setting static Microsoft Graph Url '$($legacyAzAccountsEnvironmentMicrosoftGraphUrls.($AzApiCallConfiguration['checkContext'].Environment.Name))'"
                return $legacyAzAccountsEnvironmentMicrosoftGraphUrls.($AzApiCallConfiguration['checkContext'].Environment.Name)
            }
            else {
                Logging -preventWriteOutput $true -logMessage "  Cannot read '$($Endpoint)' endpoint from current context (`$AzApiCallConfiguration.checkContext.Environment.$($EnvironmentKey))"
                Logging -preventWriteOutput $true -logMessage "  Please check current context (Subscription criteria: quotaId notLike 'AAD*'; state = enabled); Install latest Az.Accounts version"
                Logging -preventWriteOutput $true -logMessage "  Current context:$(($AzAPICallConfiguration['checkContext'] | Format-List | Out-String).TrimEnd())"
                throw 'Error - check the last console output for details'
            }
        }
        else {
            if ($Endpoint -eq 'Storage') {
                return [string](".$($EndpointUrl -replace '\/$')")
            }
            else {
                return [string]($EndpointUrl -replace '\/$')
            }
        }
    }

    #MicrosoftGraph Urls for older Az.Accounts version
    $legacyAzAccountsEnvironmentMicrosoftGraphUrls = @{
        AzureCloud        = 'https://graph.microsoft.com'
        AzureUSGovernment = 'https://graph.microsoft.us'
        AzureChinaCloud   = 'https://microsoftgraph.chinacloudapi.cn'
        AzureGermanCloud  = 'https://graph.microsoft.de'
    }

    #AzureEnvironmentRelatedUrls
    $AzAPICallConfiguration['azAPIEndpointUrls'] = @{ }
    #ARM
    $AzAPICallConfiguration['azAPIEndpointUrls'].ARM = (testAvailable -Endpoint 'ARM' -EnvironmentKey 'ResourceManagerUrl' -EndpointUrl $AzApiCallConfiguration['checkContext'].Environment.ResourceManagerUrl)
    #KeyVault
    $AzAPICallConfiguration['azAPIEndpointUrls'].KeyVault = (testAvailable -Endpoint 'KeyVault' -EnvironmentKey 'AzureKeyVaultServiceEndpointResourceId' -EndpointUrl $AzApiCallConfiguration['checkContext'].Environment.AzureKeyVaultServiceEndpointResourceId)
    #LogAnalytics
    $AzAPICallConfiguration['azAPIEndpointUrls'].LogAnalytics = (testAvailable -Endpoint 'LogAnalytics' -EnvironmentKey 'AzureOperationalInsightsEndpointResourceId' -EndpointUrl $AzApiCallConfiguration['checkContext'].Environment.AzureOperationalInsightsEndpointResourceId)
    #MicrosoftGraph
    $AzAPICallConfiguration['azAPIEndpointUrls'].MicrosoftGraph = (testAvailable -Endpoint 'MicrosoftGraph' -EnvironmentKey 'ExtendedProperties.MicrosoftGraphUrl' -EndpointUrl $AzApiCallConfiguration['checkContext'].Environment.ExtendedProperties.MicrosoftGraphUrl)
    #Login
    $AzAPICallConfiguration['azAPIEndpointUrls'].Login = (testAvailable -Endpoint 'Login' -EnvironmentKey 'ActiveDirectoryAuthority' -EndpointUrl $AzApiCallConfiguration['checkContext'].Environment.ActiveDirectoryAuthority)
    #Storage
    $AzAPICallConfiguration['azAPIEndpointUrls'].Storage = [System.Collections.ArrayList]@()
    $null = $AzAPICallConfiguration['azAPIEndpointUrls'].Storage.Add((testAvailable -Endpoint 'Storage' -EnvironmentKey 'StorageEndpointSuffix' -EndpointUrl $AzApiCallConfiguration['checkContext'].Environment.StorageEndpointSuffix))
    $null = $AzAPICallConfiguration['azAPIEndpointUrls'].Storage.Add('.storage.azure.net')
    Logging -preventWriteOutput $true -logMessage "  Add to endpoint: 'Storage'; endpoint url: '.storage.azure.net'"
    $AzAPICallConfiguration['azAPIEndpointUrls'].StorageAuth = 'https://storage.azure.com'
    Logging -preventWriteOutput $true -logMessage "  Auth endpoint for 'Storage': '$($AzAPICallConfiguration['azAPIEndpointUrls'].StorageAuth)'"
    #IssuerUri
    if ($AzApiCallConfiguration['checkContext'].Environment.Name -eq 'AzureChinaCloud') {
        $AzAPICallConfiguration['azAPIEndpointUrls'].IssuerUri = 'https://sts.chinacloudapi.cn'
    }
    else {
        $AzAPICallConfiguration['azAPIEndpointUrls'].IssuerUri = 'https://sts.windows.net'
    }
    #Kusto
    $AzAPICallConfiguration['azAPIEndpointUrls'].Kusto = '.kusto.windows.net'
    Logging -preventWriteOutput $true -logMessage "  Set endpoint: 'Kusto'; endpoint url: '.kusto.windows.net'"
    #MonitorIngest https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview
    $ingestMonitorAuthUrls = @{
        AzureCloud        = 'https://monitor.azure.com'
        AzureUSGovernment = 'https://monitor.azure.us'
        AzureChinaCloud   = 'https://monitor.azure.cn'
    }
    #defined only for the clouds above: elsewhere the key is missing (an incomplete suffix such as '.ingest.' would match
    #hosts that are not Monitor ingestion endpoints, and there is no token audience)
    if ($ingestMonitorAuthUrls.($AzApiCallConfiguration['checkContext'].Environment.Name)) {
        $AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngest = ".ingest.$($ingestMonitorAuthUrls.($AzApiCallConfiguration['checkContext'].Environment.Name) -replace 'https://')"
        Logging -preventWriteOutput $true -logMessage "  Set endpoint: 'MonitorIngest'; endpoint url: '$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngest)'"
        $AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngestAuth = $ingestMonitorAuthUrls.($AzApiCallConfiguration['checkContext'].Environment.Name)
        Logging -preventWriteOutput $true -logMessage "  Auth endpoint for 'MonitorIngest': '$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngestAuth)'"
    }
    else {
        Logging -preventWriteOutput $true -logMessage "  Endpoint 'MonitorIngest' (Logs Ingestion API) is not defined for environment '$($AzApiCallConfiguration['checkContext'].Environment.Name)'"
    }
    #MonitorMetrics (Azure Monitor metrics batch API, metrics:getBatch) https://learn.microsoft.com/azure/azure-monitor/metrics/migrate-to-batch-api
    #AzureCloud only: the hosts and token audiences of other clouds are not documented. Where it is not defined, the key
    #azAPIEndpointUrls.MonitorMetrics is missing (callers can check it and fall back to the per-resource ARM metrics call)
    $metricsMonitorAuthUrls = @{
        AzureCloud = 'https://metrics.monitor.azure.com'
    }
    if ($metricsMonitorAuthUrls.($AzApiCallConfiguration['checkContext'].Environment.Name)) {
        $AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetricsAuth = $metricsMonitorAuthUrls.($AzApiCallConfiguration['checkContext'].Environment.Name)
        $AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics = ".$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetricsAuth -replace 'https://')"
        Logging -preventWriteOutput $true -logMessage "  Set endpoint: 'MonitorMetrics'; endpoint url: '$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics)'"
        Logging -preventWriteOutput $true -logMessage "  Auth endpoint for 'MonitorMetrics': '$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetricsAuth)'"
    }
    else {
        Logging -preventWriteOutput $true -logMessage "  Endpoint 'MonitorMetrics' (Azure Monitor metrics batch API) is not defined for environment '$($AzApiCallConfiguration['checkContext'].Environment.Name)'"
    }
    #TokenExchangeAudience (workload identity federation) https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-config-app-trust-managed-identity#important-considerations-and-restrictions
    $tokenExchangeAudiences = @{
        AzureCloud        = 'api://AzureADTokenExchange'
        AzureUSGovernment = 'api://AzureADTokenExchangeUSGov'
        AzureChinaCloud   = 'api://AzureADTokenExchangeChina'
    }
    if ($tokenExchangeAudiences.($AzApiCallConfiguration['checkContext'].Environment.Name)) {
        $AzAPICallConfiguration['azAPIEndpointUrls'].TokenExchangeAudience = $tokenExchangeAudiences.($AzApiCallConfiguration['checkContext'].Environment.Name)
    }
    else {
        $AzAPICallConfiguration['azAPIEndpointUrls'].TokenExchangeAudience = $tokenExchangeAudiences.AzureCloud
        Logging -preventWriteOutput $true -logMessage "  No token exchange audience defined for environment '$($AzApiCallConfiguration['checkContext'].Environment.Name)'; using the default"
    }
    Logging -preventWriteOutput $true -logMessage "  Set token exchange audience: '$($AzAPICallConfiguration['azAPIEndpointUrls'].TokenExchangeAudience)'"

    #AzureEnvironmentRelatedTargetEndpoints
    $AzAPICallConfiguration['azAPIEndpoints'] = @{ }
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].ARM -split '/')[2]) = 'ARM'
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].KeyVault -split '/')[2]) = 'KeyVault'
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].LogAnalytics -split '/')[2]) = 'LogAnalytics'
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].MicrosoftGraph -split '/')[2]) = 'MicrosoftGraph'
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].Login -split '/')[2]) = 'Login'
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].Storage)) = 'Storage'
    $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].StorageAuth)) = 'StorageAuth'
    if ($AzApiCallConfiguration['azAPIEndpointUrls'].MonitorIngest) {
        $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].MonitorIngest)) = 'MonitorIngest'
        $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].MonitorIngestAuth)) = 'MonitorIngestAuth'
    }
    if ($AzApiCallConfiguration['azAPIEndpointUrls'].MonitorMetrics) {
        $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].MonitorMetrics)) = 'MonitorMetrics'
        $AzAPICallConfiguration['azAPIEndpoints'].(($AzApiCallConfiguration['azAPIEndpointUrls'].MonitorMetricsAuth)) = 'MonitorMetricsAuth'
    }

    Logging -preventWriteOutput $true -logMessage '  Set environment endPoint url mapping succeeded' -logMessageForegroundColor 'Green'
    return $AzApiCallConfiguration
}
function setHtParameters {
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory)]
        [string]
        $AzAccountsVersion,

        [Parameter(Mandatory)]
        [string]
        $GitHubRepository,

        [Parameter(Mandatory)]
        [bool]
        $DebugAzAPICall,

        [Parameter(Mandatory = $false)]
        [string]
        $SubscriptionId4AzContext,

        [Parameter(Mandatory = $false)]
        [string]
        $TenantId4AzContext,

        [Parameter(Mandatory)]
        [bool]
        $SkipAzContextSubscriptionValidation
    )

    Logging -preventWriteOutput $true -logMessage ' Create htParameters'
    #region codeRunPlatform
    $onAzureDevOps = $false
    $onAzureDevOpsOrGitHubActions = $false
    if ($env:GITHUB_SERVER_URL -and $env:CODESPACES) {
        $codeRunPlatform = 'GitHubCodespaces'
    }
    elseif ($env:REMOTE_CONTAINERS) {
        $codeRunPlatform = 'RemoteContainers'
    }
    elseif ($env:SYSTEM_TEAMPROJECTID -and $env:BUILD_REPOSITORY_ID) {
        $codeRunPlatform = 'AzureDevOps'
        $onAzureDevOps = $true
        $onAzureDevOpsOrGitHubActions = $true
    }
    elseif ($PSPrivateMetadata) {
        $codeRunPlatform = 'AzureAutomation'
    }
    elseif ($env:GITHUB_ACTIONS) {
        $codeRunPlatform = 'GitHubActions'
        $onGitHubActions = $true
        $onAzureDevOpsOrGitHubActions = $true
    }
    elseif ($env:ACC_IDLE_TIME_LIMIT -and $env:AZURE_HTTP_USER_AGENT -and $env:AZUREPS_HOST_ENVIRONMENT) {
        $codeRunPlatform = 'CloudShell'
    }
    else {
        $codeRunPlatform = 'Console'
    }
    Logging -preventWriteOutput $true -logMessage "  codeRunPlatform: $codeRunPlatform"
    #endregion codeRunPlatform


    if ($DebugAzAPICall) {
        Logging -preventWriteOutput $true -logMessage '  AzAPICall debug enabled' -logMessageForegroundColor 'Cyan'
    }
    else {
        Logging -preventWriteOutput $true -logMessage '  AzAPICall debug disabled' -logMessageForegroundColor 'Cyan'
    }

    # if ($DebugAzAPICall) {
    #     Logging -preventWriteOutput $true -logMessage '  <_______________________________________' -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage '  AzAPICall preparing ht for return' -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     debugAzAPICall                      = $DebugAzAPICall" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     gitHubRepository                    = $GitHubRepository" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     psVersion                           = $($PSVersionTable.PSVersion)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     azAccountsVersion                   = $AzAccountsVersion" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     azAPICallModuleVersion              = $AzAPICallVersion" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     codeRunPlatform                     = $codeRunPlatform" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     onAzureDevOpsOrGitHubActions        = $([bool]$onAzureDevOpsOrGitHubActions)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     onAzureDevOps                       = $([bool]$onAzureDevOps)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     onGitHubActions                     = $([bool]$onGitHubActions)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     subscriptionId4AzContext            = $($SubscriptionId4AzContext)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     tenantId4AzContext                  = $($TenantId4AzContext)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage "     skipAzContextSubscriptionValidation = $([bool]$SkipAzContextSubscriptionValidation)" -logMessageForegroundColor 'Cyan'
    #     Logging -preventWriteOutput $true -logMessage '  _______________________________________>' -logMessageForegroundColor 'Cyan'
    # }

    #Region Test-HashtableParameter
    $htParameters = [ordered]@{
        debugAzAPICall                      = $DebugAzAPICall
        gitHubRepository                    = $GitHubRepository
        psVersion                           = $PSVersionTable.PSVersion
        azAccountsVersion                   = $AzAccountsVersion
        azAPICallModuleVersion              = $AzAPICallVersion
        codeRunPlatform                     = $codeRunPlatform
        onAzureDevOpsOrGitHubActions        = [bool]$onAzureDevOpsOrGitHubActions
        onAzureDevOps                       = [bool]$onAzureDevOps
        onGitHubActions                     = [bool]$onGitHubActions
        subscriptionId4AzContext            = $subscriptionId4AzContext
        tenantId4AzContext                  = $tenantId4AzContext
        skipAzContextSubscriptionValidation = [bool]$skipAzContextSubscriptionValidation
    }

    return $htParameters
    #EndRegion Test-HashtableParameter
}
function testAzModules {
    $testCommands = @('Get-AzContext')
    $azModules = @('Az.Accounts')

    Logging -preventWriteOutput $true -logMessage ' Check required Az modules cmdlets'
    foreach ($testCommand in $testCommands) {
        if (-not (Get-Command $testCommand -ErrorAction Ignore)) {
            Logging -preventWriteOutput $true -logMessage "  AzModule test failed: cmdlet '$testCommand' not available - install module(s): '$($azModules -join ', ')'" -logMessageForegroundColor 'Red'
            throw 'Error - check the last console output for details'
        }
        else {
            Logging -preventWriteOutput $true -logMessage "  Az PS module supporting cmdlet '$testCommand' installed"
        }
    }

    #Logging -preventWriteOutput $true -logMessage " Collecting Az modules versions"
    foreach ($azModule in $azModules) {
        #the version of the module that provides the cmdlet in this session: Get-InstalledModule takes seconds, reports the
        #newest installed version (not the one in use) and finds nothing for modules installed without PowerShellGet
        $azModuleVersion = [string](Get-Command -Name $testCommands[0] -ErrorAction Ignore | Where-Object { $_.Source -eq $azModule } | Select-Object -First 1).Version
        if (-not $azModuleVersion) {
            $azModuleVersion = [string](Get-Module -ListAvailable -Name $azModule | Sort-Object -Property Version -Descending | Select-Object -First 1).Version
        }
        if ($azModuleVersion) {
            Logging -preventWriteOutput $true -logMessage "  Az Module $azModule Version: $azModuleVersion"
            Logging -preventWriteOutput $true -logMessage '  Required Az modules cmdlets check succeeded' -logMessageForegroundColor 'Green'
            return $azModuleVersion
        }
        else {
            Logging -preventWriteOutput $true -logMessage "  Az Module $azModule Version: could not be assessed"
            Logging -preventWriteOutput $true -logMessage '  Required Az modules cmdlets check succeeded' -logMessageForegroundColor 'Green'
            return 'n/a'
        }
    }
}
function testSubscription {
    [CmdletBinding()]param(
        [Parameter(Mandatory)]
        [guid]
        $SubscriptionId4Test,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )

    $currentTask = "Check Subscription: '$SubscriptionId4Test' (criteria: quotaId notLike 'AAD*'; state==enabled)"
    Logging -preventWriteOutput $true -logMessage "  $currentTask"
    $uri = "$(($AzAPICallConfiguration['azAPIEndpointUrls']).ARM)/subscriptions/$($SubscriptionId4Test)?api-version=2020-01-01"
    $method = 'GET'
    $testSubscription = AzAPICall -uri $uri -method $method -currentTask $currentTask -listenOn 'Content' -AzAPICallConfiguration $AzAPICallConfiguration

    if ($testSubscription.subscriptionPolicies.quotaId -like 'AAD*' -or $testSubscription.state -ne 'Enabled') {
        if ($testSubscription.subscriptionPolicies.quotaId -like 'AAD*') {
            Logging -preventWriteOutput $true -logMessage "   SubscriptionId '$SubscriptionId4Test' quotaId: '$($testSubscription.subscriptionPolicies.quotaId)'"
        }
        if ($testSubscription.state -ne 'Enabled') {
            Logging -preventWriteOutput $true -logMessage "   SubscriptionId '$SubscriptionId4Test' state: '$($testSubscription.state)'"
        }
        Logging -preventWriteOutput $true -logMessage "   Subscription check - SubscriptionId: '$SubscriptionId4Test' - please define another Subscription (Subscription criteria: quotaId notLike 'AAD*'; state==enabled)"
        Logging -preventWriteOutput $true -logMessage "   Use parameter: -SubscriptionId4AzContext (e.g. -SubscriptionId4AzContext '66f7c01a-ca6c-4ec2-a80b-34cc2dbda7d7')"
        throw 'Error - check the last console output for details'
    }
    else {
        $AzApiCallConfiguration['htParameters'].subscriptionQuotaId = $testSubscription.subscriptionPolicies.quotaId
        Logging -preventWriteOutput $true -logMessage "   Subscription check succeeded - quotaId: '$($testSubscription.subscriptionPolicies.quotaId)'; state: $($testSubscription.state)" -logMessageForegroundColor 'Green'
    }
}
function testUserType {
    param(
        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration
    )

    $userType = 'n/a'
    if ($AzAPICallConfiguration['checkContext'].Account.Type -eq 'User') {
        $currentTask = 'Check AAD UserType'
        Logging -preventWriteOutput $true -logMessage " $currentTask"
        $uri = $AzAPICallConfiguration['azAPIEndpointUrls'].MicrosoftGraph + '/v1.0/me?$select=userType,id'
        $method = 'GET'
        $checkUserType = AzAPICall -AzAPICallConfiguration $AzAPICallConfiguration -uri $uri -method $method -listenOn 'Content' -currentTask $currentTask
        $userType = $checkUserType

        if ($userType -is [string]) {
            #'unknown': the user may not read its own object (see the error rules)
            Logging -preventWriteOutput $true -logMessage "  AAD UserType: $userType" -logMessageForegroundColor 'Yellow'
        }
        else {
            Logging -preventWriteOutput $true -logMessage "  AAD UserType: $($userType.userType); AAD identityId: $($userType.id)" -logMessageForegroundColor 'Yellow'
            Logging -preventWriteOutput $true -logMessage '  AAD UserType check succeeded' -logMessageForegroundColor 'Green'
        }
    }
    return $userType
}
