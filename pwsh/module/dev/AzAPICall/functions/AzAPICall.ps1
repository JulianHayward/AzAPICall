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
