function AzAPICallBatch {
    <#
    .SYNOPSIS
    Runs many AzAPICall requests in one call; Microsoft Graph GET requests travel in $batch envelopes (up to 20 per envelope).

    .DESCRIPTION
    Returns, per request, what AzAPICall would return for it. Microsoft Graph GET requests (v1.0 and beta; listenOn Value,
    Content, ContentProperties or StatusCode) are sent in $batch envelopes; items are shaped, paged, retried and
    error-handled like AzAPICall does. All other requests, and Graph requests that cannot be batched, are sent with
    AzAPICall one by one (route 'Single'). A batch saves HTTP round trips; each item still counts against Graph limits.

    .PARAMETER requests
    Hashtables or objects with: id (required, unique), uri (required, absolute https), and optionally method, body,
    listenOn, consistencyLevel, noPaging, validateAccess, skipOnErrorCode, currentTask, unhandledErrorAction, caller,
    saResourceGroupName (same meaning as the AzAPICall parameters).

    .PARAMETER unhandledErrorAction
    Default for requests that do not set their own: Stop (the first unhandled error throws, as AzAPICall does),
    Continue or ContinueQuiet (the request ends with Outcome 'Failed' and the results collected so far).

    .PARAMETER maxBatchSize
    Requests per $batch envelope (Microsoft Graph allows at most 20).

    .PARAMETER noFallback
    When a whole envelope fails, mark its requests 'Failed' instead of sending them with AzAPICall one by one.

    .OUTPUTS
    Ordered dictionary in input order: id -> [PSCustomObject]@{ Id; Uri; Result; Outcome; StatusCode; Error; Pages; Tries; Via }
    Result is what AzAPICall returns. Outcome: Success, Returned (error handler returned a value), Skipped (skipOnErrorCode),
    Failed (unhandled error under Continue/ContinueQuiet, or a retry budget ran out), Single (sent with AzAPICall).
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
        [ValidateRange(1, 20)]
        [int]
        $maxBatchSize = 20,

        [Parameter()]
        [switch]
        $noFallback
    )

    #internal helper functions (see AzAPICall)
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
    #item records (created by initAzAPICall); envelopes are tracked by AzAPICall in arrayAPICallTracking
    $batchItemTracking = $AzAPICallConfiguration['arrayAPICallTrackingBatchItems']
    $batchableListenOn = @('Value', 'Content', 'ContentProperties', 'StatusCode')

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
        $id = [string]$fields['id']
        if ($results.Contains($id)) { throw "Error - AzAPICallBatch: duplicate id '$id'" }
        if ([string]$fields['uri'] -notlike 'https://*') { throw "Error - AzAPICallBatch: request '$id' needs an absolute https uri (got: '$($fields['uri'])')" }
        $itemListenOn = if ($fields['listenOn']) { [string]$fields['listenOn'] } else { 'Value' }
        if ($itemListenOn -notin $validListenOn) { throw "Error - AzAPICallBatch: request '$id' has an invalid listenOn '$itemListenOn' (valid: $($validListenOn -join ', '))" }
        $itemUnhandledErrorAction = if ($fields['unhandledErrorAction']) { [string]$fields['unhandledErrorAction'] } else { $unhandledErrorAction }
        if ($itemUnhandledErrorAction -notin @('Stop', 'Continue', 'ContinueQuiet')) { throw "Error - AzAPICallBatch: request '$id' has an invalid unhandledErrorAction '$itemUnhandledErrorAction'" }
        if ($fields['body']) {
            try { $null = [string]$fields['body'] | ConvertFrom-Json -ErrorAction Stop }
            catch { throw "Error - AzAPICallBatch: request '$id' has a body that is not JSON" }
        }

        $workItem = @{
            Id                    = $id
            OriginalUri           = [string]$fields['uri']
            Uri                   = [string]$fields['uri']
            Method                = $(if ($fields['method']) { ([string]$fields['method']).ToUpper() } else { 'GET' })
            Body                  = $fields['body']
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
        if ($workItem.ForceSingle -or $workItem.Method -ne 'GET' -or $workItem.Body -or $workItem.ListenOn -notin $batchableListenOn -or -not $graphUrl) {
            return 'Single'
        }
        if ($workItem.Uri -match "^$([regex]::Escape($graphUrl))/(v1\.0|beta)(/.*)$") {
            return "GraphBatch:$($Matches[1])"
        }
        return 'Single'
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
        if (-not $results[$workItem.Id].Error) { setItemError -workItem $workItem -statusCode $results[$workItem.Id].StatusCode -message $reason }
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

    function invokeSingleCall {
        #the whole request as one AzAPICall call: full parity, any endpoint, any listenOn
        param ([Parameter(Mandatory)][hashtable]$workItem)
        $singleCall = getSingleCallParameters -workItem $workItem
        $itemResult = $results[$workItem.Id]
        $itemResult.Via = 'Single'
        $itemResult.Result = AzAPICall @singleCall
        setFinal -workItem $workItem -outcome 'Single'
    }

    function invokeTailHandOff {
        #the remaining pages of a request that already has pages: AzAPICall with listenOn Raw returns one response per page
        param ([Parameter(Mandatory)][hashtable]$workItem)
        debugAzAPICallBatch -debugMessage "[$($workItem.Id)] remaining pages via AzAPICall: $($workItem.Uri)"
        $singleCall = getSingleCallParameters -workItem $workItem
        $singleCall.listenOn = 'Raw'
        $singleCall.Remove('noPaging')
        $pages = AzAPICall @singleCall
        foreach ($page in @($pages)) {
            if ($null -eq $page) { continue }
            if ($page.PSObject.Properties['StatusCode'] -and $page.PSObject.Properties['Content']) {
                $pageContent = $page.Content
                try { $pageContent = $page.Content | ConvertFrom-Json -ErrorAction Stop } catch { $pageContent = $page.Content }
                $results[$workItem.Id].StatusCode = [int]$page.StatusCode
                $workItem.Pages++
                $null = azAPICallAddResponseToCollection -listenOn $workItem.ListenOn -collection $workItem.Collection -content $pageContent -rawResponse $page -isResourceGraph $false
            }
            else {
                #a value returned by the error handler replaces the result, as in a single call
                $results[$workItem.Id].Result = $page
                setFinal -workItem $workItem -outcome 'Returned'
                return
            }
        }
        setFinal -workItem $workItem -outcome 'Success' -resultFromCollection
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

    function processItemResponse {
        #one item of a $batch response, handled like AzAPICall handles one response
        param ([Parameter(Mandatory)][hashtable]$workItem, [Parameter(Mandatory)][int]$status, $headers, $body)
        $itemResult = $results[$workItem.Id]
        $itemResult.StatusCode = $status
        $nowTicks = azAPICallUtcNowTicks

        #region success
        if ($status -ge 200 -and $status -le 204) {
            $workItem.RetryState.TokenRefresh = 0
            $workItem.RetryState.Throttle = 0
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
            debugAzAPICallBatch -debugMessage "[$($workItem.Id)] $(azAPICallAddResponseToCollection -listenOn $workItem.ListenOn -collection $workItem.Collection -content $content -rawResponse $null -isResourceGraph $false)"
            if ($workItem.NoPaging) {
                setFinal -workItem $workItem -outcome 'Success' -resultFromCollection
                return
            }
            $nextPage = azAPICallGetNextPage -content $content -uri $workItem.Uri -isResourceGraph $false
            if ($nextPage.kind -in @('nextLink', 'odataNextLink', 'propertiesNextLink')) {
                if ($nextPage.isDuplicate) {
                    if ($workItem.DuplicateLinkRestarts -gt 3) {
                        stopOrFail -workItem $workItem -reason "the next page link repeats the request (restarted $($workItem.DuplicateLinkRestarts) times)"
                        return
                    }
                    $workItem.DuplicateLinkRestarts++
                    Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $($workItem.CurrentTask) - next page link equals the request uri - re-starting (#$($workItem.DuplicateLinkRestarts)) in 10 seconds"
                    $workItem.Collection = [System.Collections.ArrayList]@()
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

        if ($nonJsonError) {
            #as AzAPICall's unexpected-error path: up to 6 retries after 1, 1, 2, 4, 8, 16 seconds
            $workItem.UnexpectedErrorCount++
            if ($workItem.UnexpectedErrorCount -lt 7) {
                $waitSeconds = @(1, 1, 2, 4, 8, 16, 32, 64, 128)[$workItem.UnexpectedErrorCount]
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
            targetEndpoint           = 'MicrosoftGraph'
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
            if ($handlerResponse.retryAfterSeconds -gt 0) { $waitSeconds = [Math]::Min([double]$handlerResponse.retryAfterSeconds, $throttleSettings.maxWaitSeconds) }
            if ($handlerResponse.throttled -or $status -eq 429) {
                $workItem.RetryState.Throttle++
                $workItem.RetryState.ThrottleWaitSeconds += $waitSeconds
                if ($throttleSettings.maxThrottleRetries -gt 0 -and $workItem.RetryState.Throttle -gt $throttleSettings.maxThrottleRetries) {
                    stopOrFail -workItem $workItem -reason "throttle budget exhausted (maxThrottleRetries $($throttleSettings.maxThrottleRetries) reached)"
                    return
                }
                if ($throttleSettings.maxThrottleWaitSeconds -gt 0 -and $workItem.RetryState.ThrottleWaitSeconds -gt $throttleSettings.maxThrottleWaitSeconds) {
                    stopOrFail -workItem $workItem -reason "throttle budget exhausted (cumulative throttle wait would exceed maxThrottleWaitSeconds $($throttleSettings.maxThrottleWaitSeconds))"
                    return
                }
                if ($useSharedCooldown) {
                    $throttleScope = azAPICallGetThrottleScope -Uri $workItem.Uri -Method $workItem.Method -TargetEndpoint 'MicrosoftGraph'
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
                stopOrFail -workItem $workItem -reason "token refresh budget exhausted ($tokenRefreshLimit refreshes, MicrosoftGraph)"
                return
            }
            $null = $tokenRefreshEndpoints.Add('MicrosoftGraph')
            $workItem.NotBeforeTicks = $nowTicks + [long]([double]$handlerResponse.retryAfterSeconds * [TimeSpan]::TicksPerSecond)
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

    function invokeGraphEnvelope {
        #sends up to 20 Graph requests in one $batch envelope and processes every item response
        param ([Parameter(Mandatory)][string]$version, [Parameter(Mandatory)][object[]]$chunk, [Parameter(Mandatory)][bool]$fallbackToSingleCalls)
        $versionRoot = "$graphUrl/$version"
        $itemsByKey = @{}
        $envelopeRequests = for ($i = 0; $i -lt $chunk.Count; $i++) {
            $workItem = $chunk[$i]
            $itemsByKey["$i"] = $workItem
            if ($workItem.NextIsPage) { $workItem.NextIsPage = $false } else { $workItem.TryCounter++ }
            $envelopeRequest = [ordered]@{ id = "$i"; method = 'GET'; url = $workItem.Uri.Substring($versionRoot.Length) }
            if ($workItem.ConsistencyLevel) { $envelopeRequest.headers = @{ ConsistencyLevel = $workItem.ConsistencyLevel } }
            $envelopeRequest
        }
        $envelopeCall = @{
            AzAPICallConfiguration = $AzAPICallConfiguration
            uri                    = "$versionRoot/`$batch"
            method                 = 'POST'
            body                   = (@{ requests = @($envelopeRequests) } | ConvertTo-Json -Depth 5 -Compress)
            listenOn               = 'Content'
            noPaging               = $true
            unhandledErrorAction   = 'ContinueQuiet'
            currentTask            = "$currentTask - Microsoft Graph $version `$batch ($($chunk.Count) requests, round $round)"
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
            Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $currentTask - Microsoft Graph `$batch envelope failed ($reason) - $(if ($fallbackToSingleCalls) { 'sending its requests one by one' } else { 'requests fail (-noFallback)' })" -logMessageForegroundColor 'Yellow'
            foreach ($workItem in $chunk) {
                if (-not $fallbackToSingleCalls) {
                    stopOrFail -workItem $workItem -reason "Microsoft Graph `$batch envelope failed ($reason)"
                }
                else {
                    $workItem.ForceSingle = $true
                }
            }
            return
        }

        $answered = @{}
        foreach ($itemResponse in @($envelope.responses)) {
            $key = [string]$itemResponse.id
            $workItem = $itemsByKey[$key]
            if ($null -eq $workItem -or $answered.ContainsKey($key)) { continue }
            $answered[$key] = $true
            $results[$workItem.Id].Via = 'GraphBatch'
            if ($null -ne $batchItemTracking) {
                $itemStatus = [int]$itemResponse.status
                $null = $batchItemTracking.Add([PSCustomObject]@{
                        CurrentTask                          = $workItem.CurrentTask
                        TargetEndpoint                       = 'MicrosoftGraph'
                        Uri                                  = $workItem.Uri
                        Method                               = $workItem.Method
                        TryCounter                           = $workItem.TryCounter
                        TryCounterUnexpectedError            = $workItem.UnexpectedErrorCount
                        TryCounterConnectionRelatedError     = 0
                        RetryAuthorizationFailedCounter      = $(if ($workItem.RetryState.AuthorizationFailed) { $workItem.RetryState.AuthorizationFailed } else { $null })
                        RestartDueToDuplicateNextlinkCounter = $workItem.DuplicateLinkRestarts
                        TimeStamp                            = (Get-Date -Format 'yyyyMMddHHmmssms')
                        Duration                             = $envelopeStopwatch.Elapsed.TotalSeconds
                        StatusCode                           = $itemStatus
                        StatusCodePhrase                     = $(try { [string][System.Net.HttpStatusCode]$itemStatus } catch { 'n/a' })
                        RawException                         = $null
                        BatchItemId                          = $workItem.Id
                        BatchRound                           = $round
                        BatchUri                             = $envelopeCall.uri
                        Via                                  = 'GraphBatch'
                    })
            }
            processItemResponse -workItem $workItem -status ([int]$itemResponse.status) -headers $itemResponse.headers -body $itemResponse.body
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
    #endregion helpers

    #region scheduler: rounds until every request is done
    $tokenRefreshEndpoints = [System.Collections.Generic.HashSet[string]]::new()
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
            if ($useSharedCooldown -and (getRoute -workItem $workItem) -ne 'Single') {
                $throttleScope = azAPICallGetThrottleScope -Uri $workItem.Uri -Method $workItem.Method -TargetEndpoint 'MicrosoftGraph'
                $waitMilliseconds = [Math]::Max($waitMilliseconds, (azAPICallThrottle -AzAPICallConfiguration $AzAPICallConfiguration -scope $throttleScope))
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
        foreach ($endpoint in $tokenRefreshEndpoints) {
            Logging -preventWriteOutput $true -logMessage "$azAPICallBatchInfo $currentTask - requesting new bearer token ($endpoint)"
            createBearerToken -targetEndPoint $endpoint -AzAPICallConfiguration $AzAPICallConfiguration
        }
        $tokenRefreshEndpoints.Clear()

        foreach ($routeGroup in @($ready | Group-Object -Property { getRoute -workItem $_ })) {
            $groupItems = @($routeGroup.Group)
            if ($routeGroup.Name -eq 'Single' -or $groupItems.Count -eq 1) {
                #one request alone gains nothing from an envelope (also the long tail of a paged list)
                foreach ($workItem in $groupItems) {
                    if ($workItem.Pages -gt 0) { invokeTailHandOff -workItem $workItem } else { invokeSingleCall -workItem $workItem }
                }
                continue
            }
            $version = $routeGroup.Name -replace '^GraphBatch:'
            for ($offset = 0; $offset -lt $groupItems.Count; $offset += $maxBatchSize) {
                $chunk = @($groupItems[$offset..([Math]::Min($offset + $maxBatchSize, $groupItems.Count) - 1)])
                invokeGraphEnvelope -version $version -chunk $chunk -fallbackToSingleCalls (-not $noFallback)
            }
        }
    }
    #endregion scheduler

    return $results
}
