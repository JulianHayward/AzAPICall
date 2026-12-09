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
