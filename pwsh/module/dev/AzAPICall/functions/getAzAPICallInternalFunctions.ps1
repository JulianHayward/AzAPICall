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
