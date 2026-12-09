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
