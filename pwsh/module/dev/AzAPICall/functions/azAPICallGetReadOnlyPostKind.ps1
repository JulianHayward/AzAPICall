function azAPICallGetReadOnlyPostKind {
    #kind of a POST that only reads, so that sending it again is safe; $null for any other uri:
    #  'ResourceGraph'  Azure Resource Graph query
    #  'GraphAction'    Microsoft Graph read-only action (getByIds, getMemberGroups, ...)
    #  'ARMAction'      Azure Resource Manager read-only action (policyStates/latest/summarize, getEntities, ...)
    #  'MonitorMetrics' Azure Monitor metrics batch query (metrics:getBatch)
    #Used by AzAPICallBatch (which POSTs travel in envelopes) and by the error handler (which POSTs are retried on a 503 or
    #504 by status code). Any other POST, and every PUT, PATCH and DELETE, is treated as a write.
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
    #not listed on purpose: Cost Management query (a read, but with a strict quota of its own; envelopes would not save time)
    $armReadOnlyActionPaths = @(
        '(/[^?#]*)?/providers/Microsoft\.PolicyInsights/policyStates/latest/summarize'
        '/providers/Microsoft\.Management/getEntities'
        '/providers/Microsoft\.Management/serviceGroups/[^/?#]+/listAncestors'
        '/providers/Microsoft\.Carbon/carbonEmissionReports'
    )
    if ($armUrl -and $uri -match "^$([regex]::Escape($armUrl))($($armReadOnlyActionPaths -join '|'))(\?.*)?$") {
        return 'ARMAction'
    }
    $metricsSuffix = [string]$AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics
    if ($metricsSuffix -and $uri -match "^https://[^/?#]+$([regex]::Escape($metricsSuffix))/subscriptions/[^/?#]+/metrics:getBatch(\?.*)?$") {
        return 'MonitorMetrics'
    }
    return $null
}
