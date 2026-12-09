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
