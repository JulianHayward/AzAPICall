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
    #host and port only: without a path, the text up to the third slash also holds the query or fragment, which must not
    #decide the endpoint (and so which token is sent), for example 'https://example.org?x=.metrics.monitor.azure.com'
    $uriSplitted[2] = ($uriSplitted[2] -split '[?#]', 2)[0]
    if ($AzAPICallConfiguration['azAPIEndpointUrls'].Storage.where({ [System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($_))" })) {
        return 'Storage'
    }
    if ([System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorIngest))") {
        return 'MonitorIngest'
    }
    #defined for some clouds only (setAzureEnvironment); without the key, the host is unknown
    if ($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics -and $uriSplitted[2] -like "*$($AzAPICallConfiguration['azAPIEndpointUrls'].MonitorMetrics)") {
        return 'MonitorMetrics'
    }
    if ([System.Text.RegularExpressions.Regex]::Escape($uriSplitted[2]) -like "*$([System.Text.RegularExpressions.Regex]::Escape($AzAPICallConfiguration['azAPIEndpointUrls'].Kusto))") {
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
            throw "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'"
        }
        Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
        Logging -preventWriteOutput $true -logMessage "!c712e5a2 Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository)" -logMessageForegroundColor 'Yellow'
        throw "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'"
    }
    Logging -preventWriteOutput $true -logMessage "[AzAPICall $($AzApiCallConfiguration['htParameters'].azAPICallModuleVersion)] Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'" -logMessageForegroundColor 'Yellow'
    Logging -preventWriteOutput $true -logMessage "!ab981d8f Please report at $($AzApiCallConfiguration['htParameters'].gitHubRepository)" -logMessageForegroundColor 'Yellow'
    throw "Error - Unknown targetEndpoint: '$($uriSplitted[2])'; `$uri: '$uri'"
}
