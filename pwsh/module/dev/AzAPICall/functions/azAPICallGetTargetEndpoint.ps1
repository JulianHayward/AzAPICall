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
