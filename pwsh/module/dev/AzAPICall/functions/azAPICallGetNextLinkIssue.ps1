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
