function azAPICallGetNextPage {
    #detects how a successful response continues; the caller handles duplicates (restart) and follows the result
    #returns @{ kind; uri; body; skipToken; isDuplicate; debugMessage }
    #kind: nextLink | skipToken | odataNextLink | propertiesNextLink | storageNextMarker | none
    param (
        [Parameter()]
        [object]
        $content,

        [Parameter(Mandatory)]
        [string]
        $uri,

        [Parameter()]
        [string]
        $body,

        [Parameter()]
        [bool]
        $isResourceGraph,

        [Parameter()]
        [object]
        $storageResponseXML
    )

    #ARM sometimes writes the default port into the link (https://management.azure.com:443/...): remove it from the host part
    #only (never from the path or query), before the link is compared with the current uri
    $removeDefaultPort = { param([string]$link) $link -replace '^(https://[^/?#:]+):443(?=[/?#]|$)', '$1' }
    $currentUri = & $removeDefaultPort $uri

    if (-not [string]::IsNullOrWhiteSpace($content.nextLink)) {
        $nextUri = & $removeDefaultPort $content.nextLink
        return @{ kind = 'nextLink'; uri = $nextUri; isDuplicate = ($currentUri -eq $nextUri); debugMessage = "nextLink: $nextUri" }
    }

    if ($content.'$skipToken' -and $isResourceGraph) {
        #Azure Resource Graph: the token goes into the request body (options.$skiptoken)
        $nextPage = @{ kind = 'skipToken'; uri = $uri; body = $null; skipToken = $content.'$skipToken'; isDuplicate = $false; debugMessage = "`$skipToken: $($content.'$skipToken')" }
        if ($body) {
            $bodyHt = $body | ConvertFrom-Json -AsHashtable
            if ($bodyHt.options) {
                if ($bodyHt.options.'$skiptoken') {
                    if ($bodyHt.options.'$skiptoken' -eq $content.'$skipToken') {
                        $nextPage.isDuplicate = $true
                        $bodyHt.options.remove('$skiptoken')
                    }
                    else {
                        $bodyHt.options.'$skiptoken' = $content.'$skipToken'
                    }
                }
                else {
                    $bodyHt.options.'$skiptoken' = $content.'$skipToken'
                }
            }
            else {
                $bodyHt.options = @{}
                $bodyHt.options.'$skiptoken' = $content.'$skipToken'
            }
            $nextPage.body = $bodyHt | ConvertTo-Json -Depth 99
        }
        return $nextPage
    }

    if (-not [string]::IsNullOrWhiteSpace($content.'@oData.nextLink')) {
        $nextUri = & $removeDefaultPort $content.'@odata.nextLink'
        return @{ kind = 'odataNextLink'; uri = $nextUri; isDuplicate = ($currentUri -eq $nextUri); debugMessage = "@oData.nextLink: $nextUri" }
    }

    if ($content.properties.nextLink) {
        $nextUri = & $removeDefaultPort $content.properties.nextLink
        return @{ kind = 'propertiesNextLink'; uri = $nextUri; isDuplicate = ($currentUri -eq $nextUri); debugMessage = "nextLink: $nextUri" }
    }

    if ($storageResponseXML.EnumerationResults.NextMarker -is [string] -and $storageResponseXML.EnumerationResults.NextMarker) {
        #Storage XML listings: the opaque marker goes into the 'marker' query parameter (encoded once); other parameters stay
        $marker = $storageResponseXML.EnumerationResults.NextMarker
        $uriParts = $uri -split '\?', 2
        $queryParts = @()
        if ($uriParts.Count -gt 1) { $queryParts = @($uriParts[1] -split '&' | Where-Object { $_ }) }
        $currentMarker = $null
        $currentMarkerPart = $queryParts | Where-Object { $_ -like 'marker=*' } | Select-Object -First 1
        if ($currentMarkerPart) { $currentMarker = [uri]::UnescapeDataString($currentMarkerPart.Substring(7)) }
        $nextQuery = @($queryParts | Where-Object { $_ -notlike 'marker=*' }) + "marker=$([uri]::EscapeDataString($marker))"
        $nextUri = "$($uriParts[0])?$($nextQuery -join '&')"
        return @{ kind = 'storageNextMarker'; uri = $nextUri; isDuplicate = ($currentMarker -ceq $marker); debugMessage = "NextMarker found: $marker" }
    }

    return @{ kind = 'none'; uri = $null; isDuplicate = $false; debugMessage = 'NextLink/skipToken/NextMarker: none' }
}
