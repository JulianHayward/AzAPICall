function azAPICallAddResponseToCollection {
    #adds one successful response to the result collection according to listenOn (all modes except StatusCode,
    #which returns immediately in the caller); returns a short debug message
    param (
        [Parameter(Mandatory)]
        [string]
        $listenOn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [System.Collections.ArrayList]
        $collection,

        [Parameter()]
        [object]
        $content,

        [Parameter()]
        [object]
        $rawResponse,

        [Parameter()]
        [bool]
        $isResourceGraph
    )

    if ($listenOn -eq 'Headers') {
        $null = $collection.Add($rawResponse.Headers)
        return "listenOn=Headers ($((($rawResponse.Headers)).count))"
    }
    if ($listenOn -eq 'Content') {
        if ($isResourceGraph) {
            #rows (resultFormat objectArray) are added one by one; a table (resultFormat table: columns and rows) is added as
            #one object; no data adds nothing
            if ($content.data -is [System.Collections.ICollection]) {
                $null = $collection.AddRange($content.data)
            }
            elseif ($null -ne $content.data) {
                $null = $collection.Add($content.data)
            }
        }
        else {
            $null = $collection.Add($content)
        }
        return "listenOn=Content ($((($content)).count))"
    }
    if ($listenOn -eq 'ContentProperties') {
        if (($content.properties.rows).Count -gt 0) {
            $null = $collection.Add($content)
        }
        return "listenOn=ContentProperties ($(($content.properties.rows).count))"
    }
    if ($listenOn -eq 'Raw') {
        $null = $collection.Add($rawResponse)
        return "listenOn=Raw ($(($rawResponse).count))"
    }
    if (($content).value) {
        foreach ($entry in $content.value) {
            $null = $collection.Add($entry)
        }
        return "listenOn=Default(Value) value exists ($((($content).value).count))"
    }
    return 'listenOn=Default(Value) value not exists; return empty array'
}
