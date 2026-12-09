function azAPICallUnroll {
    #output contract of AzAPICall in one place: an empty collection emits nothing ($null when assigned),
    #one element emits that element, more elements emit each element (Object[] when assigned)
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [System.Collections.ArrayList]
        $collection
    )

    return [PSCustomObject]$collection
}
