function azAPICallCleanText {
    #text for an exception message: one line, without control or invisible characters and pipeline logging commands (see Logging)
    param (
        [Parameter()]
        [string]
        $text
    )

    return ($text -replace '\r\n?|[\n\x0B\f\x85\u2028\u2029]', ' ' -replace '[\p{Cc}\p{Cf}-[\t]]' -replace '##(?=(vso)?\[)', '# #' -replace '^(\s*):(?=:)', '$1: ')
}
