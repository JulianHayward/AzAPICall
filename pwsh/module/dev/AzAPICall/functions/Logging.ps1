function Logging {
    param (
        [Parameter(Mandatory)]
        [string]
        $logMessage,

        [Parameter()]
        [string]
        $logMessageForegroundColor = $debugForeGroundColor,

        [Parameter()]
        [string]
        $logMessageWriteMethod = $AzAPICallConfiguration['htParameters'].writeMethod,

        [Parameter()]
        [bool]
        $preventWriteOutput
    )

    if (-not $logMessageForegroundColor) {
        $logMessageForegroundColor = 'Cyan'
    }

    if (-not $logMessageWriteMethod -or ($preventWriteOutput -and $logMessageWriteMethod -eq 'Output')) {
        $logMessageWriteMethod = 'Warning'
    }

    #clean the message: no control or invisible characters, no pipeline logging commands, further lines indented
    #(the same rules as azAPICallCleanText, here in full: a runspace may have the text of this function only)
    $logMessage = $logMessage -replace '\r\n?|[\n\x0B\f\x85\u2028\u2029]', "`n" -replace '[\p{Cc}\p{Cf}-[\t\n]]' -replace '##(?=(vso)?\[)', '# #' -replace '(?m)^(\s*):(?=:)', '$1: ' -replace '\n', "`n    "

    switch ($logMessageWriteMethod) {
        'Debug' { Write-Debug $logMessage }
        'Error' { Write-Error $logMessage }
        'Host' { Write-Host $logMessage -ForegroundColor $logMessageForegroundColor }
        'Information' { Write-Information $logMessage }
        'Output' { Write-Output $logMessage }
        'Progress' { Write-Progress $logMessage }
        'Verbose' { Write-Verbose $logMessage -Verbose }
        'Warning' { Write-Warning $logMessage }
        #'Throw' { throw $logMessage } #initazapicall validateset for -WriteMethod does not cover 'Throw'
        default { Write-Host $logMessage -ForegroundColor $logMessageForegroundColor }
    }
}
