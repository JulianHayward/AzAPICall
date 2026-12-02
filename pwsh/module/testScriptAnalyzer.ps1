# Runs PSScriptAnalyzer on pwsh/ with the settings of this repository and fails on findings that are not accepted below.
# Used by .github/workflows/psScriptAnalyzer.yml; run it from the repository root:
#   ./pwsh/module/testScriptAnalyzer.ps1
# The generated build output (pwsh/module/build) is skipped: it is a copy of pwsh/module/dev (see testBuildConsistency.ps1).
# Accepted findings are counted per rule and file; more findings than listed fail, so does a finding in another rule or file.
# When a change removes findings, lower the count here.
$ErrorActionPreference = 'Stop'
$settings = './.github/linters/.powershell-psscriptanalyzer.psd1'
$accepted = @{
    'PSAvoidInvokingEmptyMembers|pwsh/module/dev/AzAPICall/functions/getARMLocations.ps1'          = 1
    'PSAvoidInvokingEmptyMembers|pwsh/module/dev/AzAPICall/functions/setAzureEnvironment.ps1'      = 5
    'PSAvoidUsingEmptyCatchBlock|pwsh/AzAPICallExample.ps1'                                        = 2
    'PSReviewUnusedParameter|pwsh/module/dev/AzAPICall/functions/AzAPICall.ps1'                    = 1
    'PSUseBOMForUnicodeEncodedFile|pwsh/AzAPICallExample.ps1'                                      = 1
    'PSUseBOMForUnicodeEncodedFile|pwsh/module/dev/AzAPICall/functions/AzAPICallRuleSet.ps1'       = 1
    'PSUseBOMForUnicodeEncodedFile|pwsh/module/dev/AzAPICall/functions/getARMLocations.ps1'        = 1
    'PSUseDeclaredVarsMoreThanAssignments|pwsh/AzAPICallExample.ps1'                               = 1
    'PSUseDeclaredVarsMoreThanAssignments|pwsh/module/dev/AzAPICall/functions/AzAPICall.ps1'       = 2
}

$root = (Get-Location).Path
$buildRoot = Join-Path $root 'pwsh/module/build'
$findings = @(Invoke-ScriptAnalyzer -Path ./pwsh -Recurse -Settings $settings | Where-Object { -not $_.ScriptPath.StartsWith($buildRoot, [System.StringComparison]::OrdinalIgnoreCase) })
$new = foreach ($group in ($findings | Group-Object -Property { "$($_.RuleName)|$($_.ScriptPath.Substring($root.Length + 1).Replace('\', '/'))" })) {
    if ($group.Count -gt [int]$accepted[$group.Name]) { $group.Group }
}
foreach ($finding in $new) {
    $file = $finding.ScriptPath.Substring($root.Length + 1).Replace('\', '/')
    if ($env:GITHUB_ACTIONS -eq 'true') {
        Write-Host "::error file=$file,line=$($finding.Line)::$($finding.RuleName): $($finding.Message)"
    }
    else {
        Write-Host "ERROR: $($file):$($finding.Line) $($finding.RuleName): $($finding.Message)" -ForegroundColor Red
    }
}
if (@($new).Count -gt 0) {
    Write-Host "$(@($new).Count) finding(s) in a rule and file above the accepted count (all findings: $($findings.Count))"
    exit 1
}
Write-Host "OK: $($findings.Count) findings, all accepted"
