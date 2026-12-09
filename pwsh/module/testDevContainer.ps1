# Checks inside the dev container (.devcontainer/devcontainer.json, also the GitHub Codespace of this repository) that it is
# ready for developing AzAPICall without installing anything:
# - PowerShell in the version of the feature, the modules of the feature, git
# - no AzAPICall or AzAPICallBeta installed from the PowerShell Gallery ('Import-Module AzAPICall' would load that instead of this code)
# - the development manifest imports, and its version is the manifest version
# - the extensions of the dev container are the recommendations of .vscode/extensions.json
# Used by .github/workflows/devContainer.yml; run it from the repository root inside the container:
#   pwsh -NoProfile -File pwsh/module/testDevContainer.ps1
$ErrorActionPreference = 'Stop'
$script:failures = 0

function Write-CheckResult {
    param([bool]$Ok, [string]$Message)
    if ($Ok) {
        Write-Host "OK: $Message"
    }
    else {
        $script:failures++
        if ($env:GITHUB_ACTIONS -eq 'true') { Write-Host "::error::$Message" } else { Write-Host "ERROR: $Message" -ForegroundColor Red }
    }
}

$devContainer = Get-Content -Raw -LiteralPath .devcontainer/devcontainer.json | ConvertFrom-Json
$feature = $devContainer.features.'ghcr.io/devcontainers/features/powershell:2'

$expectedVersion = [version]$feature.version
$actualVersion = $PSVersionTable.PSVersion
Write-CheckResult -Ok ($actualVersion.Major -eq $expectedVersion.Major -and $actualVersion.Minor -eq $expectedVersion.Minor) -Message "PowerShell $actualVersion (feature: $($feature.version))"

foreach ($module in @($feature.modules -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    $name = ($module -split '==')[0]
    $installed = @(Get-Module -ListAvailable -Name $name)
    Write-CheckResult -Ok ($installed.Count -gt 0) -Message "module $name installed$(if ($installed) { " ($($installed[0].Version))" })"
}

$published = @(Get-Module -ListAvailable -Name AzAPICall, AzAPICallBeta | Where-Object { $_.ModuleBase -notlike "$((Get-Location).Path)*" })
Write-CheckResult -Ok ($published.Count -eq 0) -Message "no AzAPICall or AzAPICallBeta installed outside the repository$(if ($published) { " (found: $(($published | ForEach-Object { "$($_.Name) $($_.Version) in $($_.ModuleBase)" }) -join '; '))" })"

$git = Get-Command git -ErrorAction SilentlyContinue
Write-CheckResult -Ok ([bool]$git) -Message 'git available'

$manifest = Import-PowerShellDataFile -LiteralPath ./pwsh/module/dev/AzAPICall/AzAPICall.psd1
$module = Import-Module ./pwsh/module/dev/AzAPICall/AzAPICall.psd1 -Force -PassThru
$commands = @(Get-Command -Module $module.Name -Name AzAPICall, AzAPICallBatch, initAzAPICall -ErrorAction SilentlyContinue)
Write-CheckResult -Ok ($module.Version -eq [version]$manifest.ModuleVersion -and $commands.Count -eq 3) -Message "development manifest imports (AzAPICall $($module.Version); $($commands.Count) of 3 commands: AzAPICall, AzAPICallBatch, initAzAPICall)"
Remove-Module $module.Name -Force

$analyzer = @(Invoke-ScriptAnalyzer -Path ./pwsh/module/testDevContainer.ps1 -Settings ./.github/linters/.powershell-psscriptanalyzer.psd1)
Write-CheckResult -Ok ($analyzer.Count -eq 0) -Message "PSScriptAnalyzer runs ($($analyzer.Count) findings in this script)"

$recommended = @((Get-Content -Raw -LiteralPath .vscode/extensions.json | ConvertFrom-Json).recommendations | Sort-Object)
$containerExtensions = @($devContainer.customizations.vscode.extensions | Sort-Object)
Write-CheckResult -Ok (($recommended -join ',') -eq ($containerExtensions -join ',')) -Message "dev container extensions equal .vscode/extensions.json ($($containerExtensions -join ', '))"

if ($script:failures) { exit 1 }
Write-Host 'OK: the dev container is ready'
