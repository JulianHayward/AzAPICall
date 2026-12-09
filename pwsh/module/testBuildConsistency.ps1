# Checks the generated packages (pwsh/module/build) against pwsh/module/dev, for AzAPICall and AzAPICallBeta.
# Used by .github/workflows/buildConsistency.yml; run it from the repository root on a clean working tree.
#
#   ./pwsh/module/testBuildConsistency.ps1
#     Rebuilds both packages with buildModule.ps1 -test and fails when the result differs from the committed build output,
#     or when a committed ZIP does not contain the committed package files. The ZIPs and the version helper are restored
#     afterwards; rebuilt package files that differ stay in the working tree for inspection.
#
#   ./pwsh/module/testBuildConsistency.ps1 -BaseRef <ref>
#     For pull requests: a package whose built code differs from <ref> must have a higher version there
#     (ModuleVersion, or the same ModuleVersion with a later Prerelease label or none).
param(
    [Parameter()]
    [string]
    $BaseRef
)

$ErrorActionPreference = 'Stop'
$packages = @(
    @{ Name = 'AzAPICall'; Manifest = 'pwsh/module/dev/AzAPICall/AzAPICall.psd1'; BuildSwitches = @('-test') }
    @{ Name = 'AzAPICallBeta'; Manifest = 'pwsh/module/dev/AzAPICall/AzAPICallBeta.psd1'; BuildSwitches = @('-test', '-beta') }
)
#both builds rewrite this source file with their own version; the build output holds the version of each package
$versionHelper = 'pwsh/module/dev/AzAPICall/functions/getAzAPICallVersion.ps1'
$script:failures = 0

function Write-CheckError {
    param([string]$Message, [string]$File)
    $script:failures++
    if ($env:GITHUB_ACTIONS -eq 'true') {
        if ($File) { Write-Host "::error file=$File::$Message" } else { Write-Host "::error::$Message" }
    }
    else {
        Write-Host "ERROR: $Message$(if ($File) { " ($File)" })" -ForegroundColor Red
    }
}

function Get-PackageVersion {
    param([string]$ManifestText)
    $file = New-TemporaryFile
    try {
        Set-Content -LiteralPath $file -Value $ManifestText -Encoding utf8
        $data = Import-PowerShellDataFile -LiteralPath $file
    }
    finally {
        Remove-Item -LiteralPath $file -Force
    }
    [pscustomobject]@{ Version = [version]$data.ModuleVersion; Prerelease = [string]$data.PrivateData.PSData.Prerelease }
}

function Format-PackageVersion {
    param($v)
    if ($v.Prerelease) { "$($v.Version)-$($v.Prerelease)" } else { "$($v.Version)" }
}

function Test-VersionHigher {
    #SemVer order as on the PowerShell Gallery: 2.1.0-preview1 < 2.1.0-preview2 < 2.1.0
    param($Head, $Base)
    if ($Head.Version -ne $Base.Version) { return $Head.Version -gt $Base.Version }
    if (-not $Base.Prerelease) { return $false }
    if (-not $Head.Prerelease) { return $true }
    return [string]::Compare($Head.Prerelease, $Base.Prerelease, [System.StringComparison]::OrdinalIgnoreCase) -gt 0
}

function Get-ZipTextContent {
    #ZIP entry path (below the package directory) -> content with LF line endings
    param([string]$ZipPath)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $result = @{}
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) { continue }
            $reader = [System.IO.StreamReader]::new($entry.Open())
            try { $result[$entry.FullName.Replace('\', '/')] = $reader.ReadToEnd().Replace("`r`n", "`n") } finally { $reader.Dispose() }
        }
    }
    finally {
        $zip.Dispose()
    }
    return $result
}

function Get-ChangedFile {
    #git status goes by the file size before it looks at the content: a rebuilt file that differs from the checkout only in
    #its line endings is listed as modified. It is not a difference when its content, converted as Git stores it, equals
    #the index; git add then only refreshes the cached file size (nothing is staged)
    param([string[]]$Path)
    foreach ($line in @(git status --porcelain -- @Path)) {
        $file = $line.Substring(3)
        if ($line.StartsWith(' M') -and (git hash-object -- $file) -eq (git rev-parse ":$file")) {
            git add -- $file 2>$null
            continue
        }
        $line
    }
}

if ($BaseRef) {
    #a reference that does not resolve must not read as 'changed' and then as 'new package'
    $null = git rev-parse --verify --quiet "$BaseRef^{commit}"
    if ($LASTEXITCODE -ne 0) {
        Write-CheckError -Message "the base reference '$BaseRef' does not resolve to a commit"
        exit 1
    }
    foreach ($package in $packages) {
        $buildPaths = @("pwsh/module/build/$($package.Name)/functions", "pwsh/module/build/$($package.Name)/$($package.Name).psm1")
        git diff --quiet $BaseRef -- @buildPaths
        if ($LASTEXITCODE -gt 1) {
            Write-CheckError -Message "$($package.Name): git diff against '$BaseRef' failed (exit code $LASTEXITCODE)"
            continue
        }
        if ($LASTEXITCODE -eq 0) {
            Write-Host "$($package.Name): built code unchanged against $BaseRef - no version check"
            continue
        }
        $baseText = git show "$($BaseRef):$($package.Manifest)" 2>$null | Out-String
        if ($LASTEXITCODE -ne 0 -or -not $baseText.Trim()) {
            Write-Host "$($package.Name): no manifest on $BaseRef - new package, no version check"
            continue
        }
        $base = Get-PackageVersion -ManifestText $baseText
        $head = Get-PackageVersion -ManifestText (Get-Content -Raw -LiteralPath $package.Manifest)
        if (Test-VersionHigher -Head $head -Base $base) {
            Write-Host "OK: $($package.Name) $(Format-PackageVersion $head) > $(Format-PackageVersion $base) on $BaseRef"
        }
        else {
            Write-CheckError -File $package.Manifest -Message "$($package.Name): the built code changed, but version $(Format-PackageVersion $head) is not higher than $(Format-PackageVersion $base) on $BaseRef - raise ModuleVersion (or the Prerelease label) in $($package.Manifest) and rebuild"
        }
    }
    if ($script:failures) { exit 1 }
    exit 0
}

$dirty = @(Get-ChangedFile -Path pwsh/module/dev, pwsh/module/build)
if ($dirty) {
    Write-CheckError -Message "pwsh/module/dev or pwsh/module/build has uncommitted changes; run this check on a clean working tree:`n$($dirty -join "`n")"
    exit 1
}

#the ZIPs as committed: Compress-Archive writes timestamps, so a rebuilt ZIP never equals the committed one byte for byte
$committedZips = @{}
foreach ($package in $packages) {
    $zip = "pwsh/module/build/$($package.Name).zip"
    if (Test-Path -LiteralPath $zip) {
        $committedZips[$package.Name] = Get-ZipTextContent -ZipPath (Resolve-Path -LiteralPath $zip).Path
    }
}

try {
    foreach ($package in $packages) {
        $built = $false
        foreach ($attempt in 1..2) {
            $output = & pwsh -NoProfile -File ./pwsh/module/buildModule.ps1 @($package.BuildSwitches) *>&1 | Out-String
            if ($LASTEXITCODE -eq 0) {
                $built = $true
                break
            }
            #a failed build has already deleted or half written the package: restore it before the next try (or the report),
            #after a pause, so whatever held the file has let go of it
            Start-Sleep -Seconds 2
            git checkout --quiet -- "pwsh/module/build/$($package.Name)" $versionHelper
            if ($LASTEXITCODE -ne 0) {
                Write-Host "$($package.Name): restoring pwsh/module/build/$($package.Name) after the failed build failed; check git status"
            }
            if ($attempt -eq 1) {
                Write-Host "$($package.Name): buildModule.ps1 failed, trying once more"
            }
        }
        if (-not $built) {
            Write-Host $output
            Write-CheckError -Message "$($package.Name): buildModule.ps1 $($package.BuildSwitches -join ' ') failed twice"
            continue
        }
        $changed = @(Get-ChangedFile -Path "pwsh/module/build/$($package.Name)")
        foreach ($line in $changed) {
            $file = $line.Substring(3)
            Write-CheckError -File $file -Message "$($package.Name): the committed build output differs from a rebuild of pwsh/module/dev - run ./pwsh/module/buildModule.ps1 $($package.BuildSwitches -join ' ') and commit the result"
        }
        if (-not $changed) {
            Write-Host "OK: $($package.Name) build output matches pwsh/module/dev"
        }

        $zipName = "pwsh/module/build/$($package.Name).zip"
        if (-not $committedZips.ContainsKey($package.Name)) {
            Write-CheckError -File $zipName -Message "$($package.Name): the ZIP is missing"
            continue
        }
        $zipFiles = $committedZips[$package.Name]
        $packageRoot = (Resolve-Path -LiteralPath "pwsh/module/build/$($package.Name)").Path
        $diskFiles = @{}
        foreach ($item in Get-ChildItem -LiteralPath $packageRoot -Recurse -File) {
            $relative = "$($package.Name)/" + $item.FullName.Substring($packageRoot.Length + 1).Replace('\', '/')
            $diskFiles[$relative] = (Get-Content -Raw -LiteralPath $item.FullName).Replace("`r`n", "`n")
        }
        $zipDiffers = $false
        foreach ($key in @(@($diskFiles.Keys) + @($zipFiles.Keys) | Sort-Object -Unique)) {
            if (-not $zipFiles.ContainsKey($key)) { $zipDiffers = $true; Write-Host "  missing in the ZIP: $key" }
            elseif (-not $diskFiles.ContainsKey($key)) { $zipDiffers = $true; Write-Host "  only in the ZIP: $key" }
            elseif (-not [string]::Equals($zipFiles[$key].TrimStart([char]0xFEFF), $diskFiles[$key].TrimStart([char]0xFEFF), [System.StringComparison]::Ordinal)) { $zipDiffers = $true; Write-Host "  different content: $key" }
        }
        if ($zipDiffers) {
            Write-CheckError -File $zipName -Message "$($package.Name): the ZIP does not contain the committed package files - rebuild and commit the ZIP"
        }
        else {
            Write-Host "OK: $($package.Name).zip contains the committed package files"
        }
    }
}
finally {
    #leave the working tree as it was: the rebuilt ZIPs and the version helper (each build rewrites it)
    git checkout --quiet -- pwsh/module/build/AzAPICall.zip pwsh/module/build/AzAPICallBeta.zip $versionHelper 2>$null
}

if ($script:failures) { exit 1 }
Write-Host 'OK: build output and ZIPs match pwsh/module/dev'
