# Renders how-it-works.md as ../how-it-works.html: one page with a tab per "##" section. Mermaid comes from a CDN.
#   pwsh -NoProfile -File docs/_diagram/Build-Diagram.ps1 [-Open]
param([switch]$Open)
$ErrorActionPreference = 'Stop'
$markdown = (Get-Content (Join-Path $PSScriptRoot 'how-it-works.md') -Raw) -replace '\r\n', "`n"
$title = [regex]::Match($markdown, '(?m)^# (.+)$').Groups[1].Value
$views = @(foreach ($m in [regex]::Matches($markdown, '(?ms)^## (?<title>[^\n]+)\n(?<about>.*?)```mermaid\n(?<code>.*?)\n```')) {
        [ordered]@{ id = ($m.Groups['title'].Value.ToLower() -replace '[^a-z0-9]+', '-'); title = $m.Groups['title'].Value.Trim(); about = $m.Groups['about'].Value.Trim(); code = $m.Groups['code'].Value }
    })
if (-not $title -or -not $views) { throw 'how-it-works.md needs a "# title" and "## sections" with a mermaid block' }
$html = (Get-Content (Join-Path $PSScriptRoot 'template.html') -Raw) -replace '\r\n', "`n"
# String.Replace, not -replace: the inserted texts contain $
$html = $html.Replace('{{TITLE}}', [System.Net.WebUtility]::HtmlEncode($title))
$html = $html.Replace('{{VIEWS}}', (ConvertTo-Json -InputObject $views -Depth 3 -Compress -EscapeHandling EscapeHtml))
$intro = [regex]::Match($markdown, '(?s)^# [^\n]+\n(.*?)\n## ').Groups[1].Value.Trim()
$html = $html.Replace('{{INTRO}}', [System.Net.WebUtility]::HtmlEncode($intro))
$target = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../how-it-works.html'))
[System.IO.File]::WriteAllText($target, $html)
"$target ($($views.Count) views, $([Math]::Round((Get-Item $target).Length / 1KB)) KB)"
if ($Open) { Invoke-Item $target }
