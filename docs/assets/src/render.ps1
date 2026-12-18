# Render the README visual assets (dark and light) with headless Chrome or Edge.
# Output: docs/assets/{banner,context-compare}-{dark,light}.png and demo-terminal.png at 2x.
$ErrorActionPreference = 'Continue'  # Chrome reports progress on stderr
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Split-Path -Parent $here
$browser = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $browser) { Write-Error 'Chrome or Edge is required'; exit 1 }

function Render-Asset($htmlFile, $outFile, $size, $query) {
    $src = 'file:///' + ((Join-Path $here $htmlFile) -replace '\\', '/') + $query
    $png = Join-Path $out $outFile
    & $browser --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=2 `
        "--window-size=$size" --virtual-time-budget=8000 `
        "--screenshot=$png" "$src" 2>$null | Out-Null
    Write-Output "wrote $png"
}

foreach ($theme in 'dark', 'light') {
    Render-Asset 'banner.html' "banner-$theme.png" '1280,400' "?theme=$theme"
    Render-Asset 'compare.html' "context-compare-$theme.png" '1280,470' "?theme=$theme"
}
Render-Asset 'terminal.html' 'demo-terminal.png' '1280,640' ''
