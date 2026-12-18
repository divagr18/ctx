# Universal Context Bus (RFC-CTX-001) — Per-User Windows Installer
# Installs optimized release binaries to $env:USERPROFILE\.cargo\bin (on PATH)
# and $env:LOCALAPPDATA\ctx\bin + standalone exit reader.

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ReleaseDir = Join-Path $RepoRoot "target\release"
$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$LocalBin = Join-Path $env:LOCALAPPDATA "ctx\bin"
$LocalTools = Join-Path $env:LOCALAPPDATA "ctx\tools"

$Binaries = @("ctx.exe", "ctx-daemon.exe", "ctx-mcp.exe", "ctx-native-host.exe", "ctx-share-server.exe")

foreach ($bin in $Binaries) {
    $src = Join-Path $ReleaseDir $bin
    if (-not (Test-Path $src)) {
        throw "Release binary not found: $src. Run 'cargo build --workspace --release' first."
    }
}

New-Item -ItemType Directory -Force -Path $CargoBin, $LocalBin, $LocalTools | Out-Null

foreach ($bin in $Binaries) {
    $src = Join-Path $ReleaseDir $bin
    Copy-Item -LiteralPath $src -Destination (Join-Path $CargoBin $bin) -Force
    Copy-Item -LiteralPath $src -Destination (Join-Path $LocalBin $bin) -Force
}

Copy-Item -LiteralPath (Join-Path $RepoRoot "tools\export-reader\read-ctxpack.mjs") -Destination (Join-Path $LocalTools "read-ctxpack.mjs") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "packaging\sbom-and-checksums.json") -Destination (Join-Path $env:LOCALAPPDATA "ctx\sbom-and-checksums.json") -Force

$sourceManifest = [ordered]@{
    schemaVersion = 1
    channel       = "source"
    version       = ((& (Join-Path $CargoBin "ctx.exe") --version 2>$null) -replace '^ctx\s+', '').Trim()
    installedAt   = (Get-Date).ToUniversalTime().ToString("o")
    installRoot   = (Join-Path $env:LOCALAPPDATA "ctx")
    binDir        = $CargoBin
    entryPoint    = (Join-Path $CargoBin "ctx.exe")
    ownedBinaries = $Binaries
    devExtras     = @("ctx-share-server.exe")
    pathModified  = $false
}
$sourceManifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $env:LOCALAPPDATA "ctx\install-manifest.json") -Encoding UTF8

Write-Output "Installed ctx source build binaries (channel: source; operator extra: ctx-share-server.exe):"
foreach ($bin in $Binaries) {
    $dest = Join-Path $CargoBin $bin
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLowerInvariant()
    Write-Output "  $dest  (sha256:$hash)"
}
Write-Output "Standalone exit reader: $(Join-Path $LocalTools 'read-ctxpack.mjs')"
