# Universal Context Bus (RFC-CTX-001) — Per-User Windows Uninstaller
# Removes installed binaries without deleting your encrypted vault ($env:LOCALAPPDATA\ctx\vault).

$ErrorActionPreference = "Stop"

$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$LocalBin = Join-Path $env:LOCALAPPDATA "ctx\bin"
$LocalTools = Join-Path $env:LOCALAPPDATA "ctx\tools"
$Binaries = @("ctx.exe", "ctx-daemon.exe", "ctx-mcp.exe", "ctx-native-host.exe")

foreach ($bin in $Binaries) {
    foreach ($dir in @($CargoBin, $LocalBin)) {
        $p = Join-Path $dir $bin
        if (Test-Path $p) {
            Remove-Item -LiteralPath $p -Force
            Write-Output "Removed $p"
        }
    }
}

if (Test-Path $LocalTools) {
    Remove-Item -LiteralPath $LocalTools -Recurse -Force
    Write-Output "Removed $LocalTools"
}

Write-Output "Uninstall complete. Encrypted vault preserved at $(Join-Path $env:LOCALAPPDATA 'ctx\vault')."
