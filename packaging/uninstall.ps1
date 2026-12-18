<#
.SYNOPSIS
  Per-user Windows uninstaller for ctx (Phase 3.4).
  Removes owned binaries, staged versions, and owned PATH entries across both
  unified (%LOCALAPPDATA%\Programs\ctx) and historical (%LOCALAPPDATA%\ctx\bin) layouts.
  Preserves encrypted vaults, recovery data, and unrelated binaries by default.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [switch]$PurgeVault,
    [switch]$Yes
)

$ErrorActionPreference = "Stop"

function Normalize-DirPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return "" }
    return ([Environment]::ExpandEnvironmentVariables($p.Trim())).TrimEnd('\', '/').ToLowerInvariant()
}

function Remove-FromUserPath([string]$dirToRemove) {
    $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -eq $regKey) { return $false }
    try {
        $raw = [string]$regKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ([string]::IsNullOrWhiteSpace($raw)) { return $false }
        $normTarget = Normalize-DirPath $dirToRemove
        $parts = $raw -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        $kept = @()
        $removed = $false
        foreach ($p in $parts) {
            if ((Normalize-DirPath $p) -eq $normTarget) {
                $removed = $true
            } else {
                $kept += $p
            }
        }
        if ($removed) {
            $newRaw = $kept -join ';'
            $kind = if ($newRaw -match '%[^%]+%') {
                [Microsoft.Win32.RegistryValueKind]::ExpandString
            } else {
                [Microsoft.Win32.RegistryValueKind]::String
            }
            $regKey.SetValue("Path", $newRaw, $kind)
        }
        return $removed
    } finally {
        $regKey.Dispose()
    }
}

$baseLocal = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = if ($env:CTX_INSTALL_DIR) { $env:CTX_INSTALL_DIR } else { Join-Path $baseLocal "Programs\ctx" }
}

$manifestFile = Join-Path $InstallDir "install-manifest.json"
$ownedBinDir = Join-Path $InstallDir "bin"
$removedAnything = $false

if (Test-Path -LiteralPath $manifestFile) {
    try {
        $manifest = Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
        if ($manifest.binDir) { $ownedBinDir = [string]$manifest.binDir }
        if ($manifest.pathModified -eq $true) {
            if (Remove-FromUserPath $ownedBinDir) {
                Write-Output "Removed $ownedBinDir from User PATH"
            }
        }
    } catch {
        Write-Output "Notice: could not parse $manifestFile; removing owned install root cleanly."
    }
} else {
    $null = Remove-FromUserPath $ownedBinDir
}

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Output "Removed installation directory: $InstallDir"
    $removedAnything = $true
}

# Also clean historical per-user layout (%LOCALAPPDATA%\ctx\bin and tools) without touching vault/.
$legacyBin = Join-Path $baseLocal "ctx\bin"
$legacyTools = Join-Path $baseLocal "ctx\tools"
$ownedLegacyNames = @("ctx.exe", "ctx-daemon.exe", "ctx-mcp.exe", "ctx-native-host.exe", "ctx-share-server.exe")
if (Test-Path -LiteralPath $legacyBin) {
    foreach ($b in $ownedLegacyNames) {
        $p = Join-Path $legacyBin $b
        if (Test-Path -LiteralPath $p) {
            Remove-Item -LiteralPath $p -Force
            Write-Output "Removed legacy binary: $p"
            $removedAnything = $true
        }
    }
    $null = Remove-FromUserPath $legacyBin
}
if (Test-Path -LiteralPath $legacyTools) {
    Remove-Item -LiteralPath $legacyTools -Recurse -Force
    Write-Output "Removed legacy tools: $legacyTools"
    $removedAnything = $true
}

$vaultDir = if ($env:CTX_VAULT_DIR) { $env:CTX_VAULT_DIR } else { Join-Path $baseLocal "ctx\vault" }
if ($PurgeVault.IsPresent) {
    if (-not $Yes.IsPresent) {
        $ans = Read-Host "Type DELETE-VAULT to permanently delete your encrypted vault at '$vaultDir'"
        if ($ans -ne "DELETE-VAULT") {
            Write-Output "Vault deletion cancelled. Vault preserved at: $vaultDir"
            exit 0
        }
    }
    if (Test-Path -LiteralPath $vaultDir) {
        Remove-Item -LiteralPath $vaultDir -Recurse -Force
        Write-Output "Deleted vault directory: $vaultDir"
    }
} else {
    Write-Output "Encrypted vault preserved at: $vaultDir"
}

if (-not $removedAnything) {
    Write-Output "No managed ctx installation found at $InstallDir (note: Cargo-installed binaries in ~/.cargo/bin are left untouched)."
} else {
    Write-Output "Uninstall complete."
}
