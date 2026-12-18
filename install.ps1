<#
.SYNOPSIS
  Per-user Windows installer for ctx (Phase 3 & Phase 6.1).
  Supports one-command bootstrap (`irm https://<host>/install.ps1 | iex`),
  download-inspect-run, offline staged archives (-LocalArchive), and side-by-side upgrades.

.PARAMETER Version
  Explicit version tag (e.g. 0.1.0). Defaults to latest pinned manifest version.
.PARAMETER InstallDir
  Custom per-user installation root. Defaults to $env:LOCALAPPDATA\Programs\ctx.
.PARAMETER ManifestUrl
  Override release-manifest.json URL (for verified mirrors or staging tests).
.PARAMETER LocalArchive
  Path to a local ctx-<target>.zip archive (offline / clean-machine test mode).
.PARAMETER ExpectedSha256
  Expected SHA-256 hex digest when using -LocalArchive without a manifest.
.PARAMETER NoModifyPath
  Do not modify User PATH (also honored via CTX_NO_MODIFY_PATH=1).
.PARAMETER Plain
  Force plain ASCII output without Unicode glyphs.
.PARAMETER Force
  Overwrite an existing non-ctx file if explicitly confirmed.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$InstallDir = "",
    [string]$ManifestUrl = "",
    [string]$LocalArchive = "",
    [string]$ExpectedSha256 = "",
    [switch]$NoModifyPath,
    [switch]$Plain,
    [switch]$Force
)

& {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"

    $isRedirected = $false
    try { $isRedirected = [Console]::IsOutputRedirected } catch { $isRedirected = $true }
    $usePlain = $Plain.IsPresent -or $isRedirected -or ($env:NO_COLOR -eq "1")
    $okMark = if ($usePlain) { "[ok]" } else { [char]0x2713 }
    $warnMark = if ($usePlain) { "[!]" } else { "!" }

    function Write-Step([string]$msg) {
        Write-Output "  $okMark $msg"
    }
    function Write-Notice([string]$msg) {
        Write-Output "  $warnMark $msg"
    }

    function Detect-Target() {
        $arch = $env:PROCESSOR_ARCHITECTURE
        if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
        switch ($arch.ToUpperInvariant()) {
            "ARM64" { return @{ Target = "aarch64-pc-windows-msvc"; Label = "Windows ARM64" } }
            default { return @{ Target = "x86_64-pc-windows-msvc"; Label = "Windows x64" } }
        }
    }

    function Normalize-DirPath([string]$p) {
        if ([string]::IsNullOrWhiteSpace($p)) { return "" }
        $expanded = [Environment]::ExpandEnvironmentVariables($p.Trim())
        return $expanded.TrimEnd('\', '/').ToLowerInvariant()
    }

    function Read-UserPathRaw() {
        $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $false)
        if ($null -eq $regKey) { return "" }
        try {
            $val = $regKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            return [string]$val
        } finally {
            $regKey.Dispose()
        }
    }

    function Add-ToUserPathPreservingExpandables([string]$dirToAdd) {
        $raw = Read-UserPathRaw
        $normTarget = Normalize-DirPath $dirToAdd
        $parts = @()
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $parts = $raw -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        }
        $already = $false
        foreach ($p in $parts) {
            if ((Normalize-DirPath $p) -eq $normTarget) {
                $already = $true
                break
            }
        }
        if (-not $already) {
            $newRaw = if ($parts.Count -eq 0) { $dirToAdd } else { ($parts + $dirToAdd) -join ';' }
            $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
            if ($null -eq $regKey) {
                $regKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Environment")
            }
            try {
                $kind = if ($newRaw -match '%[^%]+%') {
                    [Microsoft.Win32.RegistryValueKind]::ExpandString
                } else {
                    [Microsoft.Win32.RegistryValueKind]::String
                }
                $regKey.SetValue("Path", $newRaw, $kind)
            } finally {
                $regKey.Dispose()
            }
        }
        # Update current process PATH immediately for same-shell use.
        $procParts = @()
        if ($env:PATH) { $procParts = $env:PATH -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } }
        $inProc = $false
        foreach ($p in $procParts) {
            if ((Normalize-DirPath $p) -eq $normTarget) { $inProc = $true; break }
        }
        if (-not $inProc) {
            $env:PATH = "$dirToAdd;$env:PATH"
        }
        return (-not $already)
    }

    function Assert-SafeZipArchive([string]$zipPath) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
        try {
            foreach ($entry in $zip.Entries) {
                $name = $entry.FullName -replace '\\', '/'
                if ($name.StartsWith("/") -or $name -match '(^|/)\.\.(/|$)' -or $name -match '^[A-Za-z]:') {
                    throw "Refusing unsafe archive entry path: $($entry.FullName)"
                }
            }
        } finally {
            $zip.Dispose()
        }
    }

    $targetInfo = Detect-Target
    $target = $targetInfo.Target
    $label = $targetInfo.Label

    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if ($env:CTX_INSTALL_DIR) {
            $InstallDir = $env:CTX_INSTALL_DIR
        } else {
            $baseLocal = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
            $InstallDir = Join-Path $baseLocal "Programs\ctx"
        }
    }
    $skipPath = $NoModifyPath.IsPresent -or ($env:CTX_NO_MODIFY_PATH -eq "1")

    $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ctx-install-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

    try {
        $archivePath = ""
        $expectedHash = $ExpectedSha256.Trim().ToLowerInvariant()
        $resolvedVersion = if ($Version) { $Version.TrimStart('v') } else { "local" }
        $resolvedRev = "unknown"
        $sourceUrl = ""

        if (-not [string]::IsNullOrWhiteSpace($LocalArchive)) {
            if (-not (Test-Path -LiteralPath $LocalArchive)) {
                throw "Local archive not found: $LocalArchive"
            }
            $archivePath = (Resolve-Path -LiteralPath $LocalArchive).Path
            $sourceUrl = "file://$archivePath"
            if ([string]::IsNullOrWhiteSpace($expectedHash) -and (Test-Path -LiteralPath "$archivePath.sha256")) {
                $expectedHash = ((Get-Content -LiteralPath "$archivePath.sha256" -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
            }
            Write-Step "Staged local ctx archive for $label"
        } else {
            if ([string]::IsNullOrWhiteSpace($ManifestUrl)) {
                if ($env:CTX_RELEASE_MANIFEST_URL) {
                    $ManifestUrl = $env:CTX_RELEASE_MANIFEST_URL
                } elseif (-not [string]::IsNullOrWhiteSpace($Version)) {
                    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
                    $ManifestUrl = "https://github.com/divagr18/ctx/releases/download/$tag/release-manifest.json"
                } else {
                    $ManifestUrl = "https://github.com/divagr18/ctx/releases/latest/download/release-manifest.json"
                }
            }

            try {
                $manifestJson = Invoke-RestMethod -Uri $ManifestUrl -UseBasicParsing -TimeoutSec 20
            } catch {
                throw "Failed fetching release manifest from $ManifestUrl. Verify network access or pass -LocalArchive for offline installation. ($($_.Exception.Message))"
            }

            if ($manifestJson.schemaVersion -ne 1) {
                throw "Unsupported release manifest schemaVersion: $($manifestJson.schemaVersion)"
            }
            $resolvedVersion = [string]$manifestJson.version
            $resolvedRev = [string]$manifestJson.gitRevision

            $artifact = $manifestJson.artifacts | Where-Object { $_.bundleKind -eq "customer" -and $_.target -eq $target } | Select-Object -First 1
            if ($null -eq $artifact -and $target -eq "aarch64-pc-windows-msvc") {
                Write-Notice "Native Windows ARM64 archive unavailable in v$resolvedVersion; falling back to compatible Windows x64 build"
                $artifact = $manifestJson.artifacts | Where-Object { $_.bundleKind -eq "customer" -and $_.target -eq "x86_64-pc-windows-msvc" } | Select-Object -First 1
            }
            if ($null -eq $artifact) {
                throw "No customer artifact for target '$target' in release manifest v$resolvedVersion"
            }

            $sourceUrl = [string]$artifact.archiveUrl
            $expectedHash = ([string]$artifact.sha256).ToLowerInvariant()
            $archivePath = Join-Path $tmpRoot $artifact.archiveName
            Invoke-WebRequest -Uri $sourceUrl -OutFile $archivePath -UseBasicParsing -TimeoutSec 120
            Write-Step "Downloaded ctx v$resolvedVersion for $label"
        }

        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($expectedHash)) {
            if ($actualHash -ne $expectedHash) {
                throw "Checksum mismatch for $archivePath! Expected $expectedHash, got $actualHash. Aborting before activation."
            }
            Write-Step "Verified release checksum"
        } else {
            Write-Notice "No expected checksum supplied for local archive (sha256:$actualHash)"
        }

        Assert-SafeZipArchive $archivePath
        $extractDir = Join-Path $tmpRoot "extract"
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

        $ctxExe = Get-ChildItem -Path $extractDir -Recurse -File -Filter "ctx.exe" | Select-Object -First 1
        if ($null -eq $ctxExe) {
            throw "Extracted archive does not contain ctx.exe"
        }
        $payloadRoot = $ctxExe.Directory.FullName

        # Verify binary runs before touching destination or PATH.
        $verOut = & $ctxExe.FullName --version 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Staged ctx.exe failed --version verification: $verOut"
        }
        $detectedVersion = ($verOut -replace '^ctx\s+', '').Trim()
        if ($resolvedVersion -eq "local" -and $detectedVersion) {
            $resolvedVersion = $detectedVersion
        }

        # Stage side-by-side inside versioned directory.
        $versionsDir = Join-Path $InstallDir "versions"
        $stageVersionDir = Join-Path $versionsDir ("v" + $resolvedVersion + "-" + [guid]::NewGuid().ToString("N").Substring(0, 6))
        $binDir = Join-Path $InstallDir "bin"
        $toolsDir = Join-Path $InstallDir "tools"
        New-Item -ItemType Directory -Force -Path $stageVersionDir, $binDir, $toolsDir | Out-Null

        $ownedBinaries = @()
        $expectedBins = @("ctx.exe", "ctx-daemon.exe", "ctx-mcp.exe", "ctx-native-host.exe")
        foreach ($b in $expectedBins) {
            $src = Join-Path $payloadRoot $b
            if (Test-Path -LiteralPath $src) {
                Copy-Item -LiteralPath $src -Destination (Join-Path $stageVersionDir $b) -Force
                $ownedBinaries += $b
            }
        }
        $exitReader = Join-Path $payloadRoot "read-ctxpack.mjs"
        if (Test-Path -LiteralPath $exitReader) {
            Copy-Item -LiteralPath $exitReader -Destination (Join-Path $toolsDir "read-ctxpack.mjs") -Force
        }

        # Activate into stable bin/ directory with locked-file detection.
        $lockedFiles = @()
        foreach ($b in $ownedBinaries) {
            $src = Join-Path $stageVersionDir $b
            $dst = Join-Path $binDir $b
            try {
                Copy-Item -LiteralPath $src -Destination $dst -Force
            } catch {
                $lockedFiles += $b
            }
        }
        if ($lockedFiles.Count -gt 0) {
            throw "Could not replace running executable(s): $($lockedFiles -join ', '). Stop running ctx processes and re-run the installer (previous installation preserved)."
        }

        $pathModified = $false
        if (-not $skipPath) {
            $pathModified = Add-ToUserPathPreservingExpandables $binDir
        }

        # Write machine-readable install metadata (used by `ctx doctor`, `ctx update`, and uninstall).
        $manifestObj = [ordered]@{
            schemaVersion = 1
            channel       = if ([string]::IsNullOrWhiteSpace($LocalArchive)) { "direct" } else { "local-archive" }
            version       = $resolvedVersion
            gitRevision   = $resolvedRev
            target        = $target
            installedAt   = (Get-Date).ToUniversalTime().ToString("o")
            installRoot   = $InstallDir
            binDir        = $binDir
            activeVersionDir = $stageVersionDir
            entryPoint    = (Join-Path $binDir "ctx.exe")
            ownedBinaries = $ownedBinaries
            archiveSha256 = $actualHash
            sourceUrl     = $sourceUrl
            pathModified  = $pathModified
        }
        $manifestFile = Join-Path $InstallDir "install-manifest.json"
        $manifestObj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestFile -Encoding UTF8

        Write-Step "Installed ctx $resolvedVersion"

        # Honest PATH winner verification (never report unqualified success if shadowed!).
        $expectedEntry = (Join-Path $binDir "ctx.exe").ToLowerInvariant()
        $resolvedCmd = Get-Command ctx -ErrorAction SilentlyContinue
        if ($null -ne $resolvedCmd -and $resolvedCmd.Source.ToLowerInvariant() -ne $expectedEntry) {
            Write-Notice "Another ctx executable appears earlier on PATH: $($resolvedCmd.Source)"
            Write-Notice "Run `"$(Join-Path $binDir 'ctx.exe')`" directly, or reorder PATH / uninstall the older copy (ctx never deletes Cargo-managed binaries automatically)."
        } elseif ($skipPath) {
            Write-Output ""
            Write-Output "  PATH was not modified (-NoModifyPath / CTX_NO_MODIFY_PATH=1)."
            Write-Output "  Run directly: `"$(Join-Path $binDir 'ctx.exe')`""
        }

        Write-Output ""
        Write-Output "  Run ctx to get started."
    } finally {
        if (Test-Path -LiteralPath $tmpRoot) {
            Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
