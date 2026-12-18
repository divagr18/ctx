# Install ctx from its GitHub releases (Windows x64 and ARM64).
#
#   powershell -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/divagr18/ctx/main/install.ps1 | iex"
#
# Environment:
#   CTX_VERSION              release tag to install, e.g. v0.1.0 (default: latest)
#   CTX_INSTALL_DIR          where to put ctx binaries (default: %LOCALAPPDATA%\Programs\ctx)
#   CTX_NO_MODIFY_PATH       set to 1 to leave your PATH alone
#   CTX_VERIFY_ATTESTATION   1 = required, 0 = skip, auto (default) = verify when gh is installed
#
# The SHA-256 checksum is always verified.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo = 'divagr18/ctx'
$base = if ($env:CTX_DOWNLOAD_BASE) { $env:CTX_DOWNLOAD_BASE } else { "https://github.com/$repo/releases" }
$version = if ($env:CTX_VERSION) { $env:CTX_VERSION } else { 'latest' }
$dir = if ($env:CTX_INSTALL_DIR) { $env:CTX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\ctx' }
$attest = if ($env:CTX_VERIFY_ATTESTATION) { $env:CTX_VERIFY_ATTESTATION } else { 'auto' }

if (@('0', '1', 'auto') -cnotcontains $attest) {
    throw "ctx-install: CTX_VERIFY_ATTESTATION must be 0, 1 or auto, not '$attest'"
}

$cpu = $env:PROCESSOR_ARCHITECTURE
try {
    $native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
    if ($native) { $cpu = $native }
} catch {}
try { if ([string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { $cpu = 'ARM64' } } catch {}
$cpu = "$cpu".ToUpperInvariant()

$x64 = 'ctx-x86_64-pc-windows-msvc'
$arm64 = 'ctx-aarch64-pc-windows-msvc'
$names = @(switch ($cpu) {
    'AMD64' { @($x64) }
    'ARM64' { if ([Environment]::OSVersion.Version.Build -ge 22000) { @($arm64, $x64) } else { @($arm64) } }
    default { throw "ctx-install: unsupported CPU $cpu" }
})
$release = if ($version -eq 'latest') { 'the latest release' } else { $version }

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ctx-install-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    foreach ($name in $names) {
        $asset = "$name.zip"
        $url = if ($version -eq 'latest') { "$base/latest/download/$asset" } else { "$base/download/$version/$asset" }
        $zip = Join-Path $tmp $asset
        Write-Host "ctx-install: downloading $url"
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
            break
        } catch {
            $status = $null
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            if ($status -ne 404) { throw }
            if ($name -ne $names[-1]) {
                Write-Warning "ctx-install: $release has no native ARM64 build ($asset); trying x64"
                continue
            }
            throw "ctx-install: $url was not found; check that $release is a ctx release"
        }
    }
    Invoke-WebRequest -UseBasicParsing -Uri "$url.sha256" -OutFile "$zip.sha256"
    $expected = ((Get-Content -Raw "$zip.sha256").Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
    if ($expected -ne $actual) { throw "ctx-install: checksum mismatch for ${asset}: expected $expected, got $actual" }

    if ($attest -ne '0') {
        if (Get-Command gh -CommandType Application -ErrorAction SilentlyContinue) {
            $ErrorActionPreference = 'Continue'
            try {
                $out = & gh attestation verify $zip --repo $repo --signer-workflow "$repo/.github/workflows/release.yml" 2>&1 | ForEach-Object { "$_" } | Out-String
                $verified = $LASTEXITCODE -eq 0
            } finally { $ErrorActionPreference = 'Stop' }
            if ($verified) {
                Write-Host "ctx-install: verified the build provenance of $asset"
            } elseif ($attest -eq '1') {
                Write-Host $out.TrimEnd()
                throw "ctx-install: could not verify the build provenance of $asset"
            } else {
                Write-Warning "ctx-install: could not verify build provenance (relying on SHA-256). Set CTX_VERIFY_ATTESTATION=1 to require it."
            }
        } elseif ($attest -eq '1') {
            throw "ctx-install: CTX_VERIFY_ATTESTATION=1 needs the GitHub CLI (gh): https://cli.github.com"
        }
    }

    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    foreach ($bin in @('ctx.exe', 'ctx-daemon.exe', 'ctx-mcp.exe', 'ctx-native-host.exe')) {
        $src = Join-Path $tmp "$name\$bin"
        if (Test-Path $src) {
            Copy-Item -Force $src (Join-Path $dir $bin)
        }
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

$exe = Join-Path $dir 'ctx.exe'
Write-Host "ctx-install: installed $(& $exe --version) to $dir"

$key = Get-Item 'HKCU:\Environment'
$path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
if (($path -split ';') -contains $dir) { return }
if ($env:CTX_NO_MODIFY_PATH -and $env:CTX_NO_MODIFY_PATH -ne '0') {
    Write-Host "ctx-install: $dir is not on your PATH; add it to use ctx from any terminal"
    return
}
$new = if ($path) { $path.TrimEnd(';') + ';' + $dir } else { $dir }
[Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\Environment', 'Path', $new, 'ExpandString')
[Environment]::SetEnvironmentVariable('CTX_INSTALL_REFRESH', '1', 'User')
[Environment]::SetEnvironmentVariable('CTX_INSTALL_REFRESH', $null, 'User')
$env:Path = "$env:Path;$dir"
Write-Host "ctx-install: added $dir to your user PATH (open a new terminal to use it)"
