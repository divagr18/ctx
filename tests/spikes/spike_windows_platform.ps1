# Phase 0.2 Spike: Windows Named Pipe, Client Identity Signals, and .NET System.Uri validation
$ErrorActionPreference = 'Stop'

Write-Output "=== 1. Windows Environment ==="
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
Write-Output ("OS: {0} (Build {1})" -f $os.Caption, $os.BuildNumber)
Write-Output ("CPU: {0} ({1} logical cores)" -f $cpu.Name.Trim(), $cs.NumberOfLogicalProcessors)
Write-Output ("RAM: {0:N1} GB" -f ($cs.TotalPhysicalMemory / 1GB))

Write-Output "`n=== 2. Standard .NET System.Uri Round-Trip Check ==="
$uris = @(
    'ctx://cedar.glass.orbit',
    'ctx://local/cedar.glass.orbit?rev=01958d27-59d0-7000-8000-000000000002',
    'ctx://local/id/01958d27-59d0-7000-8000-000000000001/nodes/n1',
    'ctx://team-eng/cedar.glass.orbit?lens=compact&budget=800'
)
foreach ($u in $uris) {
    $parsed = [System.Uri]::new($u)
    Write-Output ("OK: {0} -> scheme={1}, host={2}, path={3}, query={4}" -f $u, $parsed.Scheme, $parsed.Host, $parsed.AbsolutePath, $parsed.Query)
}
# Demonstrate why legacy @rev breaks RFC 3986 authority parsing:
$legacy = [System.Uri]::new('ctx://cedar.glass.orbit@12')
Write-Output ("LEGACY @rev proof: host='{0}', userInfo='{1}' (RFC 3986 parses '@' as userinfo!)" -f $legacy.Host, $legacy.UserInfo)

Write-Output "`n=== 3. Windows Named Pipe ACL + Peer PID/SID Identity Probe ==="
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PipeIdentity {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeClientProcessId(IntPtr Pipe, out uint ClientProcessId);
}
"@

$currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$userSid = $currentIdentity.User
$pipeName = "ctx-spike-$PID"

$pipeSecurity = New-Object System.IO.Pipes.PipeSecurity
$rule = New-Object System.IO.Pipes.PipeAccessRule(
    $userSid,
    [System.IO.Pipes.PipeAccessRights]::FullControl,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$pipeSecurity.AddAccessRule($rule)

$server = [System.IO.Pipes.NamedPipeServerStream]::new(
    $pipeName,
    [System.IO.Pipes.PipeDirection]::InOut,
    1,
    [System.IO.Pipes.PipeTransmissionMode]::Byte,
    [System.IO.Pipes.PipeOptions]::Asynchronous,
    4096,
    4096,
    $pipeSecurity
)

$waitTask = $server.WaitForConnectionAsync()
$client = [System.IO.Pipes.NamedPipeClientStream]::new('.', $pipeName, [System.IO.Pipes.PipeDirection]::InOut)
$client.Connect(3000)
$waitTask.Wait(3000) | Out-Null

$clientPid = [uint32]0
$gotPid = [PipeIdentity]::GetNamedPipeClientProcessId($server.SafePipeHandle.DangerousGetHandle(), [ref]$clientPid)
$clientProc = if ($gotPid) { Get-Process -Id $clientPid -ErrorAction SilentlyContinue } else { $null }

Write-Output ("Pipe ACL SID: {0}" -f $userSid.Value)
Write-Output ("GetNamedPipeClientProcessId succeeded: {0} (clientPid={1}, selfPid={2}, image={3})" -f $gotPid, $clientPid, $PID, ($clientProc.Path))

# Measure 50 framed round-trips over the named pipe
$sw = [System.Diagnostics.Stopwatch]::new()
$latencies = New-Object System.Collections.Generic.List[double]
$reqBytes = [System.Text.Encoding]::UTF8.GetBytes('{"op":"ping","seq":1}' + "`n")
$buf = New-Object byte[] 256
$cbuf = New-Object byte[] 256

for ($i = 0; $i -lt 50; $i++) {
    $sw.Restart()
    $client.Write($reqBytes, 0, $reqBytes.Length)
    $client.Flush()
    $n = $server.Read($buf, 0, $buf.Length)
    $server.Write($buf, 0, $n)
    $server.Flush()
    $cn = $client.Read($cbuf, 0, $cbuf.Length)
    $sw.Stop()
    $latencies.Add($sw.Elapsed.TotalMilliseconds)
}

$sorted = $latencies | Sort-Object
$p50 = $sorted[[int]($sorted.Count * 0.50)]
$p95 = $sorted[[int]($sorted.Count * 0.95)]
Write-Output ("Named pipe round-trip (50 samples): p50={0:N3} ms, p95={1:N3} ms" -f $p50, $p95)

$client.Dispose()
$server.Dispose()

Write-Output "`n=== 4. Chromium / Edge Detection (Read-Only) ==="
$chromeKey = 'HKCU:\Software\Google\Chrome'
$edgeKey = 'HKCU:\Software\Microsoft\Edge'
Write-Output ("Chrome HKCU present: {0}" -f (Test-Path $chromeKey))
Write-Output ("Edge HKCU present: {0}" -f (Test-Path $edgeKey))
