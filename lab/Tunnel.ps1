# Lab only. Two ephemeral adapters, no host adapter edits or default routes.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GUARD_TUN_LAB -ne '1' -or (Split-Path $PWD.Path -Parent) -ne $env:RUNNER_TEMP.TrimEnd('\')) {
    throw 'Expected a fresh test directory on a GitHub-hosted runner'
}
$zip = Join-Path $PWD.Path 'wintun.zip'
Invoke-WebRequest -UseBasicParsing 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip -TimeoutSec 60
if ((Get-FileHash $zip).Hash -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') { throw 'Archive mismatch' }
Expand-Archive -LiteralPath $zip -DestinationPath package
Copy-Item package\wintun\bin\amd64\wintun.dll .
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:Tunnel.exe "$PSScriptRoot\Tunnel.cs"
if ($LASTEXITCODE) { throw 'Tunnel build failed' }
function Read-Response($Process) {
    $line = $Process.StandardOutput.ReadLineAsync()
    if (!$line.Wait(30000) -or $null -eq $line.Result) { throw 'No response from lab helper' }
    return $line.Result
}
$helpers = [Collections.Generic.List[Diagnostics.Process]]::new()
function Start-Helper($Name, $Arguments) {
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo.FileName = (Resolve-Path $Name).Path
    $proc.StartInfo.WorkingDirectory = $PWD.Path
    $proc.StartInfo.Arguments = $Arguments
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.RedirectStandardOutput = $true
    $proc.StartInfo.RedirectStandardInput = $true
    [void]$proc.Start()
    $helpers.Add($proc)
    return $proc
}
function Set-LabPeer($Index) {
    # Windows CIM may still enumerate the just-released adapter (ERROR_KEY_DELETED).
    for ($attempt=0; $attempt -lt 8; $attempt++) {
        try {
            $adapter = Get-NetAdapter -InterfaceIndex $Index -ErrorAction Stop
            break
        } catch {
            if ($attempt -eq 7 -or $_.FullyQualifiedErrorId -notmatch 'Error 1018,') { throw }
            Start-Sleep -Milliseconds 300
        }
    }
    if ($adapter.Name -notmatch '^GuardLab[a-f0-9]{8}$') { throw 'Unrecognized lab device' }
    New-NetIPAddress -InterfaceIndex $Index -IPAddress '192.0.2.1' -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
    New-NetIPAddress -InterfaceIndex $Index -IPAddress '2001:db8:1::1' -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
    Start-Sleep -Seconds 4
    foreach($ip in '192.0.2.1','2001:db8:1::1') {
        if ((Get-NetIPAddress -IPAddress $ip -InterfaceIndex $Index).AddressState -ne 'Preferred') { throw 'Lab IP not ready' }
    }
}
function Test-Probe($Endpoint,$Index,$Client,$Expected) {
    $Endpoint.StandardInput.WriteLine('read')
    $null=Read-Response $Endpoint
    & $Client tun $Index
    if ($LASTEXITCODE) { throw 'Lab client failed' }
    Start-Sleep -Milliseconds 400
    $Endpoint.StandardInput.WriteLine('read')
    $mask=[int](Read-Response $Endpoint)
    Write-Host "Client $Client interface $Index observed=$mask expected=$Expected (1/2 TCP/UDP v4, 4/8 TCP/UDP v6)"
    if ($mask -ne $Expected) { throw 'Unexpected packet result' }
}
$id = 'GuardLab' + [guid]::NewGuid().ToString('N')
$signal = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$id)
try {
    $first = Start-Helper .\Tunnel.exe ''
    $trusted = [int](Read-Response $first)
    Set-LabPeer $trusted
    Test-Probe $first $trusted .\GuardTestClient.exe 15
    $policy=Start-Helper .\Policy.exe "$trusted $id moving"
    if ((Read-Response $policy) -ne 'READY') { throw 'WFP unavailable' }
    Test-Probe $first $trusted .\GuardTestClient.exe 15
    # New versions arrive only AFTER the policy transaction. No rescan.
    New-Item -ItemType Directory 'vFuture' | Out-Null
    Copy-Item .\Control.exe .\vFuture\GUARDtestCLIENT.exe
    Test-Probe $first $trusted .\vFuture\GUARDtestCLIENT.exe 15
    $other = Start-Helper .\Tunnel.exe ''
    $newIndex = [int](Read-Response $other)
    if ($newIndex -eq $trusted) { throw 'Failed to create distinct test interfaces' }
    $first.StandardInput.Close()
    if (!$first.WaitForExit(12000) -or $first.ExitCode) { throw 'Adapter not released' }
    Set-LabPeer $newIndex
    Test-Probe $other $newIndex .\Control.exe 15
    Test-Probe $other $newIndex .\GuardTestClient.exe 0
    New-Item -ItemType Directory 'vUnseen' | Out-Null
    Copy-Item .\Control.exe .\vUnseen\GuardTestClient.exe
    Test-Probe $other $newIndex .\vUnseen\GuardTestClient.exe 0
    Test-Probe $other $newIndex .\vFuture\GUARDtestCLIENT.exe 0
    if ($policy.HasExited) { throw 'Policy ended early' }
    [void]$signal.Set()
    if (!$policy.WaitForExit(5000) -or $policy.ExitCode) { throw 'Controller did not release filters' }
    Test-Probe $other $newIndex .\GuardTestClient.exe 15
} finally {
    [void]$signal.Set()
    foreach ($h in $helpers) {
        if (!$h.HasExited) {
            $h.StandardInput.Close()
            [void]$h.WaitForExit(5000)
        }
        $h.Dispose()
    }
    $signal.Dispose()
}
