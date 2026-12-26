# Disposable hosted VM only. The service never runs from a writable user directory.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GUARD_SERVICE_LAB -ne '1' -or (Split-Path $PWD.Path -Parent) -ne $env:RUNNER_TEMP.TrimEnd('\')) {
    throw 'Requires hosted service job'
}
$name='GuardIsolatedSvc'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Unexpected service' }
$dir=Join-Path $env:ProgramFiles ('GuardLab-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$exe=Join-Path $dir 'GuardService.exe'
$client=Join-Path $dir 'GuardTestClient.exe'
$proxy=Join-Path $dir 'GuardLabProxy.exe'
$other=Join-Path $dir 'Other.exe'
$owned=$false
$server=$null
function Invoke-CheckedSc {
    & sc.exe @args
    if ($LASTEXITCODE) { throw 'SCM request failed' }
}
function Assert-Probe($file,$port,$expected) {
    & $file probe $port
    if ($LASTEXITCODE -ne $expected) { throw "Port $port expected $expected observed $LASTEXITCODE" }
}
function Wait-Probe($file,$expected) {
    for($n=0;$n -lt 30;$n++) {
        & $file probe 38654
        if ($LASTEXITCODE -eq $expected) { return }
        Start-Sleep -Milliseconds 300
    }
    throw "Probe timeout expected $expected observed $LASTEXITCODE"
}
function Get-LabProcess {
    $id=(Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId
    if (!$id) { return }
    $process=Get-Process -Id $id -ErrorAction SilentlyContinue
    if ($process -and $process.Path -eq $exe) { return $process }
}
try {
    Copy-Item .\GuardService.exe $exe
    foreach($file in $client,$proxy,$other) { Copy-Item .\GuardTestClient.exe $file }
    $server=Start-Process $other -ArgumentList server -PassThru -WindowStyle Hidden
    Wait-Probe $client 0
    New-Service -Name $name -BinaryPathName ('"'+$exe+'"') -StartupType Manual -DependsOn BFE | Out-Null
    $owned=$true
    Invoke-CheckedSc failure $name reset= 86400 actions= restart/4000/restart/8000/restart/15000
    Invoke-CheckedSc failureflag $name 1
    Start-Service $name
    Assert-Probe $client 38654 1
    Write-Host 'SERVICE wrong listener blocked'
    $server.Kill(); $server.WaitForExit()
    $server=Start-Process $proxy -ArgumentList server -PassThru -WindowStyle Hidden
    Wait-Probe $client 0
    Assert-Probe $client 38655 1
    $old=Get-LabProcess
    if (!$old) { throw 'Cannot verify installed service process' }
    Write-Host "SERVICE working bytes $($old.WorkingSet64) private commit $($old.PrivateMemorySize64)"
    $restart=[Diagnostics.Stopwatch]::StartNew()
    $old.Kill(); $old.WaitForExit()
    Assert-Probe $client 38655 1
    $server.Kill(); $server.WaitForExit()
    foreach ($addr in '4','any','6') {
        & $other listen-test $addr
        if ($LASTEXITCODE -ne 1) { throw "Unexpected listener takeover result on $addr : $LASTEXITCODE" }
    }
    if (Get-LabProcess) { throw 'Restart occurred before takeover test completed' }
    Write-Host 'SERVICE listener reservation survived crash, loopback + wildcards denied'
    $server=Start-Process $proxy -ArgumentList server -PassThru -WindowStyle Hidden
    for($n=0;$n -lt 40;$n++) {
        Start-Sleep -Milliseconds 400
        $new=Get-LabProcess
        if ($new -and $new.Id -ne $old.Id) { break }
    }
    if (!$new -or $new.Id -eq $old.Id) { throw 'SCM did not restore worker' }
    Wait-Probe $client 0
    Write-Host "SERVICE restart and listener restored in $($restart.ElapsedMilliseconds) ms; persistent egress filter survived"
    & $exe drop-test-rule
    if ($LASTEXITCODE) { throw 'Test rule not found' }
    $repair=[Diagnostics.Stopwatch]::StartNew()
    do {
        & $client probe 38655
        if ($LASTEXITCODE -eq 1) { break }
        if ($LASTEXITCODE -ne 2) { throw 'Unexpected destination response' }
        Start-Sleep -Milliseconds 150
    } while ($repair.ElapsedMilliseconds -lt 6000)
    Assert-Probe $client 38655 1
    Write-Host "SERVICE missing rule observed restored within $($repair.ElapsedMilliseconds) ms"
    Write-Host 'SERVICE repaired missing port filter'
    $server.Kill(); $server.WaitForExit()
    Wait-Probe $client 1
    $server=Start-Process $proxy -ArgumentList server -PassThru -WindowStyle Hidden
    Wait-Probe $client 0
    Stop-Service $name
    Assert-Probe $client 38654 1
    Assert-Probe $other 38654 0
    Write-Host 'SERVICE listener recovery and stop hold verified'
    $server.Kill(); $server.WaitForExit()
    Start-Service $name
    python -B "$PSScriptRoot\ServiceCore.py" $dir
    if ($LASTEXITCODE) { throw 'Real proxy integration failed' }
    Stop-Service $name
    Invoke-CheckedSc delete $name
    $owned=$false
    & $exe cleanup
    if ($LASTEXITCODE) { throw 'Cleanup failed' }
    & $other listen-test 4
    if ($LASTEXITCODE) { throw 'Port remained reserved after cleanup' }
    if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Service still installed' }
    $server=Start-Process $other -ArgumentList server -PassThru -WindowStyle Hidden
    Wait-Probe $client 0
    Write-Host 'SERVICE uninstall and connectivity restored'
} finally {
    if ($server -and !$server.HasExited) { $server.Kill(); $server.WaitForExit() }
    if ($owned) {
        Stop-Service $name -ErrorAction SilentlyContinue
        Invoke-CheckedSc delete $name
        & $exe cleanup
    }
}
