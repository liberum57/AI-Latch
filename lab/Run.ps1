# Only run on a disposable GitHub-hosted Windows VM. Never touch Guard installation.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Requires GitHub-hosted Windows runner'
}
$work = Join-Path $env:RUNNER_TEMP ("GuardLab-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Push-Location $work
try {
    $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $dev = Join-Path $vs 'Common7\Tools\VsDevCmd.bat'
    & cmd.exe /d /c "call ""$dev"" -arch=amd64 -no_logo && cl /nologo /EHsc /W4 /WX /std:c++17 ""$PSScriptRoot\Policy.cpp"""
    if ($LASTEXITCODE) { throw 'WFP build failed' }
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:GuardTestClient.exe "$PSScriptRoot\Client.cs"
    if ($LASTEXITCODE) { throw 'Client build failed' }
    Copy-Item GuardTestClient.exe Control.exe
    if ($env:GUARD_SERVICE_LAB -eq '1') {
        & cmd.exe /d /c "call ""$dev"" -arch=amd64 -no_logo && cl /nologo /O2 /EHsc /W4 /WX /std:c++17 /DGUARD_LAB /Fe:GuardService.exe ""$PSScriptRoot\ServiceHost.cpp"""
        if ($LASTEXITCODE) { throw 'Service build failed' }
        & "$PSScriptRoot\Service.ps1"
        return
    }
    if ($env:GUARD_PLAIN_LAB -eq '1') {
        & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:Paths.exe "$PSScriptRoot\Paths.cs" "$PSScriptRoot\..\src\preview\PathRules.cs"
        if ($LASTEXITCODE) { throw 'Path planner build failed' }
        python -B "$PSScriptRoot\Plain.py"
        if ($LASTEXITCODE) { throw 'Plain socket experiment failed' }
        return
    }
    if ($env:GUARD_STEER_LAB -eq '1' -or $env:GUARD_PRODUCT_LAB) {
        & cmd.exe /d /c "call ""$dev"" -arch=amd64 -no_logo && cl /nologo /EHsc /W4 /WX /std:c++17 ""$PSScriptRoot\Steer.cpp"""
        if ($LASTEXITCODE) { throw 'Steering build failed' }
        if ($env:GUARD_PRODUCT_LAB) {
            & "$PSScriptRoot\..\src\service\Build.ps1" -OutDir $work
            & "$PSScriptRoot\..\src\service\Build.ps1" -OutDir $work -Source "$PSScriptRoot\Broken.cpp" -Name 'Broken.exe'
            & "$PSScriptRoot\..\src\app\Build.ps1" -OutDir $work -Service AITunGuard.exe
            python -B "$PSScriptRoot\$env:GUARD_PRODUCT_LAB.py"
            if ($LASTEXITCODE) { throw 'Product experiment failed' }
            return
        }
        python -B "$PSScriptRoot\Steer.py"
        if ($LASTEXITCODE) { throw 'Steering experiment failed' }
        return
    }
    if ($env:GUARD_CORE_LAB -eq '1') {
        python -B "$PSScriptRoot\Core.py"
        if ($LASTEXITCODE) { throw 'Core experiment failed' }
        return
    }
    if ($env:GUARD_TUN_LAB -eq '1') {
        & "$PSScriptRoot\Tunnel.ps1"
        return
    }
    function Test-PathPolicy($Expected) {
        & .\Control.exe pass
        if ($LASTEXITCODE) { throw 'Control path failed' }
        & .\GuardTestClient.exe $Expected
        if ($LASTEXITCODE) { throw "Expected $Expected for test client" }
    }
    $loop = (Get-NetIPAddress -IPAddress '127.0.0.1').InterfaceIndex
    $other = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).InterfaceIndex
    if (!$loop -or !$other -or $loop -eq $other) { throw 'Interface setup unavailable' }
    Test-PathPolicy pass
    foreach ($scenario in @('trusted','dynamic','persistent','suffix')) {
        $index = if ($scenario -eq 'trusted') { $loop } else { $other }
        $kind = if ($scenario -in 'persistent','suffix') { $scenario } else { 'dynamic' }
        Write-Host "Case: $scenario"
        $id = 'GuardLab' + [guid]::NewGuid().ToString('N')
        $signal = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$id)
        $proc = [Diagnostics.Process]::new()
        $proc.StartInfo.FileName = (Resolve-Path .\Policy.exe).Path
        $proc.StartInfo.Arguments = "$index $id $kind"
        $proc.StartInfo.UseShellExecute = $false
        $proc.StartInfo.RedirectStandardOutput = $true
        try {
            [void]$proc.Start()
            $line = $proc.StandardOutput.ReadLineAsync()
            if (!$line.Wait(10000) -or $line.Result -ne 'READY') { throw 'Policy not active' }
            if ($index -eq $loop) { Test-PathPolicy pass }
            else { Test-PathPolicy block; $proc.Kill() }
        } finally {
            [void]$signal.Set()
            if (!$proc.WaitForExit(5000)) { throw 'Controller failed to stop' }
            $signal.Dispose()
            $proc.Dispose()
        }
        Write-Host "After controller exit: $scenario"
        if ($scenario -eq 'suffix') {
            # No watcher and no subsequent policy update. First run in a new directory.
            New-Item -ItemType Directory vFuture | Out-Null
            Copy-Item Control.exe vFuture\GuardTestClient.exe
            Copy-Item Control.exe vFuture\OtherGuardTestClient.exe
            & .\vFuture\GuardTestClient.exe block
            if ($LASTEXITCODE) { throw 'Unseen version escaped suffix restriction' }
            & .\vFuture\OtherGuardTestClient.exe pass
            if ($LASTEXITCODE) { throw 'Name boundary failed' }
            & .\Policy.exe 0 none cleanup
            if ($LASTEXITCODE) { throw 'Suffix cleanup failed' }
            & .\vFuture\GuardTestClient.exe pass
            if ($LASTEXITCODE) { throw 'Suffix recovery failed' }
        }
        if ($scenario -eq 'persistent') {
            Test-PathPolicy block
            # Same path after file replacement vs. an upgrade into a new version directory.
            Copy-Item Control.exe GuardTestClient.exe -Force
            Write-Host 'Replaced binary at original path'
            Test-PathPolicy block
            New-Item -ItemType Directory vNext | Out-Null
            Copy-Item GuardTestClient.exe vNext
            Write-Host 'New path before policy refresh: expected uncovered control'
            & .\vNext\GuardTestClient.exe pass
            if ($LASTEXITCODE) { throw 'Update control did not behave as expected' }
            & .\Policy.exe 0 none refresh
            if ($LASTEXITCODE) { throw 'Failed to protect new version' }
            & .\vNext\GuardTestClient.exe block
            if ($LASTEXITCODE) { throw 'New version was not covered after refresh' }
            Test-PathPolicy block
            & .\Policy.exe 0 none cleanup
            if ($LASTEXITCODE) { throw 'Filter cleanup failed' }
            & .\vNext\GuardTestClient.exe pass
            if ($LASTEXITCODE) { throw 'New path remained blocked after cleanup' }
        }
        Test-PathPolicy pass
    }
} finally {
    if (Test-Path .\Policy.exe) { & .\Policy.exe 0 none cleanup }
    Pop-Location
}
