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
    foreach ($index in @($loop,$other)) {
        $id = 'GuardLab' + [guid]::NewGuid().ToString('N')
        $signal = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$id)
        $proc = [Diagnostics.Process]::new()
        $proc.StartInfo.FileName = (Resolve-Path .\Policy.exe).Path
        $proc.StartInfo.Arguments = "$index $id"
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
        Test-PathPolicy pass
    }
} finally { Pop-Location }
