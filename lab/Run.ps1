# Only run on a disposable GitHub-hosted Windows VM. Never touch Guard installation.
param([Parameter(Mandatory)][ValidateSet('Steer','Product','Network','Setup','Soak','Speed')][string]$Test)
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
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:GuardTestClient.exe "$PSScriptRoot\Client.cs"
    if ($LASTEXITCODE) { throw 'Client build failed' }
    Copy-Item GuardTestClient.exe Control.exe
    & cmd.exe /d /c "call ""$dev"" -arch=amd64 -no_logo && cl /nologo /EHsc /W4 /WX /std:c++17 ""$PSScriptRoot\Steer.cpp"""
    if ($LASTEXITCODE) { throw 'Steering build failed' }
    if ($Test -ne 'Steer') {
        & "$PSScriptRoot\..\src\service\Build.ps1" -OutDir $work
        & "$PSScriptRoot\..\src\service\Build.ps1" -OutDir $work -Source "$PSScriptRoot\Broken.cpp" -Name 'Broken.exe'
        & "$PSScriptRoot\..\src\app\Build.ps1" -OutDir $work -Service AITunGuard.exe
    }
    $env:GUARD_LAB = $Test
    python -B "$PSScriptRoot\$Test.py"
    if ($LASTEXITCODE) { throw "$Test experiment failed" }
} finally { Pop-Location }
