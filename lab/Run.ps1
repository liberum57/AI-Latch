# Only run on a disposable GitHub-hosted Windows VM. Never touch Guard installation.
param([Parameter(Mandatory)][ValidateSet('Product','Network','Setup','Soak','Storm','Odd','Modes','Real')][string]$Test)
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
    & cmd.exe /d /c "call ""$dev"" -arch=amd64 -no_logo && cl /nologo /EHsc /W4 /WX /std:c++17 ""$PSScriptRoot\Rules.cpp"""
    if ($LASTEXITCODE) { throw 'Rules build failed' }
    & "$PSScriptRoot\..\src\service\Build.ps1" -OutDir $work
    & "$PSScriptRoot\..\src\service\Build.ps1" -OutDir $work -Source "$PSScriptRoot\Broken.cpp" -Name 'Broken.exe'
    & "$PSScriptRoot\..\src\app\Build.ps1" -OutDir $work -Service AILatch.exe
    if ($Test -eq 'Setup') { & "$PSScriptRoot\..\src\app\Build.ps1" -OutDir "$work\broken" -Service Broken.exe }
    $earlier = @{ '1.1.0' = '38fc08b'; '1.2.0' = 'ddb9cba'; '1.2.1' = 'bbcc665'; '1.2.2' = 'e70cec9'; '1.3.1' = '28b4e8d'; '1.4.0' = 'b73e052'; '1.6.1' = '586b4a0'; '1.7.0' = 'fe808fc' }
    if ($env:GUARD_UPGRADE_FROM -and $earlier.ContainsKey($env:GUARD_UPGRADE_FROM)) {
        $oldRef = $earlier[$env:GUARD_UPGRADE_FROM]
        $oldService = if ($env:GUARD_UPGRADE_FROM -eq '1.1.0') { 'AITunGuard.exe' } else { 'AILatch.exe' }
        & git -C "$PSScriptRoot\.." archive --format=zip -o "$work\earlier.zip" $oldRef src
        if ($LASTEXITCODE) { throw 'Earlier source is missing' }
        Expand-Archive "$work\earlier.zip" "$work\old"
        & "$work\old\src\service\Build.ps1" -OutDir "$work\earlier"
        & "$work\old\src\app\Build.ps1" -OutDir "$work\earlier" -Service "$work\earlier\$oldService"
    }
    $env:GUARD_LAB = $Test
    python -B "$PSScriptRoot\$Test.py"
    if ($LASTEXITCODE) { throw "$Test experiment failed" }
} finally { Pop-Location }
