# Static runtime: the installed program needs no redistributable package.
param([Parameter(Mandatory)][string]$OutDir, [string]$Source, [string]$Name = 'AILatch.exe')
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 can evaluate parameter defaults before PSScriptRoot is set.
if (!$Source) { $Source = Join-Path $PSScriptRoot 'Guard.cpp' }
$out = [IO.Directory]::CreateDirectory($OutDir).FullName
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio C++ build tools are required' }
$dev = Join-Path $vs 'Common7\Tools\VsDevCmd.bat'
$flags = '/nologo /utf-8 /O1 /MT /EHsc /W4 /WX /std:c++20 /guard:cf /GS /sdl /DUNICODE /D_UNICODE /DNOMINMAX'
& cmd.exe /d /c "call ""$dev"" -arch=amd64 -no_logo && cl $flags /I""$PSScriptRoot"" /Fo""$out\\"" /Fe:""$out\$Name"" ""$Source"" /link /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf /DEPENDENTLOADFLAG:0x800"
if ($LASTEXITCODE) { throw "Build failed: $Name" }
Get-Item "$out\$Name" | Select-Object Name,Length
