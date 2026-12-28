# One file: window, installer and embedded service. Uses the compiler that ships with Windows.
# Without -Service the result is a preview: it shows the real state, but only acts out
# pausing, installing and removing.
param([Parameter(Mandatory)][string]$OutDir, [string]$Service, [switch]$TestWindow)
$ErrorActionPreference = 'Stop'
$out = [IO.Directory]::CreateDirectory($OutDir).FullName
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $compiler /nologo /r:System.Drawing.dll /warnaserror "/out:$out\IconArt.exe" "$PSScriptRoot\IconArt.cs" "$PSScriptRoot\Emblem.cs"
if ($LASTEXITCODE) { throw 'Icon build failed' }
& "$out\IconArt.exe" "$out\AI-Latch.ico"
if ($LASTEXITCODE) { throw 'Icon render failed' }
$options = @('/nologo', "/out:$out\AI-Latch.exe", '/target:winexe', '/platform:x64', '/optimize+', '/warnaserror',
    "/win32icon:$out\AI-Latch.ico",
    '/utf8output', '/codepage:65001', "/win32manifest:$PSScriptRoot\App.manifest",
    '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.ServiceProcess.dll', '/r:System.Web.Extensions.dll',
    '/r:System.Core.dll', '/r:Microsoft.CSharp.dll')
if ($Service) { $options += "/resource:$((Resolve-Path $Service).Path),service" }
$sources = 'Main.cs','HomeView.cs','CheckView.cs','SettingsView.cs','Look.cs','Emblem.cs','AppIcons.cs','Watch.cs','Door.cs','Route.cs','State.cs','Setup.cs','Checks.cs' | ForEach-Object { Join-Path $PSScriptRoot $_ }
& $compiler $options $sources
if ($LASTEXITCODE) { throw 'Build failed' }
Get-Item "$out\AI-Latch.exe" | Select-Object Name,Length
if ($TestWindow) {
    $tests = $options | Where-Object { $_ -notmatch '^/(out:|target:|resource:)' }
    & $compiler $tests "/out:$out\AppTests.exe" /main:AppTests $sources "$PSScriptRoot\..\..\tests\AppTests.cs"
    if ($LASTEXITCODE) { throw 'Window test build failed' }
    & "$out\AppTests.exe"
    if ($LASTEXITCODE) { throw 'Window tests failed' }
}
