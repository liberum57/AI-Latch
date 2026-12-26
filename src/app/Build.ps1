# One file: window, installer and embedded service. Uses the compiler that ships with Windows.
# Without -Service the result is a window for development that refuses to install.
param([Parameter(Mandatory)][string]$OutDir, [string]$Service)
$ErrorActionPreference = 'Stop'
$out = [IO.Directory]::CreateDirectory($OutDir).FullName
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $compiler /nologo /r:System.Drawing.dll /warnaserror "/out:$out\IconArt.exe" "$PSScriptRoot\IconArt.cs"
if ($LASTEXITCODE) { throw 'Icon build failed' }
& "$out\IconArt.exe" "$out\Guard.ico"
if ($LASTEXITCODE) { throw 'Icon render failed' }
$options = @('/nologo', "/out:$out\AI-TUN-Guard.exe", '/target:winexe', '/platform:x64', '/optimize+', '/warnaserror',
    "/win32icon:$out\Guard.ico",
    '/utf8output', '/codepage:65001', "/win32manifest:$PSScriptRoot\App.manifest",
    '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.ServiceProcess.dll', '/r:System.Web.Extensions.dll',
    '/r:System.Core.dll', '/r:Microsoft.CSharp.dll')
if ($Service) { $options += "/resource:$((Resolve-Path $Service).Path),service" }
& $compiler $options "$PSScriptRoot\Main.cs" "$PSScriptRoot\State.cs" "$PSScriptRoot\Setup.cs"
if ($LASTEXITCODE) { throw 'Build failed' }
Get-Item "$out\AI-TUN-Guard.exe" | Select-Object Name,Length
