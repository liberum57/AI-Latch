# One file: window, installer and embedded service. Uses the compiler that ships with Windows.
# Without -Service the result is a window for development that refuses to install.
param([Parameter(Mandatory)][string]$OutDir, [string]$Service)
$ErrorActionPreference = 'Stop'
$out = [IO.Directory]::CreateDirectory($OutDir).FullName
$entry = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'integrations\clash-verge.js'
$options = @('/nologo', "/out:$out\AI-TUN-Guard.exe", '/target:winexe', '/platform:x64', '/optimize+', '/warnaserror',
    '/utf8output', '/codepage:65001', "/win32manifest:$PSScriptRoot\App.manifest", "/resource:$entry,entry",
    '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.ServiceProcess.dll', '/r:System.Web.Extensions.dll',
    '/r:System.Core.dll', '/r:Microsoft.CSharp.dll')
if ($Service) { $options += "/resource:$((Resolve-Path $Service).Path),service" }
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" $options "$PSScriptRoot\Main.cs" "$PSScriptRoot\State.cs" "$PSScriptRoot\Setup.cs"
if ($LASTEXITCODE) { throw 'Build failed' }
Get-Item "$out\AI-TUN-Guard.exe" | Select-Object Name,Length
