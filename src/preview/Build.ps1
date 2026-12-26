# Framework compiler ships with Windows. No PowerShell process at runtime.
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
$out = [IO.Directory]::CreateDirectory($OutDir).FullName
$binary = Join-Path $out 'AI-TUN-Guard-Preview.exe'
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo "/out:$binary" /target:winexe /platform:x64 /optimize+ /warnaserror /utf8output /codepage:65001 /r:System.Web.Extensions.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Management.dll "$PSScriptRoot\PathRules.cs" "$PSScriptRoot\Running.cs" "$PSScriptRoot\GuardPlan.cs" "$PSScriptRoot\Inventory.cs" "$PSScriptRoot\Interfaces.cs" "$PSScriptRoot\Mihomo.cs" "$PSScriptRoot\Preview.cs" "$PSScriptRoot\Observe.cs"
if ($LASTEXITCODE) { throw 'Build failed' }
Get-Item $binary | Select-Object Name,Length
