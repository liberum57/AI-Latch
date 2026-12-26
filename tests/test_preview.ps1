param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
& "$root\src\preview\Build.ps1" -OutDir $OutDir
if ((Get-Item "$OutDir\AI-TUN-Guard-Preview.exe").Length -gt 1MB) { throw 'Preview exceeds size budget' }
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /warnaserror "/out:$OutDir\WatchCheck.exe" "$PSScriptRoot\observe.cs" "$root\src\preview\Observe.cs"
if ($LASTEXITCODE) { throw 'Observer build failed' }
& "$OutDir\WatchCheck.exe"
if ($LASTEXITCODE) { throw 'Update observer test failed' }
$sources = @(Get-ChildItem "$root\src\preview\*.cs" | ForEach-Object FullName)
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /platform:x64 /warnaserror /r:System.Web.Extensions.dll /r:System.Drawing.dll /r:System.Management.dll /r:System.Windows.Forms.dll /main:PolicyChecks "/out:$OutDir\PolicyChecks.exe" "$PSScriptRoot\PolicyChecks.cs" @sources
if ($LASTEXITCODE) { throw 'Policy build failed' }
& "$OutDir\PolicyChecks.exe"
if ($LASTEXITCODE) { throw 'Route or coverage test failed' }
$job = Start-Process -FilePath "$OutDir\AI-TUN-Guard-Preview.exe" -ArgumentList '--smoke' -RedirectStandardOutput "$OutDir\summary.json" -RedirectStandardError "$OutDir\error.txt" -WindowStyle Hidden -PassThru -Wait
if ($job.ExitCode) { throw 'Snapshot failed' }
$json = Get-Content "$OutDir\summary.json" -Raw
$summary = $json | ConvertFrom-Json
if ($summary.Apps.Count -ne 4 -or !$summary.Route.State -or $json -match '(?i)secret|\\users\\|https?://|processPath') {
    throw 'Invalid or sensitive result'
}
Write-Host 'Preview built. Four application groups returned. No raw paths in report.'
