# Framework compiler ships with Windows. Bundle read-only functions, never installer code.
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot)
$out = [IO.Directory]::CreateDirectory($OutDir).FullName
$parts = @('Set-StrictMode -Version Latest', '$ErrorActionPreference="Stop"', '$WarningPreference="SilentlyContinue"')
$names = 'Test-IsAdmin','Get-AppxPackagesSafe','Get-EffectiveUserProfile','Get-GuardRoots','Collect-ExesFromDir','Resolve-TargetExecutables','Get-UpdateReport'
foreach ($file in 'AiTunGuard.ps1','Check-Updates.ps1') {
    $t = $e = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root $file),[ref]$t,[ref]$e)
    if ($e.Count) { throw 'Source failed to parse' }
    foreach ($fn in $tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
        if ($fn.Name -in $names) { $parts += $fn.Extent.Text }
    }
}
if ($parts.Count -ne 3+$names.Count) { throw 'Unexpected discovery functions' }
$parts += Get-Content (Join-Path $PSScriptRoot 'Inspect.ps1') -Raw -Encoding UTF8
$parts += 'Get-PreviewSnapshot | ConvertTo-Json -Compress -Depth 4'
$text = $parts -join [Environment]::NewLine
$t = $e = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($text,[ref]$t,[ref]$e)
if ($e.Count) { throw 'Inspect script parse failed' }
foreach ($call in $ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true)) {
    if ($call.GetCommandName() -notmatch '^(Get-|Read-|Test-|Select-|Where-|ForEach-|Sort-|Join-Path|ConvertFrom-Json|ConvertTo-Json|Resolve-TargetExecutables|Collect-ExesFromDir|Write-Warning|New-Object|Set-StrictMode)') {
        throw "Unexpected command in inspector: $($call.GetCommandName())"
    }
}
$resource = Join-Path $out 'inspector.txt'
$binary = Join-Path $out 'AI-TUN-Guard-Preview.exe'
[IO.File]::WriteAllText($resource,$text)
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /platform:x64 /optimize+ /warnaserror /utf8output /codepage:65001 /r:System.Web.Extensions.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll "/resource:$resource,inspector" "/out:$binary" "$PSScriptRoot\Preview.cs" "$PSScriptRoot\Observe.cs"
if ($LASTEXITCODE) { throw 'Build failed' }
Get-Item $binary | Select-Object Name,Length
