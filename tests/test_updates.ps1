$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Check-Updates.ps1')
$rule = [pscustomobject]@{
    InstanceID='1'; Enabled='True'; Action='Block'; Direction='Outbound'
    Profile='Any'; PrimaryStatus='OK'; EnforcementStatus=@('ProfileInactive','Enforced')
}
$filter = [pscustomobject]@{ InstanceID='1'; Program='C:\old\Claude.exe' }
$current = [pscustomobject]@{ App='Claude'; Path='C:\new\claude.exe' }
function Expect-UpdateState($Expected, $Incomplete=$false) {
    $row = Get-UpdateReport @('Claude') @($current) @($rule) @($filter) $Incomplete
    if ($row.Result -ne $Expected) { throw "Expected $Expected, got $($row.Result)" }
}
Expect-UpdateState 'CHECK'
$filter.Program = 'C:\new\CLAUDE.exe'
Expect-UpdateState 'MATCH'
Expect-UpdateState 'UNKNOWN' $true
$rule.Enabled = 'False'
Expect-UpdateState 'CHECK'
$rule.Enabled = 'True'
$rule.EnforcementStatus = @('ProfileInactive')
Expect-UpdateState 'CHECK'
$rule.EnforcementStatus = @('Enforced')
$filter.InstanceID = '2'
Expect-UpdateState 'UNKNOWN'
$row = Get-UpdateReport @('ChatGPT') @() @() @() $false
if ($row.Result -ne 'NOT FOUND') { throw 'Absent app reported as covered' }

# Exercise the shipped discovery and inventory together, without launching an app.
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '..\AiTunGuard.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Guard source did not parse' }
foreach ($fn in $tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
    if ($fn.Name -in @('Resolve-TargetExecutables','Get-EffectiveUserProfile','Get-GuardRoots')) {
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}
$UserProfilePath = 'C:\mock-profile'
$cfg = [pscustomobject]@{ enabled_apps=@('ChatGPT','Claude') }
function Get-AppxPackagesSafe([string]$NamePattern) {
    foreach ($package in 'OpenAI.Codex','OpenAI.CodexPrimaryRuntime.v3','Claude') {
        if ($package -like $NamePattern) {
            [pscustomobject]@{ InstallLocation="C:\mock-packages\$package-$script:version" }
        }
    }
}
function Collect-ExesFromDir([string]$DirPath) {
    if ($DirPath -like 'C:\mock-packages\*') { return "$DirPath\app.exe" }
    if ($DirPath -like '*\Roaming\Claude\claude-code') { return "$DirPath\$script:version\claude.exe" }
}
function Get-ChildItem { return }
$script:version = 'v1'
$old = @(Resolve-TargetExecutables $cfg)
$script:version = 'v2'
$new = @(Resolve-TargetExecutables $cfg)
foreach ($set in @($old,$new)) {
    if ($set.Count -ne 4) { throw 'Expected both Store apps, Codex runtime and bundled Claude Code' }
}
$rules = @()
$filters = @()
foreach ($item in $old) {
    $id = [string]($rules.Count+1)
    $copy = $rule.PSObject.Copy()
    $copy.InstanceID = $id
    $rules += $copy
    $filters += [pscustomobject]@{ InstanceID=$id; Program=$item.Path }
}
function Assert-VersionResult($Inventory, $State, $Hits) {
    $report = @(Get-UpdateReport $cfg.enabled_apps $Inventory $rules $filters $false)
    if ($report.Count -ne 2) { throw 'Expected two app groups' }
    foreach ($entry in $report) {
        if ($entry.Result -ne $State -or $entry.Matched -ne $Hits) {
            throw "Unexpected coverage for $($entry.App): $($entry.Result) $($entry.Matched)"
        }
    }
}
Assert-VersionResult $old 'MATCH' 2
Assert-VersionResult ($old + $new) 'CHECK' 2
Assert-VersionResult $new 'CHECK' 0
for ($i=0; $i -lt $new.Count; $i++) { $filters[$i].Program = $new[$i].Path }
Assert-VersionResult $new 'MATCH' 2
