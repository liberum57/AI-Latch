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
