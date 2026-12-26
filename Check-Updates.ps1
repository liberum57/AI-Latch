# Read-only inventory. Do not require elevation or touch the deployed service.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-UpdateReport($Apps, $Inventory, $Rules, $Filters, [bool]$Incomplete) {
    $programs = @{}
    foreach ($f in $Filters) {
        if ($f.InstanceID -and $f.Program) { $programs[$f.InstanceID] = $f.Program }
    }
    $seen = @{}
    foreach ($r in $Rules) {
        $path = $programs[$r.InstanceID]
        if (!$path) { $Incomplete = $true; continue }
        if ($r.Enabled -eq 'True' -and $r.Action -eq 'Block' -and
            $r.Direction -eq 'Outbound' -and $r.Profile -eq 'Any' -and
            $r.PrimaryStatus -eq 'OK' -and $r.EnforcementStatus -contains 'Enforced') {
            $seen[$path] = $true
        }
    }
    foreach ($name in $Apps) {
        $paths = @($Inventory | Where-Object { $_.App -eq $name } |
            Select-Object -ExpandProperty Path | Sort-Object -Unique)
        $missing = @($paths | Where-Object { !$seen.ContainsKey($_) })
        $state = if ($Incomplete) { 'UNKNOWN' }
            elseif (!$paths.Count) { 'NOT FOUND' }
            elseif ($missing.Count) { 'CHECK' }
            else { 'MATCH' }
        [pscustomobject]@{
            App = if ($name -eq 'ChatGPT') { 'Codex / ChatGPT' } else { $name }
            Paths = $paths.Count
            Matched = $paths.Count - $missing.Count
            Result = $state
        }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }
try {
    # Use the same discovery logic and source config as the installer, never sync.
    . (Join-Path $PSScriptRoot 'AiTunGuard.ps1') -Action dryrun -Silent -UserProfilePath $env:USERPROFILE
    $entries = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop |
        Where-Object { $_.Group -eq $FirewallGroup })
    $filters = @()
    if ($entries.Count) {
        $filters = @($entries | Get-NetFirewallApplicationFilter -ErrorAction Stop)
    }
    $rows = @(Get-UpdateReport $cfg.enabled_apps $targets $entries $filters $script:ScanFailed)
    $rows | Format-Table -AutoSize | Out-Host
    Write-Host 'MATCH = current paths have active outbound block rules. Not an exit or leak test.'
    Write-Host 'CHECK = unmatched paths. NOT FOUND = no known installation. UNKNOWN = incomplete data.'
    if (!$targets.Count -or $rows.Result -contains 'UNKNOWN') { exit 2 }
    if ($rows.Result -contains 'CHECK') {
        Write-Warning 'Keep TUN on. After the update settles, retry and run Verify-Guard.cmd if still missing.'
        exit 1
    }
    exit 0
} catch {
    Write-Warning 'UNKNOWN: inventory or active firewall rules unavailable. Run Verify-Guard.cmd.'
    exit 2
}
