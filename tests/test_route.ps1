$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\src\preview\Inspect.ps1')
$core = @{mode='rule'; tun=@{enable=$true; 'strict-route'=$true; 'auto-route'=$true}}
$group = @{now='A'; all=@('A')}
$items = @(@{Path='C:\mock\test.exe'})
$proxy = @{metadata=@{processPath='C:\mock\test.exe'}; chains=@('A','PROXY')}
$direct = @{metadata=@{processPath='C:\mock\test.exe'}; chains=@('DIRECT')}
$browser = @{metadata=@{processPath='C:\other\test.exe'}; chains=@('DIRECT')}
function Assert-State($Wanted,$Connections) {
    $actual = Get-RouteState $core $group $Connections $items
    if ($actual.State -ne $Wanted) { throw "$Wanted expected, got $($actual.State)" }
}
Assert-State 'UNKNOWN' $null
Assert-State 'IDLE' @()
Assert-State 'IDLE' @($browser)
Assert-State 'OBSERVED_PROXY' @($browser,$proxy)
Assert-State 'OBSERVED_DIRECT' @($direct,$proxy)
$group.all += 'DIRECT'
Assert-State 'OPTION' @($proxy)
$group.now = 'DIRECT'
Assert-State 'DIRECT_GROUP' @()
$group.now = 'REJECT'
Assert-State 'NO_NODE' @()
$core.tun.enable = $false
Assert-State 'NO_TUN' @()
$core.mode = 'direct'
Assert-State 'DIRECT_MODE' $null
Assert-State 'OBSERVED_DIRECT' @($direct)
