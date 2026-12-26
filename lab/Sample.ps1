# Short paired comparison only. Never trim the working set.
param([Parameter(Mandatory)][int]$FrontId, [Parameter(Mandatory)][string]$Label)
$ErrorActionPreference='Stop'
$p=Get-Process -Id $FrontId
if ($p.ProcessName -ne 'GuardLabCore') { throw 'Unexpected process' }
$id=[Diagnostics.PerformanceCounter]::new('Process','ID Process',$p.ProcessName)
$private=[Diagnostics.PerformanceCounter]::new('Process','Working Set - Private',$p.ProcessName)
try {
    $cpu=$p.TotalProcessorTime.TotalSeconds
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $samples=foreach ($i in 1..15) {
        Start-Sleep -Milliseconds 1000
        $p.Refresh()
        if ($p.HasExited -or $id.RawValue -ne $FrontId) { throw 'Counter PID mismatch' }
        $n=$private.RawValue
        if ($n -le 0) { throw 'Private working set unavailable' }
        [pscustomobject]@{PrivateWS=$n; WS=$p.WorkingSet64; Commit=$p.PrivateMemorySize64}
    }
    $load=100*($p.TotalProcessorTime.TotalSeconds-$cpu)/$watch.Elapsed.TotalSeconds/[Environment]::ProcessorCount
    $out=[ordered]@{Profile=$Label; Count=$samples.Count; CpuPct=[Math]::Round($load,4)}
    foreach ($key in 'PrivateWS','WS','Commit') {
        $ordered=@($samples | ForEach-Object {$_.$key} | Sort-Object)
        $out[$key+'MedianMiB']=[Math]::Round($ordered[7]/1MB,2)
        $out[$key+'P95MiB']=[Math]::Round($ordered[14]/1MB,2)
    }
    $out['PeakWSMiB']=[Math]::Round($p.PeakWorkingSet64/1MB,2)
    Write-Host ('BENCH '+($out | ConvertTo-Json -Compress))
} finally {
    $id.Dispose()
    $private.Dispose()
    $p.Dispose()
}
