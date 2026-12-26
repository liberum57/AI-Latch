# Bundled with discovery functions at build time. Never load installers at runtime.
function Read-LocalSnapshot([string]$PipeName, [string]$Endpoint) {
    if ($PipeName -notmatch '^verge-mihomo-production-[a-f0-9]+$' -or
        $Endpoint -notin @('configs','proxies/PROXY','connections')) { throw 'Unsupported endpoint' }
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', $PipeName, [IO.Pipes.PipeDirection]::InOut,
        [IO.Pipes.PipeOptions]::Asynchronous, [Security.Principal.TokenImpersonationLevel]::Anonymous)
    try {
        $pipe.Connect(900)
        $request = "GET /$Endpoint HTTP/1.0" + [Environment]::NewLine + "Host: localhost" +
            [Environment]::NewLine + "Connection: close" + [Environment]::NewLine + [Environment]::NewLine
        $bytes = [Text.Encoding]::ASCII.GetBytes($request)
        $pipe.Write($bytes,0,$bytes.Length)
        $buffer = New-Object byte[] 16384
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $stream = [IO.MemoryStream]::new()
        do {
            $op = $pipe.ReadAsync($buffer,0,$buffer.Length)
            if (!$op.Wait(1600) -or $watch.ElapsedMilliseconds -gt 3000) { throw 'Timeout' }
            $stream.Write($buffer,0,$op.Result)
            if ($stream.Length -gt 4194304) { throw 'Oversized response' }
        } while ($op.Result)
        $parts = [Text.Encoding]::UTF8.GetString($stream.ToArray()) -split '\r\n\r\n',2
        if ($parts.Count -ne 2 -or $parts[0] -notmatch '^HTTP/\S+ 200\b') { throw 'Unavailable' }
        $parts[1] | ConvertFrom-Json
    } finally { $pipe.Dispose() }
}

function Get-RouteState($Core, $Group, $Connections, $Inventory) {
    $known = @{}
    foreach ($item in $Inventory) { $known[$item.Path] = $true }
    $via = 0
    $direct = 0
    $other = 0
    foreach ($entry in $Connections) {
        $path = [string]$entry.metadata.processPath
        if (!$path -or !$known.ContainsKey($path)) { continue }
        if ($entry.chains -contains 'DIRECT') { $direct++ }
        elseif ($entry.chains -contains 'PROXY') { $via++ }
        else { $other++ }
    }
    $status = if ($direct) { 'OBSERVED_DIRECT' }
        elseif ($Core.mode -eq 'direct') { 'DIRECT_MODE' }
        elseif ($Core.tun.enable -ne $true) { 'NO_TUN' }
        elseif ($Core.mode -ne 'rule') { 'OTHER_MODE' }
        elseif (!$Core.tun.'strict-route' -or !$Core.tun.'auto-route') { 'ROUTING' }
        elseif (!$Group -or !$Group.now) { 'UNKNOWN' }
        elseif ($Group.now -eq 'DIRECT') { 'DIRECT_GROUP' }
        elseif ($Group.now -in @('REJECT','REJECT-DROP')) { 'NO_NODE' }
        elseif ($Group.all -contains 'DIRECT') { 'OPTION' }
        elseif ($null -eq $Connections) { 'UNKNOWN' }
        elseif ($other) { 'OTHER_CHAIN' }
        elseif ($via) { 'OBSERVED_PROXY' }
        else { 'IDLE' }
    [pscustomobject]@{ State=$status; Via=$via; Direct=$direct; Other=$other }
}

function Get-PreviewSnapshot {
    $script:ScanFailed = $false
    $script:UserProfilePath = $env:USERPROFILE
    $config = [pscustomobject]@{enabled_apps=@('ChatGPT','Claude','Gemini','Antigravity')}
    $targets = @(Resolve-TargetExecutables $config)
    $rules = @()
    $filters = @()
    $fw = 'UNKNOWN'
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop |
            Where-Object { $_.Group -eq 'AI-TUN-Guard' })
        if ($rules.Count) { $filters = @($rules | Get-NetFirewallApplicationFilter -ErrorAction Stop) }
        if ($profiles.Count -eq 3) {
            $fw = if (@($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count) { 'CHECK' } else { 'ON' }
        }
    } catch { $script:ScanFailed = $true }
    $rows = @(Get-UpdateReport $config.enabled_apps $targets $rules $filters $script:ScanFailed)
    $route = [pscustomobject]@{State='UNKNOWN';Via=0;Direct=0;Other=0}
    try {
        $yaml = Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml'
        $pattern = '^external-controller-pipe:\s*\\\\\.\\pipe\\verge-mihomo-(?:sidecar-release|production)-([a-f0-9]+)\s*$'
        $match = Select-String -LiteralPath $yaml -Pattern $pattern -Encoding UTF8 | Select-Object -First 1
        $pipe = 'verge-mihomo-production-' + $match.Matches[0].Groups[1].Value
        $core = Read-LocalSnapshot $pipe configs
        $group = $conns = $null
        try { $group = Read-LocalSnapshot $pipe 'proxies/PROXY' } catch {}
        try { $conns = (Read-LocalSnapshot $pipe connections).connections } catch {}
        $route = Get-RouteState $core $group $conns $targets
    } catch {}
    [pscustomobject]@{ Apps=$rows; Firewall=$fw; Route=$route }
}
