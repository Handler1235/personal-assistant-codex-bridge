Set-StrictMode -Version Latest

function Get-BTunnelOwnershipSnapshot {
    $filter = @(
        "Name = 'tunnel-client.exe'",
        "(Name = 'node.exe' AND (CommandLine LIKE '%oauth-window-r4.%.mjs%' OR CommandLine LIKE '%oauth-window-r5.mjs%' OR CommandLine LIKE '%oauth-window-r8.mjs%' OR CommandLine LIKE '%oauth-window-r9.mjs%'))",
        "((Name = 'powershell.exe' OR Name = 'pwsh.exe') AND (CommandLine LIKE '%Open-B-OAuth-Window%.ps1%' OR CommandLine LIKE '%Open-B-Callback-Diagnostic-R2.ps1%' OR CommandLine LIKE '%Open-B-Private-Callback-R5.ps1%' OR CommandLine LIKE '%Open-B-Idle-Wake-R8.ps1%' OR CommandLine LIKE '%Open-B-Idle-Wake-R9.ps1%'))"
    ) -join ' OR '
    # CIM evaluates the legacy launcher selector. No command line is returned or recorded.
    $processes = @(Get-CimInstance -ClassName Win32_Process -Filter $filter -ErrorAction Stop -Property @(
        'Name','ProcessId','ParentProcessId','SessionId','CreationDate'
    ) | Sort-Object ProcessId)
    $listeners = @{}
    if (@($processes | Where-Object Name -eq 'tunnel-client.exe').Count) {
        foreach ($socket in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
            if ($socket.LocalAddress -ne '127.0.0.1') { continue }
            $pidKey = [int]$socket.OwningProcess
            $listeners[$pidKey] = @($listeners[$pidKey] | Where-Object { $null -ne $_ }) + [int]$socket.LocalPort
        }
    }
    foreach ($process in $processes) {
        $procId = [int]$process.ProcessId
        $created = $process.CreationDate
        [pscustomobject][ordered]@{
            pid = $procId
            parentPid = [int]$process.ParentProcessId
            sessionId = [int]$process.SessionId
            birthTicks = if ($null -ne $created) { $created.ToUniversalTime().Ticks.ToString() } else { $null }
            kind = if ($process.Name -eq 'tunnel-client.exe') { 'native' } else { 'legacyLauncher' }
            ports = @($listeners[$procId] | Where-Object { $null -ne $_ } | Sort-Object -Unique)
        }
    }
}

function Get-BTunnelLoopbackStatus([int] $Port) {
    if ($Port -lt 1 -or $Port -gt 65535) { return $null }
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $deadline = [Threading.CancellationTokenSource]::new(2000)
    $response = $null
    $body = $null
    $buffer = [byte[]]::new(4096)
    $bytes = [IO.MemoryStream]::new()
    try {
        $uri = [Uri]"http://127.0.0.1:$Port/api/status"
        $response = $client.GetAsync($uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead,
            $deadline.Token).GetAwaiter().GetResult()
        if ([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -ne 'application/json') {
            return $null
        }
        $body = $response.Content.ReadAsStream($deadline.Token)
        while (($n = $body.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
            if ($bytes.Length + $n -gt 65536) { return $null }
            $bytes.Write($buffer, 0, $n)
        }
        $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes.ToArray())
        return (ConvertFrom-Json -InputObject $text -AsHashtable -Depth 24 -DateKind String)
    } catch {
        # Only the lack of a usable identity is consumed. Do not print endpoint data or errors.
        return $null
    } finally {
        if ($null -ne $body) { $body.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        $deadline.Dispose()
        $client.Dispose()
        $bytes.Dispose()
    }
}

function Get-BTunnelLegacyInventory($Profile) {
    $before = @(Get-BTunnelOwnershipSnapshot)
    $results = foreach ($process in $before) {
        $records = [Collections.Generic.List[object]]::new()
        $role = 'IDENTITY_UNRESOLVED'
        $port = $null
        $id = $null
        $instance = $null
        if ($process.kind -eq 'legacyLauncher') {
            $role = 'LEGACY_B_LAUNCHER'
        } elseif ($null -ne $process.birthTicks) {
            foreach ($listener in $process.ports) {
                $status = Get-BTunnelLoopbackStatus $listener
                if ($status -isnot [System.Collections.IDictionary] -or
                    $status['control_plane_tunnel_id'] -cnotmatch '^tunnel_[a-f0-9]{32}$' -or
                    $status['client_instance_id'] -cnotmatch '^[a-f0-9]{32}$' -or
                    $status['control_plane_base_url'] -cne $Profile.controlPlane -or
                    $status['health_listen_addr'] -cne "127.0.0.1:$listener" -or
                    $status['started_at'] -notmatch '(?:Z|[+-][0-9]{2}:[0-9]{2})$') { continue }
                $started = [DateTimeOffset]::MinValue
                if (-not [DateTimeOffset]::TryParse([string]$status['started_at'],
                    [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$started)) { continue }
                $difference = $started.UtcTicks - [long]$process.birthTicks
                if ($difference -lt 0 -or $difference -gt [TimeSpan]::FromSeconds(30).Ticks) { continue }
                $records.Add([pscustomobject]@{ port = $listener; tunnelId = $status['control_plane_tunnel_id'];
                    instance = $status['client_instance_id'] })
            }
            # The pinned client protocol has a single control-plane identity per process.
            if ($records.Count -eq 1) {
                $record = $records[0]
                $port, $id, $instance = $record.port, $record.tunnelId, $record.instance
                $role = if ($id -ceq $Profile.tunnelId) { 'SAME_B_TUNNEL' } else { 'VERIFIED_OTHER_TUNNEL' }
            }
        }
        [pscustomobject][ordered]@{
            pid = $process.pid; parentPid = $process.parentPid; sessionId = $process.sessionId
            birthTicks = $process.birthTicks; localPort = $port; tunnelId = $id
            clientInstanceId = $instance; classification = $role
        }
    }
    $after = @(Get-BTunnelOwnershipSnapshot)
    if ((ConvertTo-Json -InputObject $before -Depth 5 -Compress) -cne
        (ConvertTo-Json -InputObject $after -Depth 5 -Compress)) {
        throw 'TUNNEL_OWNERSHIP_CHANGED_DURING_READBACK'
    }
    return @($results | Where-Object { $null -ne $_ })
}

function Get-BTunnelLegacyProcesses($Profile) {
    Get-BTunnelLegacyInventory $Profile | Where-Object classification -ne 'VERIFIED_OTHER_TUNNEL' |
        ForEach-Object { [int]$_.pid }
}
