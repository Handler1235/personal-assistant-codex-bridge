[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('TryLock', 'JobParent', 'JobLeaf', 'Run')] [string] $Mode,
    [string] $Value
)

$ErrorActionPreference = 'Stop'
if ($Mode -eq 'Run') {
    [ordered]@{
        action = $Mode
        shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        cwd = (Get-Location).ProviderPath
    } | ConvertTo-Json -Compress
    exit 0
}
if ([string]::IsNullOrWhiteSpace($Value)) { throw 'FIXTURE_VALUE_REQUIRED' }

$helper = Join-Path (Split-Path -Parent $PSScriptRoot) 'B-Tunnel.Windows.ps1'

if ($Mode -eq 'TryLock') {
    . $helper
    $mutex = Enter-BTunnelLock -Profile ([pscustomobject]@{ ownerSid = 'TEST-ONLY'; tunnelId = $Value }) -TimeoutMs 75
    if ($null -eq $mutex) {
        'BUSY'
    } else {
        Exit-BTunnelLock -Mutex $mutex
        'ACQUIRED'
    }
    exit 0
}

if ($Mode -eq 'JobParent') {
    if ([Console]::ReadLine() -cne 'GO') { exit 12 }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $info.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" JobLeaf ignored' -f $PSCommandPath
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $leaf = [Diagnostics.Process]::Start($info)
    $temporary = "$Value.tmp"
    [IO.File]::WriteAllText($temporary, [string]$leaf.Id)
    [IO.File]::Move($temporary, $Value)
}

Start-Sleep -Seconds 30
