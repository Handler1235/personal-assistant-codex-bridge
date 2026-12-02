[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$candidate = Split-Path -Parent $PSScriptRoot
$evidence = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../../evidence/b-tunnel-persistence-20261128-03')).ProviderPath
$run = Join-Path $evidence ('test-only-windows-' + [Guid]::NewGuid().ToString('N').Substring(0, 10))
[void][IO.Directory]::CreateDirectory($run)
. (Join-Path $candidate 'B-Tunnel.Windows.ps1')
. (Join-Path $candidate 'B-Tunnel.Ownership.ps1')

$shellPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$profile = Get-Content -LiteralPath (Join-Path $candidate 'profile.json') -Raw | ConvertFrom-Json
$results = [Collections.Generic.List[object]]::new()

function Test-Requirement([bool] $Met, [string] $Detail) {
    if (-not $Met) { throw $Detail }
}

function Invoke-Check([string] $Name, [scriptblock] $Check) {
    try {
        $observations = & $Check
        $results.Add([ordered]@{ name = $Name; status = 'PASS'; observations = $observations })
    } catch {
        $errorSource = $_.Exception
        while ($null -ne $errorSource.InnerException) { $errorSource = $errorSource.InnerException }
        $results.Add([ordered]@{
            name = $Name
            status = 'FAIL'
            stage = $_.InvocationInfo.PositionMessage
            firstError = $errorSource.Message
            errorType = $errorSource.GetType().FullName
            hresult = ('0x{0:X8}' -f $errorSource.HResult)
        })
    }
}

function Start-Fixture([string] $Mode, [string] $Value) {
    $entry = Join-Path $PSScriptRoot 'windows-child.ps1'
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $shellPath
    $info.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" {1} "{2}"' -f $entry, $Mode, $Value
    $info.WorkingDirectory = $candidate
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return [Diagnostics.Process]::Start($info)
}

function Stop-Fixture($Process) {
    if ($null -eq $Process) { return }
    if (-not $Process.HasExited) {
        $Process.Kill()
        [void]$Process.WaitForExit(5000)
    }
    $Process.Dispose()
}

function Invoke-TestLock([string] $TestId) {
    $fixture = Start-Fixture TryLock $TestId
    try {
        Test-Requirement ($fixture.WaitForExit(7000)) 'TEST_MUTEX_CHILD_TIMEOUT'
        $stdout = $fixture.StandardOutput.ReadToEnd().Trim()
        $stderr = $fixture.StandardError.ReadToEnd().Trim()
        if ($fixture.ExitCode -ne 0) { throw $stderr }
        return $stdout
    } finally {
        Stop-Fixture $fixture
    }
}

Invoke-Check 'exact-host-and-source-syntax' {
    Test-Requirement ($PSVersionTable.PSEdition -ceq 'Core' -and $PSVersionTable.PSVersion.Major -eq 7) 'WRONG_POWERSHELL_ENGINE'
    Test-Requirement ($env:COMPUTERNAME -eq $profile.computerName -and $identity.User.Value -eq $profile.ownerSid) 'WRONG_FIXTURE_HOST_OR_ACCOUNT'
    Test-Requirement ($shellPath -eq $profile.powerShellPath) 'WRONG_POWERSHELL_EXECUTABLE'
    Test-Requirement ((Get-Location).ProviderPath -eq $candidate) 'WRONG_POWERSHELL_WORKING_DIRECTORY'
    Test-Requirement ((Get-FileHash -LiteralPath $shellPath -Algorithm SHA256).Hash -eq $profile.powerShellSha256) 'POWERSHELL_HASH_MISMATCH'
    Test-Requirement ((Get-FileHash -LiteralPath $profile.nodePath -Algorithm SHA256).Hash -eq $profile.nodeSha256) 'NODE_HASH_MISMATCH'
    $files = @('B-Tunnel.ps1', 'B-Tunnel.Windows.ps1', 'B-Tunnel.Ownership.ps1', 'tests/run-windows.ps1', 'tests/windows-child.ps1')
    foreach ($file in $files) {
        $tokens = $null
        $errors = $null
        [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $candidate $file), [ref]$tokens, [ref]$errors)
        Test-Requirement ($errors.Count -eq 0) "POWERSHELL_PARSE_FAILED $file"
    }
    [ordered]@{ filesParsed = $files; workingDirectory = $candidate; shellHashMatches = $true; nodeHashMatches = $true }
}

function Invoke-OwnershipFixture($Before, $After, $Statuses) {
    $cursor = @{ index = 0 }
    function Get-BTunnelOwnershipSnapshot {
        $current = if ($cursor.index -eq 0) { $Before } else { $After }
        $cursor.index += 1
        $current
    }
    function Get-BTunnelLoopbackStatus([int] $Port) { return $Statuses[$Port] }
    return @(Get-BTunnelLegacyInventory $profile)
}

Invoke-Check 'tunnel-identity-and-process-generation' {
    $t = [DateTimeOffset]'2026-01-01T00:00:00Z'
    $different = ('tunnel_' + ('a' * 32))
    $first = [pscustomobject]@{ pid = 110; parentPid = 20; sessionId = 0; birthTicks = $t.UtcTicks.ToString(); kind = 'native'; ports = @(21100) }
    $same = [pscustomobject]@{ pid = 111; parentPid = 40; sessionId = 2; birthTicks = $t.UtcTicks.ToString(); kind = 'native'; ports = @(21101) }
    $unknown = [pscustomobject]@{ pid = 112; parentPid = 40; sessionId = 2; birthTicks = $t.UtcTicks.ToString(); kind = 'native'; ports = @() }
    $legacy = [pscustomobject]@{ pid = 113; parentPid = 40; sessionId = 2; birthTicks = $t.UtcTicks.ToString(); kind = 'legacyLauncher'; ports = @() }
    $wrongStart = [pscustomobject]@{ pid = 114; parentPid = 41; sessionId = 2; birthTicks = $t.AddMinutes(1).UtcTicks.ToString(); kind = 'native'; ports = @(21102) }
    $states = @{}
    foreach ($fixture in @($first,$same,$wrongStart)) {
        $port = $fixture.ports[0]
        $states[$port] = @{ control_plane_tunnel_id = if ($fixture -eq $same) { $profile.tunnelId } else { $different };
            client_instance_id = 'bf0123456789abcdef0123456789abcd'; control_plane_base_url = $profile.controlPlane;
            health_listen_addr = "127.0.0.1:$port"; started_at = $t.AddSeconds(1).ToString('o') }
    }
    $snapshot = @($first,$same,$unknown,$legacy,$wrongStart)
    $result = @(Invoke-OwnershipFixture $snapshot $snapshot $states)
    Test-Requirement ($result.Count -eq 5) 'TUNNEL_INVENTORY_TRUNCATED'
    Test-Requirement ($result[0].classification -eq 'VERIFIED_OTHER_TUNNEL' -and $result[0].tunnelId -eq $different) 'WRONG_OTHER_TUNNEL'
    Test-Requirement ($result[1].classification -eq 'SAME_B_TUNNEL') 'SAME_B_TUNNEL_NOT_BLOCKED'
    Test-Requirement ($result[2].classification -eq 'IDENTITY_UNRESOLVED') 'MISSING_LISTENER_CLASSIFIED'
    Test-Requirement ($result[3].classification -eq 'LEGACY_B_LAUNCHER') 'LEGACY_LAUNCHER_IGNORED'
    Test-Requirement ($result[4].classification -eq 'IDENTITY_UNRESOLVED') 'OLD_STATUS_GENERATION_ACCEPTED'
    $changed = [pscustomobject]@{ pid = 110; parentPid = 20; sessionId = 0; birthTicks = $t.AddTicks(10).UtcTicks.ToString(); kind = 'native'; ports = @(21100) }
    $changedRejected = $false
    try { [void](Invoke-OwnershipFixture @($first) @($changed) $states) }
    catch { $changedRejected = $_.Exception.Message -eq 'TUNNEL_OWNERSHIP_CHANGED_DURING_READBACK' }
    Test-Requirement $changedRejected 'PID_REUSE_NOT_REJECTED'
    [ordered]@{ classifications = @($result.classification); reusedPidRejected = $true }
}

Invoke-Check 'dpapi-current-user-and-tamper' {
    $bytes = [byte[]]::new(64)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $roundTrip = $null
    try {
        $rng.GetBytes($bytes)
        $protectedBytes = Protect-BTunnelCredential -Bytes $bytes
        $roundTrip = Unprotect-BTunnelCredential -ProtectedBytes $protectedBytes
        $plainB64 = [Convert]::ToBase64String($bytes)
        Test-Requirement ([Convert]::ToBase64String($roundTrip) -ceq $plainB64) 'DPAPI_ROUND_TRIP_MISMATCH'
        Test-Requirement ($protectedBytes.Length -gt $bytes.Length) 'DPAPI_NOT_PROTECTED'
        $protectedBytes[$protectedBytes.Length - 1] = $protectedBytes[$protectedBytes.Length - 1] -bxor 1
        $tamperRejected = $false
        try { [void](Unprotect-BTunnelCredential -ProtectedBytes $protectedBytes) } catch { $tamperRejected = $true }
        Test-Requirement $tamperRejected 'DPAPI_ACCEPTED_TAMPERED_CIPHERTEXT'
        [ordered]@{ scope = 'CurrentUser'; roundTripExact = $true; tamperRejected = $true; ciphertextBytes = $protectedBytes.Length }
    } finally {
        $rng.Dispose()
        [Array]::Clear($bytes, 0, $bytes.Length)
        if ($null -ne $roundTrip) { [Array]::Clear($roundTrip, 0, $roundTrip.Length) }
    }
}

Invoke-Check 'private-state-and-isolated-rollback' {
    $sandbox = Join-Path $run 'isolated-state'
    New-BTunnelPrivateState -StateDirectory $sandbox -UserSid $identity.User.Value
    Assert-BTunnelPrivateState -StateDirectory $sandbox -UserSid $identity.User.Value
    $keyPath = Join-Path $sandbox 'key.dpapi'
    $paused = Join-Path $sandbox 'paused'
    $markerNames = @('authentication-paused', 'recovery-paused')
    $retainedNames = @('status.json', 'supervisor.jsonl', 'unrelated.txt')
    Set-BTunnelUserPause -StateDirectory $sandbox
    [IO.File]::WriteAllBytes($keyPath, (Protect-BTunnelCredential -Bytes ([byte[]](31, 18, 72, 99))))
    foreach ($name in ($markerNames + $retainedNames)) { [IO.File]::WriteAllText((Join-Path $sandbox $name), 'fixture') }
    Remove-BTunnelOwnedState -StateDirectory $sandbox
    Test-Requirement ([IO.File]::Exists($keyPath)) 'DEFAULT_ROLLBACK_REMOVED_CREDENTIAL'
    foreach ($name in $markerNames) {
        Test-Requirement (-not [IO.File]::Exists((Join-Path $sandbox $name))) 'ROLLBACK_LEFT_RETRY_MARKER'
    }
    Remove-BTunnelOwnedState -StateDirectory $sandbox -RemoveCredential
    Test-Requirement (-not [IO.File]::Exists($keyPath)) 'EXPLICIT_ROLLBACK_LEFT_CANDIDATE_CREDENTIAL'
    Test-Requirement ([IO.File]::Exists($paused)) 'ROLLBACK_CLEARED_USER_PAUSE'
    foreach ($name in $retainedNames) {
        Test-Requirement ([IO.File]::ReadAllText((Join-Path $sandbox $name)) -ceq 'fixture') 'ROLLBACK_MODIFIED_RETAINED_FILE'
    }
    [ordered]@{ privateOwnerAndSystemAcl = $true; defaultRetainedCredential = $true; explicitRemovedCredential = $true; pauseRetained = $true; unrelatedFilesRetained = $true }
}

Invoke-Check 'binary-pipe-to-fake-node' {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $profile.nodePath
    $startInfo.Arguments = '"{0}"' -f (Join-Path $PSScriptRoot 'fake-stdin.mjs')
    $startInfo.WorkingDirectory = $candidate
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $startInfo.EnvironmentVariables.Clear()
    $startInfo.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $bytes = [byte[]](66, 45, 70, 73, 88, 84, 85, 82, 69, 95, 50, 54)
    $fixture = $null
    try {
        $fixture = [Diagnostics.Process]::Start($startInfo)
        $pipe = $fixture.StandardInput.BaseStream
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()
        $pipe.Dispose()
        Test-Requirement ($fixture.WaitForExit(7000)) 'FAKE_STDIN_TIMEOUT'
        Test-Requirement ($fixture.ExitCode -eq 0) ($fixture.StandardError.ReadToEnd())
        $observed = $fixture.StandardOutput.ReadToEnd() | ConvertFrom-Json
        Test-Requirement ($observed.byteExact -and -not $observed.inputEncodingPreamble) 'FAKE_STDIN_NOT_BYTE_EXACT'
        Test-Requirement (-not $observed.argumentContainsFixture -and -not $observed.environmentContainsFixture) 'FAKE_STDIN_LEAKED_TO_PROCESS_METADATA'
        return $observed
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        Stop-Fixture $fixture
    }
}

Invoke-Check 'task-definition-offline' {
    $entry = Join-Path $candidate 'B-Tunnel.ps1'
    $rawXml = New-BTunnelTaskXml -UserSid $identity.User.Value -PowerShellPath $profile.powerShellPath -EntryPath $entry -WorkingDirectory $candidate
    [xml]$document = $rawXml
    $principal = $document.Task.Principals.Principal
    $settings = $document.Task.Settings
    $action = $document.Task.Actions.Exec
    Test-Requirement ($principal.UserId -ceq $identity.User.Value) 'TASK_WRONG_PRINCIPAL'
    Test-Requirement ($principal.LogonType -ceq 'InteractiveToken') 'TASK_WRONG_LOGON_TYPE'
    Test-Requirement ($principal.RunLevel -ceq 'LeastPrivilege') 'TASK_WRONG_RUN_LEVEL'
    Test-Requirement ($document.Task.Triggers.LogonTrigger.UserId -ceq $identity.User.Value) 'TASK_WRONG_TRIGGER_USER'
    Test-Requirement ($settings.Enabled -ceq 'false') 'INSTALL_TASK_NOT_INITIAL_DISABLED'
    Test-Requirement ($settings.Hidden -ceq 'true' -and $settings.ExecutionTimeLimit -ceq 'PT0S') 'TASK_WINDOW_OR_DURATION_MISMATCH'
    Test-Requirement ($settings.MultipleInstancesPolicy -ceq 'IgnoreNew') 'TASK_WRONG_INSTANCE_POLICY'
    Test-Requirement ($null -eq $settings.SelectSingleNode('*[local-name()="RestartOnFailure"]')) 'TASK_ADDS_ADDITIONAL_RETRY'
    Test-Requirement ($action.Command -ceq $profile.powerShellPath -and $action.WorkingDirectory -ceq $candidate) 'TASK_WRONG_ENTRY_DIRECTORY'
    Test-Requirement ($action.Arguments -ceq ('-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "{0}" Run' -f $entry)) 'TASK_WRONG_ARGUMENTS'
    $xmlPath = Join-Path $run 'task-definition.test.xml'
    [IO.File]::WriteAllText($xmlPath, $rawXml)
    [ordered]@{ xml = 'task-definition.test.xml'; profileAccountSidMatched = ($profile.ownerSid -ceq $identity.User.Value); taskRegistration = 'NOT_RUN' }
}

Invoke-Check 'task-action-cli-shape-with-synthetic-entry' {
    $entry = Join-Path $PSScriptRoot 'windows-child.ps1'
    [xml]$document = New-BTunnelTaskXml -UserSid $identity.User.Value -PowerShellPath $profile.powerShellPath -EntryPath $entry -WorkingDirectory $candidate
    $action = $document.Task.Actions.Exec
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $action.Command
    $info.Arguments = $action.Arguments
    $info.WorkingDirectory = $action.WorkingDirectory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $fixture = $null
    try {
        $fixture = [Diagnostics.Process]::Start($info)
        Test-Requirement ($fixture.WaitForExit(7000)) 'FAKE_TASK_ACTION_TIMEOUT'
        Test-Requirement ($fixture.ExitCode -eq 0) ($fixture.StandardError.ReadToEnd())
        $observed = $fixture.StandardOutput.ReadToEnd() | ConvertFrom-Json
        Test-Requirement ($observed.shell -eq $action.Command -and $observed.cwd -eq $action.WorkingDirectory -and $observed.action -ceq 'Run') 'FAKE_TASK_ACTION_BINDING_MISMATCH'
        [ordered]@{ executable = $action.Command; workingDirectory = $action.WorkingDirectory; arguments = $action.Arguments; action = $observed.action; taskRegistration = 'NOT_RUN' }
    } finally {
        Stop-Fixture $fixture
    }
}

Invoke-Check 'global-mutex-two-windows-processes' {
    $testId = [Guid]::NewGuid().ToString('N')
    $testProfile = [pscustomobject]@{ ownerSid = 'TEST-ONLY'; tunnelId = $testId }
    $mutex = Enter-BTunnelLock -Profile $testProfile -TimeoutMs 200
    Test-Requirement ($null -ne $mutex) 'TEST_MUTEX_FIRST_ACQUIRE_FAILED'
    try {
        Test-Requirement ((Invoke-TestLock $testId) -ceq 'BUSY') 'TEST_MUTEX_ALLOWED_CONCURRENT_ACQUIRE'
    } finally {
        Exit-BTunnelLock -Mutex $mutex
    }
    Test-Requirement ((Invoke-TestLock $testId) -ceq 'ACQUIRED') 'TEST_MUTEX_DID_NOT_RELEASE'
    [ordered]@{ exactProductionMutexFunctions = $true; contenderWhileLocked = 'BUSY'; contenderAfterRelease = 'ACQUIRED' }
}

Invoke-Check 'owned-job-kills-fake-process-tree' {
    Initialize-BTunnelJobType
    $job = [ExampleBridge.BTunnel.Candidate20261128.Job]::new()
    $fixture = $null
    $leaf = $null
    try {
        $leafNote = Join-Path $run 'job-fixture-child.pid'
        $fixture = Start-Fixture JobParent $leafNote
        $job.Attach($fixture)
        $fixture.StandardInput.WriteLine('GO')
        $fixture.StandardInput.Close()
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($leafNote) -and $clock.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 40 }
        Test-Requirement ([IO.File]::Exists($leafNote)) 'JOB_TEST_DESCENDANT_DID_NOT_START'
        $leafPid = [int][IO.File]::ReadAllText($leafNote)
        $leaf = [Diagnostics.Process]::GetProcessById($leafPid)
        Test-Requirement (-not $leaf.HasExited) 'JOB_TEST_DESCENDANT_EXITED_EARLY'
        $job.StopAndWait(5000)
        Test-Requirement ($fixture.WaitForExit(5000) -and $leaf.WaitForExit(5000)) 'JOB_TEST_OWNED_PROCESS_SURVIVED'
        [ordered]@{ fakeParentPid = $fixture.Id; fakeDescendantPid = $leaf.Id; exitedTogether = $true }
    } finally {
        $job.Dispose()
        Stop-Fixture $fixture
        Stop-Fixture $leaf
    }
}

$receipt = [ordered]@{
    classification = 'TEST_ONLY'
    runAtUtc = [DateTime]::UtcNow.ToString('o')
    machine = $env:COMPUTERNAME
    account = $identity.Name
    userSid = $identity.User.Value
    shellPath = $shellPath
    shellVersion = $PSVersionTable.PSVersion.ToString()
    realCredentialEnrolled = $false
    taskRegistered = $false
    acceptance = if (@($results | Where-Object { $_.status -eq 'FAIL' }).Count) { 'PARTIAL_SYNTHETIC' } else { 'PASS_SYNTHETIC' }
    results = $results
}
$receiptPath = Join-Path $run 'receipt.json'
[IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json -Depth 8) + "`n", [Text.UTF8Encoding]::new($false))
[ordered]@{ receipt = $receiptPath; acceptance = $receipt.acceptance } | ConvertTo-Json -Compress
if ($receipt.acceptance -ne 'PASS_SYNTHETIC') { exit 1 }
