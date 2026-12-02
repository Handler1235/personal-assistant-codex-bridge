[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Preflight','Enroll','Install','Status','Pause','Resume','Rollback','Run')]
    [string] $Action,
    [switch] $Synthetic,
    [switch] $Start,
    [switch] $ResetPause,
    [switch] $RemoveCredential
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'B-Tunnel.Windows.ps1')
. (Join-Path $PSScriptRoot 'B-Tunnel.Ownership.ps1')

function Read-BTunnelProfile {
    $path = Join-Path $PSScriptRoot 'profile.json'
    $config = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if (
        $config.ownerSid -notmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$' -or
        $config.computerName -notmatch '^[A-Z0-9-]+$' -or
        $config.tunnelId -notmatch '^tunnel_[a-f0-9]{32}$' -or
        $config.powerShellVersion -notmatch '^7\.[0-9]+\.[0-9]+$'
    ) {
        throw 'PROFILE_IDENTITY_INVALID'
    }
    return $config
}

function Assert-BTunnelBinary([string] $Path, [string] $Sha256) {
    if ($Sha256 -notmatch '^[0-9a-f]{64}$' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Sha256) {
        throw 'DEPENDENCY_HASH_MISMATCH'
    }
}

function Test-BTunnelPackage($Profile) {
    $manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'SHA256SUMS.json') -Raw | ConvertFrom-Json
    $files = $manifest.files.PSObject.Properties
    if ($manifest.version -cne $script:BTunnelVersion) { throw 'PACKAGE_VERSION_MISMATCH' }
    foreach ($required in @('B-Tunnel.ps1', 'B-Tunnel.Windows.ps1', 'B-Tunnel.Ownership.ps1', 'profile.json', 'run.mjs', 'supervisor.mjs',
        'native-start-gate.mjs', 'runtime/native-start-gate.node',
        'readonly.mjs', 'runtime/openssl.cnf', 'runtime/tunnel-client.yaml', $Profile.clientPath)) {
        if ($null -eq $files[$required]) { throw 'PACKAGE_MANIFEST_ENTRY_MISSING' }
    }
    foreach ($file in $files) {
        if ($file.Name -notmatch '^[A-Za-z0-9._/-]+$' -or $file.Name.StartsWith('/') -or $file.Name.Split('/') -contains '..') {
            throw 'PACKAGE_MANIFEST_PATH_INVALID'
        }
        Assert-BTunnelBinary -Path (Join-Path $PSScriptRoot $file.Name) -Sha256 $file.Value
    }
    Assert-BTunnelBinary -Path $Profile.powerShellPath -Sha256 $Profile.powerShellSha256
    Assert-BTunnelBinary -Path $Profile.nodePath -Sha256 $Profile.nodeSha256
    Assert-BTunnelBinary -Path (Join-Path $PSScriptRoot $Profile.clientPath) -Sha256 $Profile.clientSha256
    Assert-BTunnelBinary -Path $Profile.openSslPath -Sha256 $Profile.openSslSha256
    foreach ($dependency in $Profile.openSslDependencies) {
        Assert-BTunnelBinary -Path $dependency.path -Sha256 $dependency.sha256
    }
}

function Write-BTunnelReceipt([System.Collections.IDictionary] $Receipt) {
    $Receipt | ConvertTo-Json -Depth 5
}

function Invoke-BTunnelSyntheticPreflight($Profile, [string] $EntryPath, [string] $WorkingDirectory, [string] $CallerDirectory) {
    $receipt = [ordered]@{
        status = 'PASS_SYNTHETIC_PREFLIGHT'
        version = $script:BTunnelVersion
        ownerSid = $Profile.ownerSid
        shell = $Profile.powerShellPath
        shellVersion = $PSVersionTable.PSVersion.ToString()
        executionPolicy = [string](Get-ExecutionPolicy)
        languageMode = [string]$ExecutionContext.SessionState.LanguageMode
        entry = $EntryPath
        workingDirectory = $WorkingDirectory
        callerDirectory = $CallerDirectory
        dependencies = 'HASHES_VERIFIED'
        cim = 'NOT_CHECKED'
        scheduler = 'NOT_CHECKED'
        firstError = $null
        classification = 'TEST_ONLY'
    }
    try {
        $name = 'BTunnelProbe-' + [Guid]::NewGuid().ToString('N') + '.exe'
        $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$name'" -Property ProcessId -ErrorAction Stop)
        if ($processes.Count -ne 0) { throw 'UNEXPECTED_SYNTHETIC_CIM_MATCH' }
        $receipt.cim = 'PASS_SYNTHETIC_NO_MATCH'
    } catch {
        $receipt.cim = 'FAILED'
        $receipt.firstError = @{ stage = 'SYNTHETIC_CIM'; hresult = Get-BTunnelHResult $_; errorId = $_.FullyQualifiedErrorId }
    }
    $schedulerStage = 'SYNTHETIC_SCHEDULER_CONNECT'
    try {
        $scheduler = Connect-BTunnelScheduler
        $schedulerStage = 'SYNTHETIC_SCHEDULER_DEFINITION'
        $definition = $scheduler.NewTask(0)
        $definition.XmlText = New-BTunnelTaskXml $Profile.ownerSid $Profile.powerShellPath $EntryPath $WorkingDirectory
        Assert-BTunnelTaskDefinition $definition $Profile $EntryPath $WorkingDirectory
        if ($definition.Settings.Enabled) { throw 'EXPECTED_DISABLED_TASK' }
        $receipt.scheduler = 'PASS_UNREGISTERED_TASK_DEFINITION'
    } catch {
        $receipt.scheduler = 'FAILED'
        $failure = @{ stage = $schedulerStage; hresult = Get-BTunnelHResult $_; errorId = $_.FullyQualifiedErrorId }
        $receipt.schedulerError = $failure
        if (-not $receipt.firstError) { $receipt.firstError = $failure }
    }
    if ($receipt.firstError) { $receipt.status = 'PARTIAL_SYNTHETIC_PREFLIGHT' }
    return $receipt
}

function Write-BTunnelLauncherStatus([string] $Status, [string] $Stage, [string] $Code) {
    $payload = [ordered]@{
        utc = [DateTimeOffset]::UtcNow.ToString('o')
        status = $Status
        stage = $Stage
        code = $Code
    }
    try {
        $path = Get-BTunnelStateFile $stateDirectory 'launcher.json'
        if (-not $path) { $path = Join-Path $stateDirectory 'launcher.json' }
        [IO.File]::WriteAllText($path, ($payload | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
    } catch {
        # Preserve the launcher exit status even if candidate diagnostics cannot be written.
    }
}

function Get-BTunnelPauseMarkers {
    $markers = @('paused', 'authentication-paused', 'recovery-paused', 'native-start-intent.json')
    foreach ($name in $markers) {
        if (Get-BTunnelStateFile $stateDirectory $name) { $name }
    }
}

function Wait-BTunnelLease([int] $TimeoutMs) {
    $lease = Enter-BTunnelLock -Profile $profile -TimeoutMs $TimeoutMs
    if ($null -eq $lease) { throw 'CANDIDATE_TRANSITION_BUSY' }
    return $lease
}

function Stop-BTunnelCandidate($Task) {
    if (Test-Path -LiteralPath $stateDirectory) {
        Assert-BTunnelPrivateState $stateDirectory $profile.ownerSid
        Set-BTunnelUserPause $stateDirectory
    }
    if ($null -ne $Task) {
        $Task.Enabled = $false
    }
    $lease = Enter-BTunnelLock -Profile $profile -TimeoutMs 20000
    if ($null -eq $lease -and $null -ne $Task) {
        $Task.Stop(0)
        $lease = Enter-BTunnelLock -Profile $profile -TimeoutMs 10000
    }
    if ($null -eq $lease) { throw 'CANDIDATE_STOP_UNCONFIRMED' }
    return $lease
}

function Start-BTunnelSupervisor {
    $lease = Enter-BTunnelLock -Profile $profile -TimeoutMs 10000
    if ($null -eq $lease) { return 0 }
    $job = $null
    $process = $null
    $plaintext = $null
    $bound = $false
    $exitCode = 1
    $stage = 'STATE'
    $statusWritable = $false
    try {
        Assert-BTunnelPrivateState $stateDirectory $profile.ownerSid
        $statusWritable = $true
        if (@(Get-BTunnelPauseMarkers).Count -gt 0) {
            Write-BTunnelLauncherStatus 'PAUSED' $stage 'PAUSE_LATCH_PRESENT'
            return 0
        }

        $stage = 'VERIFY_PACKAGE'
        Test-BTunnelPackage $profile
        $stage = 'LEGACY_PROCESS_CHECK'
        if (@(Get-BTunnelLegacyProcesses $profile).Count -gt 0) {
            Write-BTunnelLauncherStatus 'PAUSED' $stage 'SAME_ID_OR_LEGACY_PROCESS_PRESENT'
            return 1
        }
        $stage = 'CREDENTIAL_CHECK'
        $file = Get-BTunnelStateFile $stateDirectory $script:BTunnelCredentialFile -Required
        $stage = 'JOB_BIND'
        Initialize-BTunnelJobType
        $job = [ExampleBridge.BTunnel.Candidate20261128.Job]::new()
        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $profile.nodePath
        $startInfo.Arguments = '"{0}" --state-dir "{1}"' -f (Join-Path $PSScriptRoot 'run.mjs'), $stateDirectory
        $startInfo.WorkingDirectory = $PSScriptRoot
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.EnvironmentVariables.Clear()
        foreach ($name in @('SystemRoot','WINDIR','USERNAME','USERDOMAIN','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP','COMPUTERNAME')) {
            $value = [Environment]::GetEnvironmentVariable($name, 'Process')
            if (-not [string]::IsNullOrEmpty($value)) { $startInfo.EnvironmentVariables[$name] = $value }
        }
        $process = [Diagnostics.Process]::Start($startInfo)
        $job.Attach($process)
        $bound = $true
        $process.BeginOutputReadLine()
        $process.BeginErrorReadLine()

        $stage = 'CREDENTIAL_PIPE'
        $plaintext = Unprotect-BTunnelCredential -ProtectedBytes ([IO.File]::ReadAllBytes($file))
        $pipe = $process.StandardInput.BaseStream
        $pipe.Write($plaintext, 0, $plaintext.Length)
        $pipe.Flush()
        $pipe.Dispose()
        [Array]::Clear($plaintext, 0, $plaintext.Length)
        $plaintext = $null
        $stage = 'SUPERVISOR'
        Write-BTunnelLauncherStatus 'RUNNING' $stage 'STARTED'
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        Write-BTunnelLauncherStatus 'EXITED' $stage ([string]$exitCode)
    } catch {
        $code = Get-BTunnelHResult $_
        if ($statusWritable) { Write-BTunnelLauncherStatus 'FAILED' $stage $code }
        [Console]::Error.WriteLine("B Tunnel launcher stopped at $stage ($code).")
    } finally {
        try {
            if ($null -ne $plaintext) { [Array]::Clear($plaintext, 0, $plaintext.Length) }
            if ($null -ne $process -and -not $bound -and -not $process.HasExited) {
                $process.Kill()
                [void]$process.WaitForExit(5000)
            }
            if ($bound) { $job.StopAndWait(5000) }
        } catch {
            $exitCode = 1
            if ($statusWritable) { Write-BTunnelLauncherStatus 'FAILED' 'JOB_CLEANUP' (Get-BTunnelHResult $_) }
        } finally {
            if ($null -ne $job) { $job.Dispose() }
            if ($null -ne $process) { $process.Dispose() }
            Exit-BTunnelLock $lease
        }
    }
    return $exitCode
}

$stage = 'OPTIONS'
$adminLease = $null
$managementLease = $null
try {
    if ($Synthetic -and $Action -ne 'Preflight') { throw 'SYNTHETIC_REQUIRES_PREFLIGHT' }
    if (($Start -or $ResetPause) -and $Action -ne 'Resume') { throw 'START_AND_RESET_REQUIRE_RESUME' }
    if ($RemoveCredential -and $Action -ne 'Rollback') { throw 'REMOVE_CREDENTIAL_REQUIRES_ROLLBACK' }
    $stage = 'HOST_IDENTITY'
    $profile = Read-BTunnelProfile
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if ($env:COMPUTERNAME -ne $profile.computerName -or $owner -ne $profile.ownerSid) {
        throw 'HOST_OR_OWNER_MISMATCH'
    }
    if ($shell -ne $profile.powerShellPath -or $PSVersionTable.PSEdition -ne 'Core' -or
        $PSVersionTable.PSVersion.ToString() -cne $profile.powerShellVersion) {
        throw 'USE_PINNED_POWERSHELL_7'
    }
    $callerDirectory = (Get-Location).ProviderPath
    if ($Action -in @('Run', 'Preflight') -and $callerDirectory -ne $PSScriptRoot) {
        throw 'ENTRY_WORKING_DIRECTORY_MISMATCH'
    }
    $stateDirectory = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ExampleBridge-BTunnel-20261128-03'

    if ($Action -eq 'Run') {
        exit (Start-BTunnelSupervisor)
    }

    if ($Action -in @('Preflight', 'Enroll', 'Install', 'Resume')) {
        $stage = 'VERIFY_PACKAGE'
        Test-BTunnelPackage $profile
    }

    if ($Action -in @('Enroll', 'Install', 'Pause', 'Resume', 'Rollback')) {
        $stage = 'MANAGEMENT_LOCK'
        $managementLease = Enter-BTunnelLock -Profile $profile -TimeoutMs 1000 -Management
        if ($null -eq $managementLease) { throw 'CANDIDATE_TRANSITION_BUSY' }
    }

    if ($Action -eq 'Enroll') {
        $stage = 'DPAPI_ENROLL'
        $adminLease = Wait-BTunnelLease 1000
        New-BTunnelPrivateState $stateDirectory $profile.ownerSid
        New-BTunnelCredential $stateDirectory
        Write-BTunnelReceipt ([ordered]@{ status = 'DPAPI_ENROLLED_AND_READ_BACK'; scope = 'CurrentUser'; stateDirectory = $stateDirectory })
        exit 0
    }

    if ($Action -eq 'Preflight') {
        if ($Synthetic) {
            $stage = 'SYNTHETIC_PREFLIGHT'
            $syntheticReceipt = Invoke-BTunnelSyntheticPreflight $profile $PSCommandPath $PSScriptRoot $callerDirectory
            Write-BTunnelReceipt $syntheticReceipt
            if ($syntheticReceipt.status -eq 'PASS_SYNTHETIC_PREFLIGHT') { exit 0 }
            exit 1
        }
        $receipt = [ordered]@{
            status = 'PASS_READ_ONLY_PREFLIGHT'
            version = $script:BTunnelVersion
            ownerSid = $owner
            shell = $shell
            shellVersion = $PSVersionTable.PSVersion.ToString()
            executionPolicy = [string](Get-ExecutionPolicy)
            entry = $PSCommandPath
            workingDirectory = $PSScriptRoot
            callerDirectory = $callerDirectory
            stateDirectory = $stateDirectory
            firstError = $null
            sameIdOrLegacyProcessIds = @()
            tunnelOwnership = @()
            scheduler = 'NOT_CHECKED'
        }
        try {
            $receipt.tunnelOwnership = @(Get-BTunnelLegacyInventory $profile)
            $receipt.sameIdOrLegacyProcessIds = @($receipt.tunnelOwnership |
                Where-Object classification -ne 'VERIFIED_OTHER_TUNNEL' | ForEach-Object { $_.pid })
        } catch {
            $receipt.status = 'PARTIAL_READ_ONLY_PREFLIGHT'
            $reason = $_.Exception.Message
            if ($reason -notmatch '^[A-Z][A-Z0-9_]+$') { $reason = 'NATIVE_OPERATION_FAILED' }
            $receipt.firstError = @{ stage = 'LEGACY_PROCESS_CHECK'; reason = $reason; hresult = Get-BTunnelHResult $_ }
        }
        try {
            $folder = Get-BTunnelScheduler
            $existing = Get-BTunnelTask $folder
            if ($existing) {
                Assert-BTunnelOwnedTask $existing $profile $PSCommandPath $PSScriptRoot
                $receipt.scheduler = 'EXACT_CANDIDATE_TASK_EXISTS'
            } else {
                $receipt.scheduler = 'EXACT_CANDIDATE_TASK_ABSENT'
            }
        } catch {
            $receipt.status = 'PARTIAL_READ_ONLY_PREFLIGHT'
            $receipt.scheduler = 'SCHEDULER_READ_FAILED'
            if (-not $receipt.firstError) {
                $receipt.firstError = @{ stage = 'SCHEDULER_READ'; hresult = Get-BTunnelHResult $_ }
            }
        }
        if ($receipt.status -eq 'PASS_READ_ONLY_PREFLIGHT' -and $receipt.sameIdOrLegacyProcessIds.Count -gt 0) {
            $receipt.status = 'HANDOFF_WAITING_FOR_LEGACY_EXIT'
        }
        Write-BTunnelReceipt $receipt
        if ($receipt.status -eq 'PASS_READ_ONLY_PREFLIGHT') { exit 0 }
        exit 1
    }

    $stage = 'SCHEDULER_READ'
    $folder = Get-BTunnelScheduler
    $registered = Get-BTunnelTask $folder
    if ($registered) { Assert-BTunnelOwnedTask $registered $profile $PSCommandPath $PSScriptRoot }
    $stateExists = Test-Path -LiteralPath $stateDirectory
    if ($stateExists) { Assert-BTunnelPrivateState $stateDirectory $profile.ownerSid }

    switch ($Action) {
        'Install' {
            $stage = 'INSTALL'
            if ($registered) {
                Write-BTunnelReceipt ([ordered]@{ status = 'ALREADY_INSTALLED'; task = $script:BTunnelTaskName; enabled = $registered.Enabled })
                break
            }
            $adminLease = Wait-BTunnelLease 1000
            if (@(Get-BTunnelLegacyProcesses $profile).Count -gt 0) { throw 'SAME_ID_OR_LEGACY_PROCESS_PRESENT' }
            [void](Get-BTunnelStateFile $stateDirectory $script:BTunnelCredentialFile -Required)
            Set-BTunnelUserPause $stateDirectory
            $xml = New-BTunnelTaskXml $profile.ownerSid $profile.powerShellPath $PSCommandPath $PSScriptRoot
            # TASK_CREATE and TASK_LOGON_INTERACTIVE_TOKEN. Never update or replace a task.
            $stage = 'INSTALL_REGISTER'
            [void]$folder.RegisterTask($script:BTunnelTaskName, $xml, 2, $profile.ownerSid, $null, 3, $null)
            $stage = 'INSTALL_READBACK'
            $registered = Get-BTunnelTask $folder
            Assert-BTunnelOwnedTask $registered $profile $PSCommandPath $PSScriptRoot
            if ($registered.Enabled) { throw 'EXPECTED_DISABLED_TASK' }
            Write-BTunnelReceipt ([ordered]@{ status = 'INSTALLED_DISABLED'; task = $script:BTunnelTaskName })
        }
        'Status' {
            $stage = 'STATUS'
            $receipt = [ordered]@{
                status = 'STATUS'
                task = $script:BTunnelTaskName
                registered = ($null -ne $registered)
                enabled = $null
                schedulerState = $null
                schedulerLastResult = $null
                enrolled = [bool](Get-BTunnelStateFile $stateDirectory $script:BTunnelCredentialFile)
                pauseMarkers = @(Get-BTunnelPauseMarkers)
                sameIdOrLegacyProcessIds = @(Get-BTunnelLegacyProcesses $profile)
                stateDirectory = $stateDirectory
            }
            if ($registered) {
                $receipt.enabled = $registered.Enabled
                $receipt.schedulerState = $registered.State
                $receipt.schedulerLastResult = $registered.LastTaskResult
            }
            Write-BTunnelReceipt $receipt
        }
        'Pause' {
            $stage = 'PAUSE'
            $adminLease = Stop-BTunnelCandidate $registered
            if ($registered -and ($registered.Enabled -or $registered.GetInstances(0).Count -ne 0)) {
                throw 'CANDIDATE_STOP_UNCONFIRMED'
            }
            try {
                $remaining = @(Get-BTunnelLegacyProcesses $profile)
            } catch {
                Write-BTunnelReceipt ([ordered]@{ status = 'PAUSED'; readyForSerializedLegacyHandoff = $false;
                    legacyVerification = 'UNKNOWN'; hresult = Get-BTunnelHResult $_ })
                exit 1
            }
            $ready = $remaining.Count -eq 0
            Write-BTunnelReceipt ([ordered]@{ status = 'PAUSED'; readyForSerializedLegacyHandoff = $ready; sameIdOrLegacyProcessIds = $remaining })
            if (-not $ready) { exit 1 }
        }
        'Resume' {
            $stage = 'RESUME'
            if (-not $registered) { throw 'INSTALL_REQUIRED' }
            $adminLease = Wait-BTunnelLease 1000
            [void](Get-BTunnelStateFile $stateDirectory $script:BTunnelCredentialFile -Required)
            if (@(Get-BTunnelLegacyProcesses $profile).Count -gt 0) { throw 'SAME_ID_OR_LEGACY_PROCESS_PRESENT' }
            $latches = @(Get-BTunnelPauseMarkers | Where-Object { $_ -ne 'paused' })
            if ($latches.Count -gt 0 -and -not $ResetPause) { throw 'OPERATOR_RESET_REQUIRED' }
            try {
                if ($ResetPause) { Remove-BTunnelOwnedState $stateDirectory }
                $manual = Get-BTunnelStateFile $stateDirectory 'paused'
                if ($manual) { [IO.File]::Delete($manual) }
                $registered.Enabled = $true
                if (-not $registered.Enabled) { throw 'TASK_ENABLE_UNCONFIRMED' }
                if ($Start) { [void]$registered.Run($null) }
            } catch {
                Set-BTunnelUserPause $stateDirectory
                $registered.Enabled = $false
                throw
            }
            $status = 'ENABLED_NEXT_LOGON'
            if ($Start) { $status = 'START_REQUESTED' }
            Write-BTunnelReceipt ([ordered]@{ status = $status; task = $script:BTunnelTaskName })
        }
        'Rollback' {
            $stage = 'ROLLBACK'
            $adminLease = Stop-BTunnelCandidate $registered
            if ($registered) {
                if ($registered.Enabled -or $registered.GetInstances(0).Count -ne 0) { throw 'CANDIDATE_STOP_UNCONFIRMED' }
                $stage = 'ROLLBACK_DELETE_TASK'
                $folder.DeleteTask($script:BTunnelTaskName, 0)
                $stage = 'ROLLBACK_READBACK_TASK'
                if (Get-BTunnelTask $folder) { throw 'CANDIDATE_TASK_REMOVAL_UNCONFIRMED' }
            }
            $stage = 'ROLLBACK_CANDIDATE_STATE'
            if ($stateExists) {
                Remove-BTunnelOwnedState -StateDirectory $stateDirectory -RemoveCredential:$RemoveCredential
            }
            $receipt = [ordered]@{
                status = 'ROLLED_BACK'
                task = $script:BTunnelTaskName
                candidateCredentialPresent = [bool](Get-BTunnelStateFile $stateDirectory $script:BTunnelCredentialFile)
                sameIdOrLegacyProcessIds = $null
                legacyVerification = 'UNKNOWN'
                hresult = $null
            }
            try {
                $receipt.sameIdOrLegacyProcessIds = @(Get-BTunnelLegacyProcesses $profile)
                $receipt.legacyVerification = 'OBSERVED'
            } catch {
                $receipt.hresult = Get-BTunnelHResult $_
            }
            Write-BTunnelReceipt $receipt
        }
    }
} catch {
    $reason = $_.Exception.Message
    if ($reason -notmatch '^[A-Z][A-Z0-9_]+$') { $reason = 'NATIVE_OPERATION_FAILED' }
    Write-BTunnelReceipt ([ordered]@{ status = 'FAILED'; stage = $stage; reason = $reason; hresult = Get-BTunnelHResult $_ })
    exit 1
} finally {
    Exit-BTunnelLock $adminLease
    Exit-BTunnelLock $managementLease
}
