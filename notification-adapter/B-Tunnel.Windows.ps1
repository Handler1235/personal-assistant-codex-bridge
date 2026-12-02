Set-StrictMode -Version Latest

$script:BTunnelVersion = 'b-tunnel-persistence-20261128-03'
$script:BTunnelTaskName = 'ExampleBridge B Tunnel Persistence 20261128-03'
$script:BTunnelCredentialFile = 'key.dpapi'
$script:BTunnelEntropy = [Text.Encoding]::ASCII.GetBytes('ExampleBridge.BTunnel.Persistence.20261128.03')

function Initialize-BTunnelDpapi {
    if (-not ('System.Security.Cryptography.ProtectedData' -as [type])) {
        Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
    }
}

function Protect-BTunnelCredential([byte[]] $Bytes) {
    Initialize-BTunnelDpapi
    return ,([Security.Cryptography.ProtectedData]::Protect(
        $Bytes, $script:BTunnelEntropy, [Security.Cryptography.DataProtectionScope]::CurrentUser
    ))
}

function Unprotect-BTunnelCredential([byte[]] $ProtectedBytes) {
    Initialize-BTunnelDpapi
    return ,([Security.Cryptography.ProtectedData]::Unprotect(
        $ProtectedBytes, $script:BTunnelEntropy, [Security.Cryptography.DataProtectionScope]::CurrentUser
    ))
}

function Get-BTunnelMaskedBytes {
    $entered = Read-Host 'Existing B Tunnel runtime key (masked)' -AsSecureString
    $address = [IntPtr]::Zero
    $bytes = $null
    $valid = $false
    try {
        if ($entered.Length -lt 1 -or $entered.Length -gt 8192) {
            throw 'UNSUPPORTED_KEY_LENGTH'
        }
        $address = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($entered)
        $bytes = [byte[]]::new($entered.Length)
        for ($offset = 0; $offset -lt $bytes.Length; $offset++) {
            $step = [Runtime.InteropServices.Marshal]::ReadInt16($address, $offset * 2)
            if ($step -lt 33 -or $step -gt 126) { throw 'KEY_MUST_BE_VISIBLE_ASCII' }
            $bytes[$offset] = [byte]$step
        }
        $valid = $true
        return ,$bytes
    } finally {
        if ($address -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($address)
        }
        $entered.Dispose()
        if (-not $valid -and $null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}

function Assert-BTunnelPrivateState([string] $StateDirectory, [string] $UserSid) {
    $folder = Get-Item -LiteralPath $StateDirectory -Force -ErrorAction Stop
    if (-not $folder.PSIsContainer -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'STATE_DIR_UNSAFE'
    }
    $acl = Get-Acl -LiteralPath $StateDirectory
    $type = [Security.Principal.SecurityIdentifier]
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($type).Value -ne $UserSid) {
        throw 'STATE_DIR_ACL_UNSAFE'
    }
    $expected = @($UserSid, 'S-1-5-18')
    $rules = @($acl.GetAccessRules($true, $true, $type))
    $expectedInheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($identity in $expected) {
        $matching = @($rules | Where-Object {
            $_.IdentityReference.Value -eq $identity -and
            $_.AccessControlType -eq 'Allow' -and
            $_.FileSystemRights -eq 'FullControl' -and
            $_.InheritanceFlags -eq $expectedInheritance -and
            $_.PropagationFlags -eq 'None' -and -not $_.IsInherited
        })
        if ($matching.Count -ne 1) { throw 'STATE_DIR_ACL_UNSAFE' }
    }
    if ($rules.Count -ne $expected.Count) { throw 'STATE_DIR_ACL_UNSAFE' }
}

function New-BTunnelPrivateState([string] $StateDirectory, [string] $UserSid) {
    if (-not (Test-Path -LiteralPath $StateDirectory)) {
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $security.SetOwner([Security.Principal.SecurityIdentifier]::new($UserSid))
        $security.SetAccessRuleProtection($true, $false)
        foreach ($identity in @($UserSid, 'S-1-5-18')) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($identity),
                [Security.AccessControl.FileSystemRights]::FullControl,
                [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
                [Security.AccessControl.PropagationFlags]::None,
                [Security.AccessControl.AccessControlType]::Allow
            )
            $security.AddAccessRule($rule)
        }
        # Apply the DACL at creation, before any credential can be written.
        [void][IO.FileSystemAclExtensions]::CreateDirectory($security, $StateDirectory)
    }
    Assert-BTunnelPrivateState -StateDirectory $StateDirectory -UserSid $UserSid
}

function Get-BTunnelStateFile([string] $StateDirectory, [string] $Name, [switch] $Required) {
    $path = Join-Path $StateDirectory $Name
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'STATE_FILE_UNSAFE'
        }
        return $path
    }
    if ($Required) { throw 'REQUIRED_STATE_FILE_MISSING' }
    return $null
}

function New-BTunnelCredential([string] $StateDirectory) {
    if (Get-BTunnelStateFile $StateDirectory $script:BTunnelCredentialFile) {
        throw 'CANDIDATE_CREDENTIAL_ALREADY_ENROLLED'
    }
    $file = Join-Path $StateDirectory $script:BTunnelCredentialFile
    $bytes = $null
    $protected = $null
    $check = $null
    $stream = $null
    $created = $false
    $verified = $false
    try {
        $bytes = Get-BTunnelMaskedBytes
        $protected = Protect-BTunnelCredential -Bytes $bytes
        $stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $created = $true
        $stream.Write($protected, 0, $protected.Length)
        $stream.Flush($true)
        $stream.Dispose()
        $stream = $null
        $check = Unprotect-BTunnelCredential -ProtectedBytes ([IO.File]::ReadAllBytes($file))
        if ($check.Length -ne $bytes.Length) { throw 'DPAPI_READBACK_MISMATCH' }
        for ($offset = 0; $offset -lt $bytes.Length; $offset++) {
            if ($check[$offset] -ne $bytes[$offset]) { throw 'DPAPI_READBACK_MISMATCH' }
        }
        $verified = $true
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
        foreach ($buffer in @($bytes, $protected, $check)) {
            if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        }
        if ($created -and -not $verified) { [IO.File]::Delete($file) }
    }
}

function Set-BTunnelUserPause([string] $StateDirectory) {
    if (-not (Get-BTunnelStateFile $StateDirectory 'paused')) {
        $stream = [IO.File]::Open(
            (Join-Path $StateDirectory 'paused'),
            [IO.FileMode]::OpenOrCreate,
            [IO.FileAccess]::Write,
            [IO.FileShare]::ReadWrite
        )
        $stream.Dispose()
    }
}

function Remove-BTunnelOwnedState([string] $StateDirectory, [switch] $RemoveCredential) {
    $names = @('authentication-paused', 'recovery-paused')
    if ($RemoveCredential) { $names += $script:BTunnelCredentialFile }
    foreach ($name in $names) {
        $path = Get-BTunnelStateFile $StateDirectory $name
        if ($path) { [IO.File]::Delete($path) }
    }
}

function New-BTunnelTaskXml(
    [string] $UserSid,
    [string] $PowerShellPath,
    [string] $EntryPath,
    [string] $WorkingDirectory
) {
    $sid = [Security.SecurityElement]::Escape($UserSid)
    $shell = [Security.SecurityElement]::Escape($PowerShellPath)
    $arguments = [Security.SecurityElement]::Escape((Get-BTunnelTaskArguments $EntryPath))
    $directory = [Security.SecurityElement]::Escape($WorkingDirectory)
    return @"
<Task version="1.3" xmlns="https://example.invalid">
  <RegistrationInfo><Description>$script:BTunnelVersion</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>$sid</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="BTunnelOwner"><UserId>$sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>false</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="BTunnelOwner">
    <Exec><Command>$shell</Command><Arguments>$arguments</Arguments><WorkingDirectory>$directory</WorkingDirectory></Exec>
  </Actions>
</Task>
"@
}

function Get-BTunnelTaskArguments([string] $EntryPath) {
    return ('-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "{0}" Run' -f $EntryPath)
}

function Connect-BTunnelScheduler {
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    return $scheduler
}

function Get-BTunnelScheduler {
    return (Connect-BTunnelScheduler).GetFolder('\')
}

function Get-BTunnelHResult($Failure) {
    $exception = $Failure.Exception
    while ($null -ne $exception.InnerException) { $exception = $exception.InnerException }
    return ('0x{0:X8}' -f $exception.HResult)
}

function Get-BTunnelTask($Folder) {
    try {
        return $Folder.GetTask($script:BTunnelTaskName)
    } catch {
        if ((Get-BTunnelHResult $_) -eq '0x80070002') { return $null }
        throw
    }
}

function Resolve-BTunnelSid([string] $UserId) {
    if ($UserId -match '^S-1-') { return $UserId }
    if ([string]::IsNullOrWhiteSpace($UserId)) { return $null }
    return ([Security.Principal.NTAccount]::new($UserId)).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Assert-BTunnelTaskDefinition($Definition, $Profile, [string] $EntryPath, [string] $WorkingDirectory) {
    if ($definition.Actions.Count -ne 1 -or $definition.Triggers.Count -ne 1) {
        throw 'TASK_NAME_COLLISION_OR_IDENTITY_MISMATCH'
    }
    $action = $definition.Actions.Item(1)
    $trigger = $definition.Triggers.Item(1)
    $principal = $definition.Principal
    $settings = $definition.Settings
    $arguments = Get-BTunnelTaskArguments $EntryPath
    if (
        $definition.RegistrationInfo.Description -cne $script:BTunnelVersion -or
        $action.Type -ne 0 -or
        $action.Path -ne $Profile.powerShellPath -or
        $action.Arguments -cne $arguments -or
        $action.WorkingDirectory -ne $WorkingDirectory -or
        (Resolve-BTunnelSid $principal.UserId) -ne $Profile.ownerSid -or
        $principal.LogonType -ne 3 -or
        $principal.RunLevel -ne 0 -or
        $trigger.Type -ne 9 -or -not $trigger.Enabled -or
        (Resolve-BTunnelSid $trigger.UserId) -ne $Profile.ownerSid -or
        $settings.MultipleInstances -ne 2 -or $settings.ExecutionTimeLimit -ne 'PT0S' -or -not $settings.Hidden
    ) {
        throw 'TASK_NAME_COLLISION_OR_IDENTITY_MISMATCH'
    }
}

function Assert-BTunnelOwnedTask($Task, $Profile, [string] $EntryPath, [string] $WorkingDirectory) {
    Assert-BTunnelTaskDefinition $Task.Definition $Profile $EntryPath $WorkingDirectory
}

function Enter-BTunnelLock($Profile, [int] $TimeoutMs, [switch] $Management) {
    $name = 'Global\ExampleBridge.BTunnel.Persistence.{0}.{1}' -f $Profile.ownerSid, $Profile.tunnelId
    if ($Management) { $name += '.Management' }
    $mutex = [Threading.Mutex]::new($false, $name)
    try {
        if ($mutex.WaitOne($TimeoutMs)) { return $mutex }
    } catch [Threading.AbandonedMutexException] {
        return $mutex
    } catch {
        $mutex.Dispose()
        throw
    }
    $mutex.Dispose()
    return $null
}

function Exit-BTunnelLock($Mutex) {
    if ($null -ne $Mutex) {
        $Mutex.ReleaseMutex()
        $Mutex.Dispose()
    }
}

function Initialize-BTunnelJobType {
    if ('ExampleBridge.BTunnel.Candidate20261128.Job' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ExampleBridge.BTunnel.Candidate20261128 {
    public sealed class Job : IDisposable {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits {
            public long ProcessTime, JobTime;
            public uint Flags;
            public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters {
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits {
            public BasicLimits Basic;
            public IoCounters Io;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Accounting {
            public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
            public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedLimits info, uint length);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(IntPtr job, int kind, out Accounting info, uint length, IntPtr returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr job, uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        private IntPtr handle;

        public Job() {
            handle = CreateJobObject(IntPtr.Zero, null);
            if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            var limits = new ExtendedLimits();
            limits.Basic.Flags = 0x00002000;
            if (!SetInformationJobObject(handle, 9, ref limits, (uint)Marshal.SizeOf(limits))) {
                int error = Marshal.GetLastWin32Error();
                Dispose();
                throw new Win32Exception(error);
            }
        }

        public void Attach(Process process) {
            if (!AssignProcessToJobObject(handle, process.Handle))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        public void StopAndWait(int timeoutMs) {
            if (!TerminateJobObject(handle, 1))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var elapsed = Stopwatch.StartNew();
            while (true) {
                Accounting result;
                if (!QueryInformationJobObject(handle, 1, out result, (uint)Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (result.ActiveProcesses == 0) return;
                if (elapsed.ElapsedMilliseconds >= timeoutMs) throw new TimeoutException("JOB_EXIT_UNCONFIRMED");
                System.Threading.Thread.Sleep(50);
            }
        }

        public void Dispose() {
            if (handle == IntPtr.Zero) return;
            CloseHandle(handle);
            handle = IntPtr.Zero;
        }
    }
}
'@
}
