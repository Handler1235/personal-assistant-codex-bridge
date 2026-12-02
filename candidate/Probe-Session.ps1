param([Parameter(Mandatory=$true)][ValidateRange(1,2147483647)][int]$TargetPid)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'FIXED_WINDOWS_POWERSHELL_51_REQUIRED'}
# R123_FIXED_BUILTIN_DEPENDENCIES_BEGIN
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Security','Microsoft.PowerShell.Security.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','CimCmdlets','CimCmdlets.psd1')) -ErrorAction Stop
# R123_FIXED_BUILTIN_DEPENDENCIES_END
if((Get-ExecutionPolicy) -ne 'RemoteSigned' -or (Get-ExecutionPolicy -Scope Process) -ne 'RemoteSigned'){throw 'FIXED_PROCESS_REMOTESIGNED_REQUIRED'}
if([Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -ne 'RemoteSigned'){throw 'FIXED_HELPER_POLICY_ENV_REQUIRED'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try { $target=[Diagnostics.Process]::GetProcessById($TargetPid) }
catch [ArgumentException] { [pscustomobject]@{found=$false;query_state='NOT_FOUND';pid=$TargetPid}|ConvertTo-Json -Compress;exit 0 }
catch { [pscustomobject]@{found=$null;query_state='UNKNOWN';pid=$TargetPid}|ConvertTo-Json -Compress;exit 0 }
$ownerSid=$null
try { $entry=Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$TargetPid"; $owner=Invoke-CimMethod -InputObject $entry -MethodName GetOwnerSid; if($owner.ReturnValue -eq 0){$ownerSid=$owner.Sid} } catch {}
$start=$target.StartTime.ToUniversalTime()
[pscustomobject]@{builtin_modules=@(Get-Module -Name Microsoft.PowerShell.Security,Microsoft.PowerShell.Utility,CimCmdlets | ForEach-Object { @{name=$_.Name;version=$_.Version.ToString();module_base=$_.ModuleBase;path=$_.Path} });powershell_version=$PSVersionTable.PSVersion.ToString();powershell_edition=$PSVersionTable.PSEdition;execution_policy=(Get-ExecutionPolicy).ToString();process_policy=(Get-ExecutionPolicy -Scope Process).ToString();found=$true;query_state='OBSERVED';pid=$TargetPid;computer_name=$env:COMPUTERNAME;user_name=$identity.Name;current_user_sid=$identity.User.Value;target_owner_sid=$ownerSid;session_id=$target.SessionId;probe_session_id=([Diagnostics.Process]::GetCurrentProcess()).SessionId;started_at=$start.ToString('o');started_ticks=$start.Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)}|ConvertTo-Json -Compress
