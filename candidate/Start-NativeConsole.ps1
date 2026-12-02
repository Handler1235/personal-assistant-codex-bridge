param([ValidateSet('backend','tui')][string]$Kind,[ValidatePattern('^[A-Za-z0-9_-]{1,128}$')][string]$InstanceId,[ValidatePattern('^[A-Za-z0-9_-]{1,128}$')][string]$RequestId,[Parameter(Mandatory=$true)][ValidatePattern('^g-[0-9a-f-]{36}$')][string]$GenerationId)
$stage='PREFLIGHT'
$p=$null
try {
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'FIXED_WINDOWS_POWERSHELL_51_REQUIRED'}
# R123_FIXED_BUILTIN_DEPENDENCIES_BEGIN
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Security','Microsoft.PowerShell.Security.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Management','Microsoft.PowerShell.Management.psd1')) -ErrorAction Stop
# R123_FIXED_BUILTIN_DEPENDENCIES_END
if((Get-ExecutionPolicy) -ne 'RemoteSigned' -or (Get-ExecutionPolicy -Scope Process) -ne 'RemoteSigned'){throw 'FIXED_PROCESS_REMOTESIGNED_REQUIRED'}
if([Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -ne 'RemoteSigned'){throw 'FIXED_HELPER_POLICY_ENV_REQUIRED'}

# R131 generation v2. This fixed entry refuses execution from a staging copy.
$root='C:\BridgeExample\project\candidate'
if([IO.Path]::GetFullPath($PSScriptRoot) -ne $root){throw 'FIXED_INSTALLED_ROOT_REQUIRED'}
if($GenerationId -notmatch '^g-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'){throw 'GENERATION_SCHEMA_REQUIRED'}
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
public static class GenerationFileIdentity {
 [StructLayout(LayoutKind.Sequential)] public struct Info {public uint attr; public System.Runtime.InteropServices.ComTypes.FILETIME c,a,w; public uint vol,hi,lo,links,ih,il;}
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern SafeFileHandle OpenProcess(uint access,bool inherit,uint pid);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool GetProcessTimes(SafeFileHandle h,out long created,out long exited,out long kernel,out long user);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(SafeFileHandle h,uint flags,System.Text.StringBuilder path,ref uint length);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool ProcessIdToSessionId(uint pid,out uint session);
 public static bool WriterMatches(uint pid,long ticks,uint session,string image){
  using(var h=OpenProcess(0x1000,false,pid)){
   if(h.IsInvalid)return false;
   long created,exited,kernel,user;uint actual,length=512;var path=new System.Text.StringBuilder((int)length);
   return GetProcessTimes(h,out created,out exited,out kernel,out user) && exited==0 &&
    DateTime.FromFileTimeUtc(created).Ticks==ticks && ProcessIdToSessionId(pid,out actual) && actual==session &&
    QueryFullProcessImageNameW(h,0,path,ref length) && String.Equals(path.ToString(),image,StringComparison.OrdinalIgnoreCase);
  }
 }
}
'@
function Assert-GenerationPath([string]$Path){
 $full=[IO.Path]::GetFullPath($Path)
 if($full -ne $root -and -not $full.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'GENERATION_PATH_OUTSIDE_FIXED_ROOT'}
 $walk=$full
 while($walk){if(([IO.File]::GetAttributes($walk) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'GENERATION_PATH_REDIRECT'};$next=[IO.Path]::GetDirectoryName($walk);if($next -eq $walk){break};$walk=$next}
}
function Read-GenerationJson([string]$Path){
 Assert-GenerationPath $Path
 $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $info=New-Object GenerationFileIdentity+Info
  if(-not [GenerationFileIdentity]::GetFileInformationByHandle($stream.SafeFileHandle,[ref]$info) -or $info.links -ne 1 -or $stream.Length -gt 1048576){throw 'GENERATION_FILE_IDENTITY_OR_LIMIT'}
  $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true))
  try{return ($reader.ReadToEnd()|ConvertFrom-Json)}finally{$reader.Dispose()}
 }finally{$stream.Dispose()}
}

# Exact common JS boundary; no PowerShell conversion-based ticket authorization.
$node='C:\Program Files\nodejs\node.exe'
function Invoke-GenerationPreflight([string]$Mode){
 if($Mode -cnotin @('Start','Inspect','RequestNormalExit')){throw 'GENERATION_CONTROL_ACTION'}
 $nodeStream=[IO.File]::OpenRead($node);$nodeDigest=[Security.Cryptography.SHA256]::Create()
 try{$nodeHash=[BitConverter]::ToString($nodeDigest.ComputeHash($nodeStream)).Replace('-','').ToLowerInvariant()}finally{$nodeStream.Dispose();$nodeDigest.Dispose()}
 if($nodeHash -cne 'b90faa38e59a7382777e8a246f9279e5a2f0580b30c4388b257aca35af696379'){throw 'NODE_PIN_REQUIRED'}
 $manifest=Read-GenerationJson (Join-Path $root 'source-manifest.json')
 foreach($name in @('native-preflight.mjs','generation-preflight.mjs','generation-validation.mjs','generation-store.mjs','generation-exit.mjs','shared-protocol.mjs','config.mjs','connector-guard.mjs')){
  $file=Join-Path $root $name;Assert-GenerationPath $file
  $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$digest=[Security.Cryptography.SHA256]::Create()
  try{
   $info=New-Object GenerationFileIdentity+Info
   if(-not [GenerationFileIdentity]::GetFileInformationByHandle($stream.SafeFileHandle,[ref]$info) -or $info.links -ne 1){throw 'GENERATION_PREFLIGHT_SOURCE_IDENTITY'}
   $actual=[BitConverter]::ToString($digest.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
   if($manifest.$name -isnot [string] -or $manifest.$name -cnotmatch '^[a-f0-9]{64}$' -or $actual -cne $manifest.$name){throw 'GENERATION_PREFLIGHT_SOURCE_PIN'}
  }finally{$stream.Dispose();$digest.Dispose()}
 }
 $json=& $node (Join-Path $root 'native-preflight.mjs') $Kind $InstanceId $RequestId $GenerationId $Mode
 if($LASTEXITCODE -ne 0){throw 'GENERATION_TYPED_PREFLIGHT_REJECTED'}
 $result=$json|ConvertFrom-Json
 $writer=$result.writer
 $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
 if($session -le 0 -or $session -ne $writer.session_id -or
    -not [GenerationFileIdentity]::WriterMatches($writer.pid,[long]$writer.started_ticks,$session,$node)){
  throw 'SHARED_WRITER_GENERATION_OR_SESSION_CHANGED'
 }
 return $result
}
$typed=Invoke-GenerationPreflight 'Start'
$ticket=$typed.ticket
$endpoint=$ticket.endpoint.Replace('/','\')
$hash=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($RequestId))).Replace('-','').ToLowerInvariant().Substring(0,24)
$stem=$Kind+$(if($Kind -ceq 'tui'){'-'+$hash}else{''})
$generationDir=Join-Path $root ('state\'+$InstanceId+'\generations\'+$GenerationId)
$runtime=Join-Path $generationDir ($stem+'.runtime.json')
$node='C:\Program Files\nodejs\node.exe'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
if($me.User.Value -ne 'S-1-5-21-111111111-222222222-333333333-1001' -or ([Diagnostics.Process]::GetCurrentProcess()).SessionId -ne $typed.writer.session_id -or ([Security.Principal.WindowsPrincipal]::new($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'NORMAL_WRITER_SESSION_REQUIRED'}
$sha256=[Security.Cryptography.SHA256]::Create()
$stream=[IO.File]::OpenRead($node)
try{$nodeHash=[BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose();$sha256.Dispose()}
if($nodeHash -ne 'b90faa38e59a7382777e8a246f9279e5a2f0580b30c4388b257aca35af696379'){throw 'NODE_PIN_REQUIRED'}
if($Kind -eq 'backend'){
 Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class NativeSocketAttributes {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern uint GetFileAttributesW(string path);
}
'@
 $ipc=Join-Path $root 'ipc-r88'
 $acl=[IO.Directory]::GetAccessControl($ipc)
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($owner -ne $me.User.Value -or -not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $me.User.Value -or $rules[0].AccessControlType -ne 'Allow' -or ([NativeSocketAttributes]::GetFileAttributesW($ipc) -band 0x400)){throw 'EXISTING_PRIVATE_IPC_CONTRACT_REQUIRED_NO_ACL_CHANGE'}
 # Use the same canonical endpoint validated by the typed preflight.
 $socket=$endpoint; if([Text.Encoding]::UTF8.GetByteCount($socket) -ge 108){throw 'NATIVE_SOCKET_PATH_LIMIT'}
 $attr=[NativeSocketAttributes]::GetFileAttributesW($socket)
 $code=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
 if($attr -ne [uint32]::MaxValue -or $code -notin @(2,3)){throw 'ENDPOINT_EXISTS_OR_UNKNOWN_NO_REPLAY'}
}
$stage='START_NODE'
function Start-FixedNativeNode {
 $helperPolicy=[Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process')
 if($helperPolicy -ne 'RemoteSigned'){throw 'FIXED_HELPER_POLICY_ENV_REQUIRED'}
 [Environment]::SetEnvironmentVariable('PSExecutionPolicyPreference',$null,'Process')
 try {
  if(Test-Path Env:PSExecutionPolicyPreference){throw 'CHILD_POLICY_ENV_NOT_REMOVED'}
  $relay='C:\Program Files\ExampleBridge Direct Codex\runtime\workload\DirectWorkload.exe'
  if((Get-FileHash -LiteralPath $relay -Algorithm SHA256).Hash -ne '797144526df515713dffa6bed3e19f5d7804b3735cd3c55b497eb99345810858'){throw 'FIXED_WORKLOAD_PIN_MISMATCH'}
  $row= & $relay $Kind $root $InstanceId $RequestId $GenerationId
  if($LASTEXITCODE -ne 0){throw 'NORMAL_SUPERVISOR_HANDOFF_UNCONFIRMED_NO_REPLAY'}
  $owned=$row | ConvertFrom-Json
  if($owned.integrity_rid -ne 8192 -or $owned.session_id -ne [Diagnostics.Process]::GetCurrentProcess().SessionId -or $owned.pid -le 0){throw 'ORDINARY_SUPERVISOR_REQUIRED'}
  $actual=[Diagnostics.Process]::GetProcessById([int]$owned.pid)
  if($actual.StartTime.ToUniversalTime().Ticks.ToString() -ne $owned.started_ticks -or $actual.MainModule.FileName -ne $node){throw 'NORMAL_SUPERVISOR_GENERATION_CHANGED'}
  $actual
 } finally {
  [Environment]::SetEnvironmentVariable('PSExecutionPolicyPreference',$helperPolicy,'Process')
 }
}
$p=Start-FixedNativeNode
if([Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -ne 'RemoteSigned'){throw 'HELPER_POLICY_RESTORE_FAILED'}
$stage='WAIT_FOR_BACKEND'
if($Kind -eq 'backend'){
 # Use the same canonical endpoint validated by the typed preflight.
 $socket=$endpoint; if([Text.Encoding]::UTF8.GetByteCount($socket) -ge 108){throw 'NATIVE_SOCKET_PATH_LIMIT'}
 # runtime is the generation-bound path validated above
 $deadline=[DateTime]::UtcNow.AddSeconds(20)
 do{
  if(Test-Path -LiteralPath $runtime){$r=Read-GenerationJson $runtime;if($r.child){$r=(Invoke-GenerationPreflight 'Inspect').runtime};if($r.exit){throw 'BACKEND_EXIT_BEFORE_BIND'};if($r.child -and [NativeSocketAttributes]::GetFileAttributesW($socket) -ne [uint32]::MaxValue){break}}
  if($p.HasExited){throw 'NATIVE_SUPERVISOR_EXIT_BEFORE_BIND'}
  if([DateTime]::UtcNow -gt $deadline){throw 'BACKEND_BIND_UNCERTAIN_NO_REPLAY'}
  Start-Sleep -Milliseconds 50
 }while($true)
}
[ordered]@{at=[DateTime]::UtcNow.ToString('o');pid=$p.Id;started_ticks=$p.StartTime.ToUniversalTime().Ticks.ToString();session_id=$p.SessionId;kind=$Kind;generation_id=$GenerationId;connection_id=$ticket.connection_id;request_id=$RequestId;no_shell=$true}|ConvertTo-Json -Compress

}catch{
 $fixed=if($_.Exception.Message -match '^[A-Z0-9_]{1,100}$'){$_.Exception.Message}else{'RUNTIME_FAILURE_NO_CONTENT'}
 $native=$null
 if($_.Exception.PSObject.Properties.Name -contains 'NativeErrorCode'){$native=$_.Exception.NativeErrorCode}
 elseif($_.Exception.InnerException -and $_.Exception.InnerException.PSObject.Properties.Name -contains 'NativeErrorCode'){$native=$_.Exception.InnerException.NativeErrorCode}
 $r=[ordered]@{at=[DateTime]::UtcNow.ToString('o');revision='R131-G2';stage=$stage;fixed_code=$fixed;exception_type=$_.Exception.GetType().FullName;native_error_code=$native;supervisor_pid=$(if($p){$p.Id}else{$null});supervisor_exited=$(if($p){$p.HasExited}else{$null});supervisor_exit_code=$(if($p -and $p.HasExited){$p.ExitCode}else{$null});raw_error_not_saved=$true}
 $r|ConvertTo-Json -Depth 5 -Compress
 throw 'FIXED_NATIVE_HELPER_FAILED_SEE_STAGE_METADATA'
}
