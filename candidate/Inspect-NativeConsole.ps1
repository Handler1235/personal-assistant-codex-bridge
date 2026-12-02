param([ValidateSet('backend','tui')][string]$Kind,[ValidatePattern('^[A-Za-z0-9_-]{1,128}$')][string]$InstanceId,[ValidatePattern('^[A-Za-z0-9_-]{1,128}$')][string]$RequestId,[Parameter(Mandatory=$true)][ValidatePattern('^g-[0-9a-f-]{36}$')][string]$GenerationId,[ValidateSet('Inspect','RequestNormalExit','ConfirmClosedWindow')][string]$Action='Inspect')
$stage='PREFLIGHT';$controlAttempted=$false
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
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,System.Text.StringBuilder p,uint n,uint flags);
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
 if($Mode -cnotin @('Start','Inspect','RequestNormalExit','ConfirmClosedWindow')){throw 'GENERATION_CONTROL_ACTION'}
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
$stage='TYPED_PREFLIGHT'
$typed=Invoke-GenerationPreflight $Action
$ticket=$typed.ticket
$endpoint=$ticket.endpoint.Replace('/','\')
$hash=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($RequestId))).Replace('-','').ToLowerInvariant().Substring(0,24)
$stem=$Kind+$(if($Kind -ceq 'tui'){'-'+$hash}else{''})
$generationDir=Join-Path $root ('state\'+$InstanceId+'\generations\'+$GenerationId)
$runtime=Join-Path $generationDir ($stem+'.runtime.json')
$state=$typed.runtime
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
if($me.User.Value -ne 'S-1-5-21-111111111-222222222-333333333-1001' -or ([Diagnostics.Process]::GetCurrentProcess()).SessionId -ne $typed.writer.session_id){throw 'OWNER_SESSION_REQUIRED'}
if($Action -ceq 'ConfirmClosedWindow'){
 # Typed preflight has required this exact TUI's normal exit and live backend.
 # No AttachConsole, signal, process stop or UI-text read occurs on this branch.
 Add-Type -AssemblyName System.Windows.Forms
 $message='This exact new-bridge window has exited. Confirm that all its unsaved input was saved, or that you accept abandoning it. This only releases this window responsibility; it does not stop the backend.'+[Environment]::NewLine+'Instance: '+$InstanceId+[Environment]::NewLine+'Generation: '+$GenerationId+[Environment]::NewLine+'Window process: '+$state.child.pid+' / '+$state.child.started_ticks
 $answer=[Windows.Forms.MessageBox]::Show($message,'R131 closed window confirmation',[Windows.Forms.MessageBoxButtons]::YesNo,[Windows.Forms.MessageBoxIcon]::Warning,[Windows.Forms.MessageBoxDefaultButton]::Button2)
 $again=Invoke-GenerationPreflight 'ConfirmClosedWindow'
 if($again.control_sha256 -cne $typed.control_sha256){throw 'WINDOW_SETTLEMENT_EVIDENCE_CHANGED'}
 [ordered]@{action='ConfirmClosedWindow';accepted=($answer -eq [Windows.Forms.DialogResult]::Yes);request_id=$RequestId;generation_id=$GenerationId;connection_id=$ticket.connection_id;control_sha256=$typed.control_sha256;child=$state.child;owner=@{user_sid=$me.User.Value;session_id=([Diagnostics.Process]::GetCurrentProcess()).SessionId};disposition='SAVED_OR_ABANDONED_BY_OWNER';at=[DateTime]::UtcNow.ToString('o');no_signal=$true}|ConvertTo-Json -Depth 8 -Compress
 exit
}
$stage='VERIFY_OWNED_PROCESS'
$child=Get-Process -Id $state.child.pid -ErrorAction SilentlyContinue
$supervisor=Get-Process -Id $state.supervisor.pid -ErrorAction SilentlyContinue
if(-not $child){[ordered]@{at=[DateTime]::UtcNow.ToString('o');state='NOT_FOUND';child=$state.child;native_exit=$state.exit;forced=$false}|ConvertTo-Json -Depth 5 -Compress;exit}
function Get-PinnedFinalPath([string]$File,[string]$ExpectedHash){
 # Only the two literal pins below are opened. The returned target is never opened separately.
 $stream=[IO.File]::OpenRead($File);$digest=[Security.Cryptography.SHA256]::Create()
 try{
  $actual=[BitConverter]::ToString($digest.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
  if($actual -cne $ExpectedHash){throw 'PROCESS_EXECUTABLE_PIN_CHANGED_NO_SIGNAL'}
  $buffer=[Text.StringBuilder]::new(32768)
  $length=[GenerationFileIdentity]::GetFinalPathNameByHandleW($stream.SafeFileHandle,$buffer,32768,0)
  if($length -eq 0 -or $length -ge 32768){throw 'PROCESS_EXECUTABLE_HANDLE_UNPROVEN_NO_SIGNAL'}
  $result=$buffer.ToString();if($result.StartsWith('\\?\')){$result=$result.Substring(4)};return $result
 }finally{$digest.Dispose();$stream.Dispose()}
}
$cliLiteral='C:\Program Files\ExampleBridge Direct Codex\runtime\codex\bin\codex.exe'
$nodeLiteral='C:\Program Files\nodejs\node.exe'
$cliPath=Get-PinnedFinalPath 'C:\Program Files\ExampleBridge Direct Codex\runtime\codex\bin\codex.exe' '2b4599512048add5cbdbac0f3e17910c53bbe9417c3c629d042c525606513d68'
$nodePath=Get-PinnedFinalPath 'C:\Program Files\nodejs\node.exe' 'b90faa38e59a7382777e8a246f9279e5a2f0580b30c4388b257aca35af696379'
if(-not $supervisor -or $child.SessionId -ne $typed.writer.session_id -or $supervisor.SessionId -ne $typed.writer.session_id -or $child.StartTime.ToUniversalTime().Ticks.ToString() -ne $state.child.started_ticks -or $supervisor.StartTime.ToUniversalTime().Ticks.ToString() -ne $state.supervisor.started_ticks -or $child.Path -notin @($cliLiteral,$cliPath) -or $supervisor.Path -notin @($nodeLiteral,$nodePath)){throw 'PROCESS_GENERATION_OR_EXE_CHANGED_NO_SIGNAL'}
$null=$child.Handle;$null=$supervisor.Handle
$child.EnableRaisingEvents=$true
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class NativeOwnedConsole {
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool FreeConsole();
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool AttachConsole(uint pid);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern uint GetConsoleProcessList([Out] uint[] ids,uint size);
 [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr h,bool add);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GenerateConsoleCtrlEvent(uint type,uint group);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
}
'@
$r=[ordered]@{at=[DateTime]::UtcNow.ToString('o');state='OWNED_GENERATION_OBSERVED';generation_id=$GenerationId;connection_id=$ticket.connection_id;request_id=$RequestId;action=$Action;child=$state.child;supervisor=$state.supervisor;probe_pid=$PID;forced=$false;ui_text_read=$false;input_injected=$false}
$stage='INSPECT_CONSOLE'
[NativeOwnedConsole]::FreeConsole()|Out-Null
try{
 if(-not [NativeOwnedConsole]::AttachConsole([uint32]$state.child.pid)){throw 'EXACT_CONSOLE_ATTACH_FAILED'}
 $ids=[uint32[]]::new(64);$n=[NativeOwnedConsole]::GetConsoleProcessList($ids,64)
 if($n -lt 1 -or $n -gt 64){throw 'CONSOLE_CLIENTS_UNPROVEN'}
 $clients=@($ids[0..($n-1)]);$r.console_clients=$clients
 $hwnd=[NativeOwnedConsole]::GetConsoleWindow();$owner=[uint32]0;[NativeOwnedConsole]::GetWindowThreadProcessId($hwnd,[ref]$owner)|Out-Null
 $r.window_id=$hwnd.ToInt64().ToString();$r.window_owner_pid=$owner;$r.visible=[NativeOwnedConsole]::IsWindowVisible($hwnd)
 if($Action -eq 'RequestNormalExit'){
  if(@($clients|Where-Object{$_ -notin @($state.child.pid,$state.supervisor.pid,$PID)}).Count -or $state.child.pid -notin $clients){throw 'OTHER_CONSOLE_CLIENTS_NO_SIGNAL'}
  if((Get-Process -Id $state.child.pid).StartTime.ToUniversalTime().Ticks.ToString() -ne $state.child.started_ticks){throw 'GENERATION_CHANGED_NO_SIGNAL'}
  if(-not [NativeOwnedConsole]::SetConsoleCtrlHandler([IntPtr]::Zero,$true)){throw 'SIGNAL_GUARD_FAILED'}
  $stage='NORMAL_SIGNAL';$controlAttempted=$true
  $r.normal_ctrl_c_sent=[NativeOwnedConsole]::GenerateConsoleCtrlEvent(0,0)
 }
}finally{[NativeOwnedConsole]::FreeConsole()|Out-Null}
if($Action -eq 'RequestNormalExit' -and $r.normal_ctrl_c_sent){$r.exited=$child.WaitForExit(5000);if($r.exited){$r.exit_code=$child.ExitCode}}
$r|ConvertTo-Json -Depth 6 -Compress

}catch{
 $fixed=if($_.Exception.Message -cmatch '^[A-Z0-9_]{1,100}$'){$_.Exception.Message}else{'CONSOLE_FAILURE_NO_CONTENT'}
 [ordered]@{at=[DateTime]::UtcNow.ToString('o');stage=$stage;fixed_code=$fixed;action=$Action;control_attempted=$controlAttempted;raw_error_not_saved=$true;outcome='UNKNOWN_NO_REPLAY'}|ConvertTo-Json -Compress
 exit 1
}
