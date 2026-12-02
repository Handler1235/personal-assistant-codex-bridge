param([Parameter(Mandatory=$true)][string]$Candidate,[Parameter(Mandatory=$true)][string]$Evidence,[Parameter(Mandatory=$true)][string]$Cwd)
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
try {
 $taskCount=0
 $taskSeen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($taskRoot in @($Candidate,$Evidence,$Cwd)) {
  $taskPart=[IO.Path]::GetFullPath($taskRoot)
  while($taskPart) {
   if(-not $taskSeen.Add($taskPart)){break}
   $taskCount++
   $taskItem=Get-Item -LiteralPath $taskPart -Force -ErrorAction Stop
   if(($taskItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'REPARSE_POINT'}
   $taskParent=[IO.Directory]::GetParent($taskPart)
   if($null -eq $taskParent){break}
   $taskPart=$taskParent.FullName
  }
 }
 @{ok=$true;entries_checked=$taskCount;inspection_scope='ROOTS_CWD_AND_ANCESTRY_ONLY';reparse_points=0;observed_at=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress
} catch {
 @{ok=$false;reason='WRITE_SCOPE_PATH_METADATA_REJECTED';hresult=$_.Exception.HResult;detail=if($_.Exception.Message -in @('REPARSE_POINT','PATH_METADATA_LIMIT')){$_.Exception.Message}else{'METADATA_READ_FAILED'}} | ConvertTo-Json -Compress
 exit 1
}
