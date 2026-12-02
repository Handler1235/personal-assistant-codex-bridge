param([Parameter(Mandatory=$true)][ValidatePattern('^[1-9][0-9]*(,[1-9][0-9]*)*$')][string]$TargetPids)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'FIXED_WINDOWS_POWERSHELL_51_REQUIRED'}
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Security','Microsoft.PowerShell.Security.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
if((Get-ExecutionPolicy) -ne 'RemoteSigned' -or (Get-ExecutionPolicy -Scope Process) -ne 'RemoteSigned'){throw 'FIXED_PROCESS_REMOTESIGNED_REQUIRED'}
if([Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -ne 'RemoteSigned'){throw 'FIXED_HELPER_POLICY_ENV_REQUIRED'}
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class BootResourceKernel {
 [StructLayout(LayoutKind.Sequential)] public struct TOD { public long BootTime, CurrentTime, TimeZoneBias; public uint TimeZoneId, Reserved; public ulong BootTimeBias, SleepTimeBias; }
 [StructLayout(LayoutKind.Sequential)] public struct FT { public uint Low, High; }
 [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(uint kind, out TOD value, uint size, out uint returned);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint rights,bool inherit,int pid);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr handle,out FT created,out FT exited,out FT kernel,out FT user);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 public static TOD Time() { TOD v; uint n; int s=NtQuerySystemInformation(3,out v,(uint)Marshal.SizeOf(typeof(TOD)),out n); if(s!=0)throw new InvalidOperationException("KERNEL_BOOT_QUERY_FAILED"); if(v.BootTime<=0||v.CurrentTime<=v.BootTime)throw new InvalidOperationException("KERNEL_BOOT_INVALID");return v; }
 public static string Birth(int pid) { IntPtr h=OpenProcess(0x1000,false,pid); if(h==IntPtr.Zero){int e=Marshal.GetLastWin32Error();if(e==87)return null;throw new Win32Exception(e);} try{FT a,b,c,d;if(!GetProcessTimes(h,out a,out b,out c,out d))throw new Win32Exception(Marshal.GetLastWin32Error());return checked(((long)a.High<<32)+a.Low+504911232000000000L).ToString(System.Globalization.CultureInfo.InvariantCulture);}finally{CloseHandle(h);} }
}
"@
$ids=@($TargetPids.Split(',') | ForEach-Object { [int]$_ })
if(@($ids | Select-Object -Unique).Count -ne $ids.Count -or @($ids | Where-Object {$_ -le 0}).Count){throw 'FIXED_BOOT_RESOURCE_ARGUMENTS'}
$before=[BootResourceKernel]::Time()
$rows=@(foreach($id in $ids){$birth=[BootResourceKernel]::Birth($id);if($null -eq $birth){@{pid=$id;state='ABSENT'}}else{@{pid=$id;state='PRESENT';started_ticks=$birth}}})
$after=[BootResourceKernel]::Time()
if($before.BootTime -ne $after.BootTime){throw 'BOOT_CHANGED_DURING_QUERY'}
@{schema=1;source='NT_KERNEL_BOOT_PROCESS_TIMES';boot_ticks=($after.BootTime+504911232000000000L).ToString([Globalization.CultureInfo]::InvariantCulture);observed_ticks=($after.CurrentTime+504911232000000000L).ToString([Globalization.CultureInfo]::InvariantCulture);processes=$rows}|ConvertTo-Json -Depth 6 -Compress
