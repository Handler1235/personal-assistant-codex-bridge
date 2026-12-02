param([Parameter(Mandatory=$true)][string]$PathsBase64)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) {
    throw 'FIXED_WINDOWS_POWERSHELL_51_REQUIRED'
}
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Security','Microsoft.PowerShell.Security.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
if ((Get-ExecutionPolicy) -ne 'RemoteSigned' -or (Get-ExecutionPolicy -Scope Process) -ne 'RemoteSigned' -or
    [Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -ne 'RemoteSigned') {
    throw 'FIXED_PROCESS_REMOTESIGNED_REQUIRED'
}
try {
    $decoded = [Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($PathsBase64))
    $paths = ConvertFrom-Json -InputObject $decoded
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $paths) {
        if ($item -isnot [string] -or $item -notmatch '^[A-Za-z]:/') { throw 'FIXED_PROJECT_PATH_ARGUMENTS' }
        $current = [IO.Path]::GetFullPath($item)
        while ($current -and $seen.Add($current)) {
            $attributes = [IO.File]::GetAttributes($current)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
                ($attributes -band [IO.FileAttributes]::Directory) -eq 0) { throw 'PROJECT_PATH_METADATA_REJECTED' }
            $parent = [IO.Directory]::GetParent($current)
            $current = if ($null -eq $parent) { $null } else { $parent.FullName }
        }
    }
    @{ok=$true;entries_checked=$seen.Count;reparse_points=0;observed_at=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress
} catch {
    @{ok=$false;reason='PROJECT_PATH_METADATA_REJECTED';hresult=$_.Exception.HResult;detail=if ($_.Exception.Message -in @('FIXED_PROJECT_PATH_ARGUMENTS','PROJECT_PATH_METADATA_REJECTED')) { $_.Exception.Message } else { 'METADATA_READ_FAILED' }} | ConvertTo-Json -Compress
    exit 1
}
