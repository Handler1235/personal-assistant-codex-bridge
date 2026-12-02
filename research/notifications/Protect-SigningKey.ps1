#Requires -Version 7.6

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$owner = 'S-1-5-21-111111111-222222222-333333333-1001'
$shell = 'C:\Users\ExampleUser\AppData\Local\Programs\PowerShell\7\pwsh.exe'
$status = 'DPAPI_IDENTITY_REQUIRED'
$frame = $null
$inputBytes = $null
$result = $null
$readback = $null

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if (([Environment]::MachineName -ne 'EXAMPLE-DESKTOP') -or ($identity.User.Value -ne $owner)) {
            throw 'CurrentUser identity mismatch'
        }
    }
    finally {
        $identity.Dispose()
    }

    $status = 'DPAPI_PINNED_SHELL_REQUIRED'
    if (([Environment]::ProcessPath -ne $shell) -or ($PSVersionTable.PSEdition -ne 'Core') -or
        ($PSVersionTable.PSVersion.ToString() -cne '7.6.5')) {
        throw 'Pinned PowerShell mismatch'
    }

    $status = 'DPAPI_FRAME_INVALID'
    if ((! [Console]::IsInputRedirected) -or (! [Console]::IsOutputRedirected)) {
        throw 'Redirected binary pipes required'
    }
    $frame = [byte[]]::new(69 + 4096)
    $inputStream = [Console]::OpenStandardInput()
    $offset = 0
    while ($offset -lt $frame.Length) {
        $count = $inputStream.Read($frame, $offset, $frame.Length - $offset)
        if ($count -eq 0) { break }
        $offset += $count
    }
    if (($inputStream.ReadByte() -ne -1) -or ($offset -le 69)) { throw 'Invalid frame length' }
    $operation = $frame[0]
    $subscriptionId = [Text.Encoding]::ASCII.GetString($frame, 1, 68)
    if ($subscriptionId -cnotmatch '^sub_[0-9a-f]{64}$') { throw 'Invalid subscription id' }
    $inputBytes = [byte[]]::new($offset - 69)
    [Buffer]::BlockCopy($frame, 69, $inputBytes, 0, $inputBytes.Length)
    if ( (($operation -eq 80) -and ($inputBytes.Length -notin (24..64))) -or
         (($operation -eq 85) -and ($inputBytes.Length -lt 16)) -or
         ($operation -notin @(80, 85)) ) {
        throw 'Invalid payload'
    }
    $entropy = [Text.Encoding]::ASCII.GetBytes("ExampleBridge.B.BusinessNotification.20261128.i01|$subscriptionId")

    if (! ('System.Security.Cryptography.ProtectedData' -as [type])) {
        $status = 'DPAPI_PROVIDER_UNAVAILABLE'
        Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
    }
    $scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
    if ($operation -eq 80) {
        $status = 'DPAPI_PROTECT_FAILED'
        $result = [Security.Cryptography.ProtectedData]::Protect($inputBytes, $entropy, $scope)
        if (($result.Length -lt 16) -or ($result.Length -gt 4096)) { throw 'Invalid protected payload length' }
        $status = 'DPAPI_PROTECT_READBACK_FAILED'
        $readback = [Security.Cryptography.ProtectedData]::Unprotect($result, $entropy, $scope)
        if ($readback.Length -ne $inputBytes.Length) { throw 'Readback length mismatch' }
        for ($byte = 0; $byte -lt $readback.Length; $byte++) {
            if ($readback[$byte] -ne $inputBytes[$byte]) { throw 'Readback mismatch' }
        }
    } else {
        $status = 'DPAPI_UNPROTECT_FAILED'
        $result = [Security.Cryptography.ProtectedData]::Unprotect($inputBytes, $entropy, $scope)
        if ($result.Length -notin (24..64)) { throw 'Invalid unprotected payload length' }
    }

    $status = 'DPAPI_PIPE_WRITE_FAILED'
    $outputStream = [Console]::OpenStandardOutput()
    $outputStream.Write($result, 0, $result.Length)
    $outputStream.Flush()
} catch {
    [Console]::Error.WriteLine($status)
    exit 1
} finally {
    foreach ($bytes in @($inputBytes, $readback, $result, $frame)) {
        if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}
