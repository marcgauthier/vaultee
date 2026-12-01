# Independent current-user DPAPI diagnostic. Uses only synthetic random data.
# Run with Windows PowerShell under the intended signed-in Windows account.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
Add-Type -AssemblyName System.Security
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VaulteeIndependentDpapiProbe
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(ref Blob input, string description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr pointer);
    public static int Protect()
    {
        var input = new Blob { Length = 32, Data = Marshal.AllocHGlobal(32) };
        var output = new Blob();
        try
        {
            for (int i = 0; i < 32; i++) Marshal.WriteByte(input.Data, i, (byte)i);
            bool success = CryptProtectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            int error = Marshal.GetLastWin32Error();
            return success ? 0 : error;
        }
        finally
        {
            for (int i = 0; i < 32; i++) Marshal.WriteByte(input.Data, i, 0);
            Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero) LocalFree(output.Data);
        }
    }
}
'@
$directError = [VaulteeIndependentDpapiProbe]::Protect()
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$profileHive = 'Unknown'
try {
    $hive = [Microsoft.Win32.Registry]::Users.OpenSubKey($identity.User.Value)
    if ($null -eq $hive) { $profileHive = 'NotFound' }
    else { $profileHive = 'Accessible'; $hive.Dispose() }
} catch { $profileHive = 'Inaccessible' }
$impersonation = [Security.Principal.WindowsIdentity]::GetCurrent($true)
$impersonating = $null -ne $impersonation
if ($impersonation) { $impersonation.Dispose() }
$identity.Dispose()
$plain = New-Object byte[] 32
$blob = $null
$restored = $null
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$status = 'Failed'
$errorType = $null
$nativeError = $null
$hresult = $null
try {
    $rng.GetBytes($plain)
    $blob = [Security.Cryptography.ProtectedData]::Protect(
        $plain, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $restored = [Security.Cryptography.ProtectedData]::Unprotect(
        $blob, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $equal = $plain.Length -eq $restored.Length
    for ($i = 0; $i -lt $plain.Length -and $equal; $i++) { $equal = $plain[$i] -eq $restored[$i] }
    if (-not $equal) { throw 'Synthetic DPAPI round trip mismatch.' }
    $status = 'Passed'
} catch {
    $failure = $_.Exception.GetBaseException()
    $errorType = $failure.GetType().Name
    $hresult = $failure.HResult
    if (($hresult -band -65536) -eq -2147024896) { $nativeError = $hresult -band 65535 }
} finally {
    $rng.Dispose()
    [Array]::Clear($plain, 0, $plain.Length)
    if ($null -ne $blob) { [Array]::Clear($blob, 0, $blob.Length) }
    if ($null -ne $restored) { [Array]::Clear($restored, 0, $restored.Length) }
}
[pscustomobject]@{
    Scope = 'CurrentUser'
    Implementation = 'Microsoft .NET Framework ProtectedData (independent of Vaultee)'
    ProfileHive = $profileHive
    ThreadImpersonating = $impersonating
    RoundTrip = $status
    IndependentNativeProtect = $(if ($directError -eq 0) { 'Passed' } else { 'Failed' })
    IndependentNativeErrorCode = $directError
    ErrorType = $errorType
    HResult = $hresult
    NativeErrorCode = $nativeError
    Note = 'Profile-hive visibility is diagnostic evidence, not proof of DPAPI readiness. No profile or security policy was changed.'
} | ConvertTo-Json
if ($status -ne 'Passed' -or $directError -ne 0) { exit 1 }
