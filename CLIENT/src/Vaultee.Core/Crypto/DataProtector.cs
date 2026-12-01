// At-rest protection for local credential files. Production uses Windows
// DPAPI (current-user scope, no UI) via crypt32 P/Invoke so no NuGet
// package is required. Plaintext ownership stays with the caller: callers
// must zeroize plaintext buffers after Protect and after consuming
// Unprotect output (see CryptographicOperations.ZeroMemory).
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Security.Cryptography;

namespace Vaultee.Core.Crypto;

public interface IDataProtector
{
    byte[] Protect(byte[] plaintext);
    byte[] Unprotect(byte[] protectedData);
}

public sealed class WindowsDpapiProtector : IDataProtector
{
    private const uint CryptProtectUiForbidden = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public byte[] Protect(byte[] plaintext)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI protection requires Windows.");
        }
        ArgumentNullException.ThrowIfNull(plaintext);
        if (plaintext.Length == 0)
        {
            throw new ArgumentException("Nothing to protect.", nameof(plaintext));
        }
        unsafe
        {
            fixed (byte* pinned = plaintext)
            {
                var input = new DataBlob { cbData = plaintext.Length, pbData = (IntPtr)pinned };
                if (!CryptProtectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out DataBlob output))
                {
                    throw Failure("protection", Marshal.GetLastPInvokeError());
                }
                try
                {
                    var blob = new byte[output.cbData];
                    Marshal.Copy(output.pbData, blob, 0, output.cbData);
                    return blob;
                }
                finally
                {
                    LocalFree(output.pbData);
                }
            }
        }
    }

    public byte[] Unprotect(byte[] protectedData)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI unprotection requires Windows.");
        }
        ArgumentNullException.ThrowIfNull(protectedData);
        if (protectedData.Length == 0)
        {
            throw new ArgumentException("Nothing to unprotect.", nameof(protectedData));
        }
        unsafe
        {
            fixed (byte* pinned = protectedData)
            {
                var input = new DataBlob { cbData = protectedData.Length, pbData = (IntPtr)pinned };
                if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out DataBlob output))
                {
                    throw Failure("unprotection", Marshal.GetLastPInvokeError());
                }
                return CopyAndReleasePlaintext(output.pbData, output.cbData, p => LocalFree(p));
            }
        }
    }

    internal static CryptographicException Failure(string operation, int error)
    {
        var hint = error == 2
            ? " Windows could not access required current-user DPAPI/profile resources. Run under the intended Windows account with a loaded, accessible profile."
            : "";
        return new CryptographicException("DPAPI " + operation + " failed with Win32 error " + error + "." + hint,
            new Win32Exception(error));
    }

    internal static unsafe byte[] CopyAndReleasePlaintext(IntPtr pointer, int length,
        Action<IntPtr> release, Action<byte[]>? copyFault = null)
    {
        byte[]? result = null;
        try
        {
            if (length < 0 || (length > 0 && pointer == IntPtr.Zero))
                throw new CryptographicException("Invalid DPAPI output.");
            result = new byte[length];
            Marshal.Copy(pointer, result, 0, length);
            copyFault?.Invoke(result);
            return result;
        }
        catch
        {
            if (result is not null) CryptographicOperations.ZeroMemory(result);
            throw;
        }
        finally
        {
            try
            {
                if (pointer != IntPtr.Zero && length > 0)
                    CryptographicOperations.ZeroMemory(new Span<byte>((void*)pointer, length));
            }
            finally { release(pointer); }
        }
    }
}
