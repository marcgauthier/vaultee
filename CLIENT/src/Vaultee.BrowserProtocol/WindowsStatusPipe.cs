using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Vaultee.BrowserProtocol;

[SupportedOSPlatform("windows")]
public static class WindowsStatusPipe
{
    private const uint PipeAccessDuplex = 3;
    private const uint FirstPipeInstance = 0x00080000;
    private const uint Overlapped = 0x40000000;
    private const uint RejectRemoteClients = 8;
    private const int TokenElevation = 20;

    internal static NamedPipeServerStream Create(string name)
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new InvalidOperationException("Windows user SID is unavailable.");
        // CurrentUserOnly compares the pipe owner to the token owner, which can
        // differ from the user SID on an elevated test runner. The ACE stays user-only.
        string owner = identity.Owner?.Value ?? throw new InvalidOperationException("Windows token owner is unavailable.");
        string sddl = $"O:{owner}D:P(A;;GRGW;;;{sid})";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr descriptor, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            var attributes = new SecurityAttributes { Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            SafePipeHandle handle = CreateNamedPipeW(@"\\.\pipe\" + name, PipeAccessDuplex | FirstPipeInstance | Overlapped,
                RejectRemoteClients, 1, 4096, 4096, 0, ref attributes);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }

            try { return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle); }
            catch { handle.Dispose(); throw; }
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    public static void RequireClientSession(NamedPipeServerStream pipe)
    {
        using Process process = Process.GetCurrentProcess();
        if (process.SessionId <= 0 || !GetNamedPipeClientSessionId(pipe.SafePipeHandle, out uint session) || session != process.SessionId)
            throw new InvalidDataException("Named pipe client is outside the current interactive session.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        internal int Size;
        internal IntPtr Descriptor;
        internal int InheritHandle;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision,
        out IntPtr descriptor, IntPtr descriptorSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInstances,
        uint outputBufferSize, uint inputBufferSize, uint timeout, ref SecurityAttributes attributes);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint clientSessionId);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static string CurrentName(bool development)
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        if (identity.User is null || process.SessionId <= 0)
            throw new InvalidOperationException("An interactive Windows user is required.");

        string prefix = development ? "Vaultee.Browser.Dev" : "Vaultee.Browser";
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(identity.User.Value)));
        return FormattableString.Invariant($"{prefix}.{hash}.{process.SessionId}");
    }

    public static NamedPipeServerStream CreateForCurrentSession(bool development) => Create(CurrentName(development));

    public static bool IsUnelevatedInteractive()
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        return identity.User is not null && process.SessionId > 0 &&
            GetTokenInformation(identity.AccessToken, TokenElevation, out int elevated, sizeof(int), out int size) &&
            size == sizeof(int) && elevated == 0;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int tokenInformationClass,
        out int tokenInformation, int tokenInformationLength, out int returnLength);
}

