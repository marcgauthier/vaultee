using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace Vaultee.Services;
// Only an ownership sequence is retained; never a password comparison string.
public sealed class ClipboardService : IDisposable
{
    private readonly System.Windows.Forms.Timer _timer = new()
    {
        Interval = 30_000
    };
    private uint _sequence;
    private readonly NativeWindow _owner = new();
    private static readonly uint Exclude = RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing");
    private static readonly uint History = RegisterClipboardFormat("CanIncludeInClipboardHistory");
    private static readonly uint Cloud = RegisterClipboardFormat("CanUploadToCloudClipboard");
    public ClipboardService()
    {
        _owner.CreateHandle(new CreateParams { Caption = "Vaultee Clipboard" });
        _timer.Tick += (_, _) => ClearOwned();
        SessionSecurity.Locked += OnLock;
    }

    public void Copy(string text)
    {
        var session = SessionSecurity.OperationToken;
        if (!SessionSecurity.TryRunWhileCurrent(session, () => Publish(text)))
            throw new OperationCanceledException();
    }

    private void Publish(string text)
    {
        if (!Open())
            throw new ExternalException("Clipboard unavailable; password was not copied.");
        try
        {
            if (!EmptyClipboard())
                throw new Win32Exception();
            // Publish exclusions before the secret, within one clipboard lock.
            Put(Exclude, new byte[4]);
            Put(History, new byte[4]);
            Put(Cloud, new byte[4]);
            byte[] bytes = Encoding.Unicode.GetBytes(text + "\0");
            try
            {
                Put(13, bytes);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
            }
        }
        catch
        {
            EmptyClipboard();
            throw;
        }
        finally
        {
            CloseClipboard();
            _sequence = GetClipboardSequenceNumber();
        }

        _timer.Stop();
        _timer.Start();
    }

    public void ClearOwned()
    {
        _timer.Stop();
        if (_sequence == 0)
            return;
        if (!Open())
        {
            _timer.Interval = 30_000;
            _timer.Start();
            return;
        }

        try
        {
            if (GetClipboardOwner() == _owner.Handle && GetClipboardSequenceNumber() == _sequence)
                EmptyClipboard();
            _sequence = 0;
        }
        finally
        {
            CloseClipboard();
            _timer.Interval = 30_000;
        }
    }

    private void OnLock(object? sender, EventArgs e) => ClearOwned();
    private bool Open()
    {
        for (int i = 0; i < 3; i++)
        {
            if (OpenClipboard(_owner.Handle))
                return true;
            if (i < 2)
                Thread.Sleep(50);
        }

        return false;
    }

    private static void Put(uint format, byte[] bytes)
    {
        if (format == 0)
            throw new Win32Exception();
        IntPtr h = GlobalAlloc(0x42, (nuint)bytes.Length);
        if (h == IntPtr.Zero)
            throw new OutOfMemoryException();
        bool transferred = false;
        try
        {
            IntPtr p = GlobalLock(h);
            if (p == IntPtr.Zero)
                throw new Win32Exception();
            try
            {
                Marshal.Copy(bytes, 0, p, bytes.Length);
            }
            finally
            {
                GlobalUnlock(h);
            }

            if (SetClipboardData(format, h) == IntPtr.Zero)
                throw new Win32Exception();
            transferred = true;
        }
        finally
        {
            if (!transferred)
            {
                IntPtr p = GlobalLock(h);
                if (p != IntPtr.Zero)
                {
                    for (int i = 0; i < bytes.Length; i++)
                        Marshal.WriteByte(p, i, 0);
                    GlobalUnlock(h);
                }

                GlobalFree(h);
            }
        }
    }

    public void Dispose()
    {
        ClearOwned();
        SessionSecurity.Locked -= OnLock;
        _timer.Dispose();
        _owner.DestroyHandle();
    }

    [DllImport("user32.dll")]
    private static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32.dll")]
    private static extern bool CloseClipboard();
    [DllImport("user32.dll")]
    private static extern bool EmptyClipboard();
    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardOwner();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormat(string format);
    [DllImport("user32.dll")]
    private static extern IntPtr SetClipboardData(uint format, IntPtr data);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalAlloc(uint flags, nuint size);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr h);
    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr h);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalFree(IntPtr h);
}
