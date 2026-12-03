using System.Runtime.InteropServices;
namespace Vaultee.Services;

// Every recreated top-level handle must exclude capture before secrets appear.
public class SecretForm : Form
{
    private CancellationTokenRegistration _registration;
    internal virtual CancellationToken DialogLifetime => BrowserDialogScope.GetLifetime();
    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        if (!SetWindowDisplayAffinity(Handle, 0x11))
        {
            ClearSecretControls();
            Enabled = false;
            throw new InvalidOperationException("Windows could not exclude this secret window from capture. Action blocked.");
        }
    }
    protected override void OnLoad(EventArgs e)
    {
        var token = DialogLifetime;
        token.ThrowIfCancellationRequested();
        _registration = token.Register(() => { try { if (IsHandleCreated && !IsDisposed) BeginInvoke(new Action(() => { ClearSecretControls(); DialogResult = DialogResult.Cancel; Close(); })); } catch (InvalidOperationException) { } });
        base.OnLoad(e);
    }
    internal void AbortSecret()
    {
        ClearSecretControls();
        DialogResult = DialogResult.Cancel;
        Close();
    }
    protected virtual void ClearSecretControls()
    {
    }
    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _registration.Dispose();
        base.OnFormClosed(e);
    }
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);
}
