using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

using Vaultee.Core.Tests;
using Vaultee.Services;
namespace Vaultee.Windows.Tests;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.SystemAware);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if (args is ["--browser-desktop-fixture", var extensionId, var origin])
            return BrowserDesktopFixture.RunAsync(extensionId, origin).GetAwaiter().GetResult();
        if (args.Length != 0) return 2;
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") == "1")
        {
            SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
            SessionSecurity.Initialize();
        }
        // All suites use synthetic non-hardware certificates; hardware enforcement itself is unit-tested in Core.
        CertificateSelector.AllowNonHardwareKeysForTests = true;
        WorkflowTests.Register();
        XProfileTests.Register();
        PkiReminderTests.Register();
        RecoveryTransferTests.Register();
        UiWorkflowTests.Register();
        UiCoverageTests.Register();
        HardwareTests.Register();
        TpmJourneyTests.Register();
        DeploymentAndIdleTests.Register();
        SecurityControlsTests.Register();
        BrowserPairingSessionTests.Register();
        BrowserLoginSelectionTests.Register();
        BrowserLoginAuthorizationTests.Register();
        BrowserFillApprovalTests.Register();
        BrowserSecretDeliveryTests.Register();
        BrowserFillDispatcherTests.Register();
        BrowserUiDispatcherTests.Register();
        BrowserIntegrationServiceTests.Register();
        BrowserPhase3Tests.Register();
        BrowserHostInstallerTests.Register();
        PolicyGateTests.Register();
        TestRunner.Add("windows/dpapi-protect-roundtrip", DpapiRoundtrip);
        TestRunner.Add("windows/session-lock-cancels-operation", SessionCancellation);
        TestRunner.Add("windows/session-failed-unlock-stays-locked", FailedUnlock);
        TestRunner.Add("windows/session-race-during-unlock", UnlockRace);
        TestRunner.Add("windows/pin-cache-insertion-races-session-lock", PinCacheLockRace);
        TestRunner.Add("windows/clipboard-exclusion-formats-and-clear", ClipboardFormats);
        TestRunner.Add("windows/clipboard-preserve-new-owner", ClipboardNewOwner);
        TestRunner.Add("windows/clipboard-dispose-clears-owned", ClipboardDispose);
        TestRunner.Add("windows/clipboard-locked-copy-blocked", ClipboardLocked);
        TestRunner.Add("windows/clipboard-contention-retry-clear", ClipboardContention);
        TestRunner.Add("windows/clipboard-real-expiry", ClipboardExpiry);
        TestRunner.Add("windows/capture-recreated-window", CaptureRecreated);
        TestRunner.Add("windows/session-lock-closes-secret-window", LockClosesForm);

        // All tests are synchronous Actions: the runner stays on this STA thread.
        return TestRunner.RunAsync().GetAwaiter().GetResult();
    }
    private static void DpapiRoundtrip()
    {
        var protector = new WindowsDpapiProtector();
        byte[] plain = System.Text.Encoding.UTF8.GetBytes("synthetic-dpapi-secret");
        byte[]? blob = null, back = null;
        try
        {
            blob = protector.Protect(plain);
            Assert.False(plain.SequenceEqual(blob), "DPAPI blob equals plaintext.");
            back = protector.Unprotect(blob);
            Assert.True(plain.SequenceEqual(back), "DPAPI round trip corrupted data.");
            blob[blob.Length / 2] ^= 1;
            Assert.Throws<CryptographicException>(() => protector.Unprotect(blob));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            if (blob is not null) CryptographicOperations.ZeroMemory(blob);
            if (back is not null) CryptographicOperations.ZeroMemory(back);
        }
    }
    private static void Interactive()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_WINDOWS_INTERACTIVE=1 on an interactive test desktop; clipboard tests replace clipboard contents.");
        SessionSecurity.Unlock(() => { });
        // Drain earlier queued session notifications before a new test creates clipboard owners.
        Application.DoEvents();
    }
    private static void SessionCancellation()
    {
        Interactive();
        using var operation = SessionSecurity.BeginOperation();
        var old = SessionSecurity.OperationToken;
        try
        {
            SessionSecurity.Lock();
            Assert.True(old.IsCancellationRequested, "Lock did not cancel provider operation.");
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
            SessionSecurity.Unlock(() => { });
            Assert.False(SessionSecurity.OperationToken.IsCancellationRequested, "Unlock reused cancelled lifetime.");
            Assert.Throws<OperationCanceledException>(SecretActionContext.Check);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }
    private static void FailedUnlock()
    {
        Interactive();
        SessionSecurity.Lock();
        try
        {
            Assert.Throws<IOException>(() => SessionSecurity.Unlock(() => throw new IOException("Simulated card verification failure.")));
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }
    private static void UnlockRace()
    {
        Interactive();
        SessionSecurity.Lock();
        try
        {
            Assert.Throws<InvalidOperationException>(() => SessionSecurity.Unlock(SessionSecurity.Lock));
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }
    private static void PinCacheLockRace()
    {
        Interactive();
        using var cache = new PinCache();
        using var existing = SecretBuffer.Copy("123456"u8);
        using var late = SecretBuffer.Copy("654321"u8);
        using var start = new ManualResetEventSlim();
        var session = SessionSecurity.OperationToken;
        SessionSecurity.ClearingSecrets += cache.Clear;
        try
        {
            Assert.True(SessionSecurity.TryRunWhileCurrent(session, () => cache.Add(existing, "old")), "Current session could not cache a PIN.");
            Assert.Equal(1, cache.Count);
            var insert = Task.Run(() =>
            {
                start.Wait();
                SessionSecurity.TryRunWhileCurrent(session, () => cache.Add(late, "late"));
            });
            var lockSession = Task.Run(() =>
            {
                start.Wait();
                SessionSecurity.Lock();
            });
            start.Set();
            Task.WaitAll(insert, lockSession);
            Assert.Equal(0, cache.Count, "Cache survived a lock with the UI queue unpumped.");
            SessionSecurity.Unlock(() => { });
            Assert.False(SessionSecurity.TryRunWhileCurrent(session, () => cache.Add(late, "late")), "The old session token was still accepted.");
            Assert.Equal(0, cache.Count, "An earlier session repopulated the cache after unlock.");
        }
        finally
        {
            SessionSecurity.ClearingSecrets -= cache.Clear;
            SessionSecurity.Unlock(() => { });
        }
    }

    private static void ClipboardFormats()
    {
        Interactive();
        using var service = new ClipboardService();
        try
        {
            service.Copy("synthetic-vaultee-test");
            Assert.Equal("synthetic-vaultee-test", Clipboard.GetText());
            Assert.True(OpenClipboard(IntPtr.Zero), "Cannot inspect test clipboard.");
            try
            {
                foreach (string name in new[] { "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard" })
                {
                    IntPtr handle = GetClipboardData(RegisterClipboardFormat(name));
                    Assert.True(handle != IntPtr.Zero, "Missing format: " + name);
                    IntPtr data = GlobalLock(handle);
                    Assert.True(data != IntPtr.Zero, "Cannot lock format: " + name);
                    try
                    {
                        Assert.Equal(0, Marshal.ReadInt32(data));
                    }
                    finally { GlobalUnlock(handle); }
                }
            }
            finally { CloseClipboard(); }
            service.ClearOwned();
            Assert.False(Clipboard.ContainsText(), "Owned clipboard retained secret.");
        }
        finally { Clipboard.Clear(); }
    }
    private static void ClipboardNewOwner()
    {
        Interactive();
        using var service = new ClipboardService();
        try
        {
            service.Copy("synthetic-original");
            Clipboard.SetText("synthetic-new-owner");
            service.ClearOwned();
            Assert.Equal("synthetic-new-owner", Clipboard.GetText());
        }
        finally { Clipboard.Clear(); }
    }
    private static void ClipboardDispose()
    {
        Interactive();
        var service = new ClipboardService();
        try
        {
            service.Copy("synthetic-disposal");
        }
        finally { service.Dispose(); }
        Assert.False(Clipboard.ContainsText(), "Dispose retained owned text.");
    }
    private static void ClipboardLocked()
    {
        Interactive();
        using var service = new ClipboardService();
        SessionSecurity.Lock();
        try
        {
            Assert.Throws<InvalidOperationException>(() => service.Copy("synthetic-blocked"));
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }
    private static void ClipboardContention()
    {
        Interactive();
        using var service = new ClipboardService();
        service.Copy("synthetic-contention");
        using var acquired = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        bool opened = false;
        var thread = new Thread(() =>
        {
            opened = OpenClipboard(IntPtr.Zero);
            acquired.Set();
            if (opened)
            {
                try
                {
                    release.Wait(TimeSpan.FromSeconds(5));
                }
                finally { CloseClipboard(); }
            }
        });
        thread.Start();
        try
        {
            Assert.True(acquired.Wait(TimeSpan.FromSeconds(2)) && opened, "Could not hold clipboard for contention test.");
            service.ClearOwned(); // Busy clipboard must defer clearing without forgetting ownership.
            Assert.Throws<ExternalException>(() => service.Copy("synthetic-must-not-publish"));
        }
        finally { release.Set(); thread.Join(); }
        try
        {
            Assert.Equal("synthetic-contention", Clipboard.GetText());
            service.ClearOwned();
            Assert.False(Clipboard.ContainsText(), "Deferred clear lost ownership metadata.");
        }
        finally { Clipboard.Clear(); }
    }
    private static void ClipboardExpiry()
    {
        Interactive();
        using var service = new ClipboardService();
        service.Copy("synthetic-expiry");
        var elapsed = Stopwatch.StartNew();
        try
        {
            while (elapsed.Elapsed < TimeSpan.FromSeconds(35) && Clipboard.ContainsText())
            {
                Application.DoEvents();
                Thread.Sleep(20);
            }
            Assert.False(Clipboard.ContainsText(), "30-second timer did not clear owned text.");
            Assert.True(elapsed.Elapsed >= TimeSpan.FromSeconds(28), "Clipboard expired prematurely.");
        }
        finally { Clipboard.Clear(); }
    }
    private sealed class TestSecretForm : SecretForm
    {
        public TextBox Secret { get; } = new() { Text = "synthetic-window-secret" };
        public TestSecretForm()
        {
            Controls.Add(Secret);
        }
        public void Recreate() => RecreateHandle();
        protected override void ClearSecretControls() => Secret.Clear();
    }
    private static void CaptureRecreated()
    {
        Interactive();
        using var form = new TestSecretForm();
        form.Show();
        Application.DoEvents();
        Assert.True(GetWindowDisplayAffinity(form.Handle, out uint affinity), "Cannot query capture affinity.");
        Assert.Equal(0x11u, affinity);
        form.Recreate();
        Application.DoEvents();
        Assert.True(GetWindowDisplayAffinity(form.Handle, out affinity), "Recreated affinity unavailable.");
        Assert.Equal(0x11u, affinity);
    }
    private static void LockClosesForm()
    {
        Interactive();
        using var form = new TestSecretForm();
        form.Show();
        Application.DoEvents();
        try
        {
            SessionSecurity.Lock();
            Application.DoEvents();
            Assert.Equal("", form.Secret.Text);
            Assert.False(form.Visible, "Secret dialog survived session invalidation.");
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }
    [DllImport("user32.dll")] private static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32.dll")] private static extern bool CloseClipboard();
    [DllImport("user32.dll")] private static extern IntPtr GetClipboardData(uint format);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterClipboardFormat(string format);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalLock(IntPtr memory);
    [DllImport("kernel32.dll")] private static extern bool GlobalUnlock(IntPtr memory);
    [DllImport("user32.dll")] private static extern bool GetWindowDisplayAffinity(IntPtr window, out uint affinity);
}
