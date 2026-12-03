using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserFillApprovalTests
{
    private const string Extension = "abcdefghijklmnopabcdefghijklmnop";
    private static readonly BrowserLoginApproval Approval = new("https://example.test:8443", "Account&<b>demo</b>", "demo\u202Euser");

    internal static void Register()
    {
        TestRunner.Add("browser-approval/show-claimed-origin-and-exclude-capture", CaptureAndText);
        TestRunner.Add("browser-approval/explicit-allow-through-foreground-owner", Allow);
        TestRunner.Add("browser-approval/default-enter-cancels", DefaultEnter);
        TestRunner.Add("browser-approval/refuse-hidden-owner", HiddenOwner);
        TestRunner.Add("browser-approval/connection-cancel-clears-and-closes", () => Cancel(lockSession: false));
        TestRunner.Add("browser-approval/session-lock-clears-and-closes", () => Cancel(lockSession: true));
        TestRunner.Add("browser-approval/two-minute-deadline-closes-prompt", Timeout);
        TestRunner.Add("browser-approval/cancellation-after-click-denies-result", LateCancel);
        TestRunner.Add("browser-approval/reject-ambiguous-context-before-show", InvalidContext);
        TestRunner.Add("browser-approval/trusted-confirmation-precedes-record-pin", ControllerApproval);
    }

    private static void Interactive()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Browser approval requires an interactive Windows test desktop.");
        SessionSecurity.Unlock(() => { });
    }

    private static IEnumerable<Control> Descendants(Control control) =>
        control.Controls.Cast<Control>().SelectMany(child => new[] { child }.Concat(Descendants(child)));

    private static void CaptureAndText()
    {
        Interactive();
        using var dialog = new BrowserFillApprovalForm(Approval, "Test Chrome", Extension, default);
        dialog.Show();
        Application.DoEvents();
        Assert.True(GetWindowDisplayAffinity(dialog.Handle, out uint affinity), "Capture affinity could not be queried.");
        Assert.Equal(0x11u, affinity);
        var fields = Descendants(dialog).OfType<TextBox>().ToArray();
        Assert.Equal(5, fields.Length);
        Assert.True(fields.All(field => field.ReadOnly && field.RightToLeft == RightToLeft.No), "Approval detail fields can be edited or redirected.");
        Assert.Equal(Approval.ClaimedOrigin, fields.Single(field => field.AccessibleName == "Website claimed by paired browser").Text);
        Assert.Equal(Approval.Name, fields.Single(field => field.AccessibleName == "Credential").Text);
        Assert.Equal("demo\\u{202E}user", fields.Single(field => field.AccessibleName == "Username").Text);
        Assert.Null(dialog.AcceptButton, "Enter must not be bound to Allow fill.");
        Assert.Equal("Cancel", ((Button)dialog.CancelButton!).Text);
        typeof(Control).GetMethod("RecreateHandle", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(dialog, null);
        Application.DoEvents();
        Assert.True(GetWindowDisplayAffinity(dialog.Handle, out affinity), "Recreated affinity could not be queried.");
        Assert.Equal(0x11u, affinity);
        dialog.AbortSecret();
        Assert.True(fields.All(field => field.Text.Length == 0), "Canceled approval retained metadata in controls.");
    }

    private static bool ConfirmWithAction(Action<BrowserFillApprovalForm> act, CancellationToken token = default,
        BrowserLoginApproval? approval = null)
    {
        using var owner = new Form { Text = "Vaultee synthetic owner", ClientSize = new Size(300, 200) };
        owner.Show();
        owner.Activate();
        Application.DoEvents();
        using var timer = new System.Windows.Forms.Timer { Interval = 20 };
        var elapsed = Stopwatch.StartNew();
        Exception? failure = null;
        timer.Tick += (_, _) =>
        {
            var dialog = owner.OwnedForms.OfType<BrowserFillApprovalForm>().SingleOrDefault();
            if (dialog is null || !dialog.Visible) return;
            if (elapsed.Elapsed > TimeSpan.FromSeconds(5))
            {
                failure = new TestFailureException("The approval did not become ready in time.");
                dialog.AbortSecret();
                timer.Stop();
                return;
            }
            timer.Stop();
            try { act(dialog); }
            catch (Exception error) { failure = error; dialog.AbortSecret(); }
        };
        timer.Start();
        bool approved = BrowserFillApprovalForm.Confirm(owner, approval ?? Approval, "Test Chrome", Extension, token);
        if (failure is not null) throw new TestFailureException("The approval interaction failed: " + failure.GetType().Name);
        return approved;
    }

    private static void Allow()
    {
        Interactive();
        Assert.True(ConfirmWithAction(dialog => Descendants(dialog).OfType<Button>().Single(button => button.Name == "AllowFill").PerformClick()),
            "An explicit Allow fill did not approve.");
    }

    private static void DefaultEnter()
    {
        Interactive();
        using var dialog = new BrowserFillApprovalForm(Approval, "Test Chrome", Extension, default);
        dialog.Shown += (_, _) => typeof(Form).GetMethod("ProcessDialogKey", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(dialog, [Keys.Enter]);
        Assert.Equal(DialogResult.Cancel, dialog.ShowDialog());
        Assert.False(dialog.Approved, "Default Enter approved a credential release.");
    }

    private static void HiddenOwner()
    {
        Interactive();
        using var owner = new Form();
        Assert.Throws<InvalidOperationException>(() => BrowserFillApprovalForm.Confirm(owner, Approval, "Test Chrome", Extension, default));
    }

    private static void Cancel(bool lockSession)
    {
        Interactive();
        using var connection = new CancellationTokenSource();
        using var dialog = new BrowserFillApprovalForm(Approval, "Test Chrome", Extension, connection.Token);
        dialog.Show();
        Application.DoEvents();
        var fields = Descendants(dialog).OfType<TextBox>().ToArray();
        try
        {
            Task.Run(() => { if (lockSession) SessionSecurity.Lock(); else connection.Cancel(); }).GetAwaiter().GetResult();
            Application.DoEvents();
            Assert.False(dialog.Visible, "Invalidated approval remained visible.");
            Assert.False(dialog.Approved, "Invalidation left the approval accepted.");
            Assert.True(fields.All(field => field.Text.Length == 0), "Invalidated approval retained metadata.");
        }
        finally { if (lockSession) SessionSecurity.Unlock(() => { }); }
    }

    private static void Timeout()
    {
        Interactive();
        var clock = new ManualClock();
        using var dialog = new BrowserFillApprovalForm(Approval, "Test Chrome", Extension, default, clock);
        dialog.Show();
        Application.DoEvents();
        clock.Advance(TimeSpan.FromSeconds(119));
        Application.DoEvents();
        Assert.True(dialog.Visible, "The approval expired before its deadline.");
        clock.Advance(TimeSpan.FromSeconds(1));
        Application.DoEvents();
        Assert.False(dialog.Visible, "The two-minute deadline did not close approval.");
        Assert.False(dialog.Approved, "An expired prompt remained approved.");
    }

    private static void LateCancel()
    {
        Interactive();
        using var connection = new CancellationTokenSource();
        Assert.Throws<OperationCanceledException>(() => ConfirmWithAction(dialog =>
        {
            dialog.FormClosed += (_, _) => connection.Cancel();
            Descendants(dialog).OfType<Button>().Single(button => button.Name == "AllowFill").PerformClick();
        }, connection.Token));
    }

    private static void InvalidContext()
    {
        Interactive();
        Assert.Throws<InvalidDataException>(() => new BrowserFillApprovalForm(Approval with { ClaimedOrigin = "https://example.test/path" }, "Test Chrome", Extension, default));
        Assert.Throws<InvalidDataException>(() => new BrowserFillApprovalForm(Approval with { ClaimedOrigin = null! }, "Test Chrome", Extension, default));
        Assert.Throws<InvalidDataException>(() => new BrowserFillApprovalForm(Approval, "Test\u202EChrome", Extension, default));
        Assert.Throws<InvalidDataException>(() => new BrowserFillApprovalForm(Approval with { Username = new string('x', 1025) }, "Test Chrome", Extension, default));
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        Assert.Throws<OperationCanceledException>(() => new BrowserFillApprovalForm(Approval, "Test Chrome", Extension, canceled.Token));
    }

    private static void ControllerApproval()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.Settings.PinCacheMinutes = 0;
        fixture.Add("Selected account");
        bool confirmed = false;
        int pins = 0;
        fixture.Controller.PinPrompt = _ =>
        {
            Assert.True(confirmed, "Record PIN input preceded explicit desktop approval.");
            Assert.False(Application.OpenForms.OfType<BrowserFillApprovalForm>().Any(), "Approval was still open during PIN authorization.");
            pins++;
            return Vaultee.Core.Crypto.SecretBuffer.FromText("123456");
        };
        var context = new BrowserLoginContext(7, 0, "document-1", "https://example.test");
        var selection = AppController.CreateBrowserSelection(fixture.Controller.Store.Load().Identity.VaultId, default);
        var choice = fixture.Controller.FindBrowserLogins(selection, context).Single();
        using var lease = fixture.Controller.Lease.Acquire();
        using var material = fixture.Controller.AuthorizeBrowserLogin(selection, choice.Handle, context, lease, approval =>
        {
            confirmed = ConfirmWithAction(dialog =>
            {
                var origin = Descendants(dialog).OfType<TextBox>().Single(field => field.AccessibleName == "Website claimed by paired browser");
                Assert.Equal(context.Origin, origin.Text);
                Descendants(dialog).OfType<Button>().Single(button => button.Name == "AllowFill").PerformClick();
            }, approval: approval);
            return confirmed;
        }, () => { });
        Assert.Equal(1, pins);
        Assert.True(material.Password.Span.SequenceEqual("synthetic-password"u8), "Trusted approval opened the wrong credential.");
    }

    private sealed class ManualClock : TimeProvider
    {
        private ManualTimer? timer;
        private TimeSpan elapsed;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            timer = new ManualTimer(callback, state, () => elapsed, dueTime);
        internal void Advance(TimeSpan amount) { elapsed += amount; timer?.FireIfDue(elapsed); }

        private sealed class ManualTimer(TimerCallback callback, object? state, Func<TimeSpan> now, TimeSpan due) : ITimer
        {
            private TimeSpan? deadline = now() + due;
            public bool Change(TimeSpan dueTime, TimeSpan period) { deadline = dueTime == global::System.Threading.Timeout.InfiniteTimeSpan ? null : now() + dueTime; return true; }
            internal void FireIfDue(TimeSpan elapsed)
            {
                if (deadline is not { } target || elapsed < target) return;
                deadline = null;
                callback(state);
            }
            public void Dispose() => deadline = null;
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }

    [DllImport("user32.dll")] private static extern bool GetWindowDisplayAffinity(IntPtr window, out uint affinity);
}
