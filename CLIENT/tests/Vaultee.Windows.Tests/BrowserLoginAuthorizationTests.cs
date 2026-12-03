using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserLoginAuthorizationTests
{
    private static readonly BrowserLoginContext Context = new(7, 0, "document-1", "https://example.test");

    internal static void Register()
    {
        TestRunner.Add("browser-authorize/confirm-every-access-with-cached-pin", () => Success(cached: true));
        TestRunner.Add("browser-authorize/disabled-cache-requires-each-pin", () => Success(cached: false));
        TestRunner.Add("browser-authorize/decline-consumes-handle-before-pin", Decline);
        TestRunner.Add("browser-authorize/stale-record-never-reaches-approval", ChangedRecord);
        TestRunner.Add("browser-authorize/lock-during-approval-denies-open", LockDuringApproval);
        TestRunner.Add("browser-authorize/revocation-during-pin-denies-material", RevokeDuringPin);
        TestRunner.Add("browser-authorize/reconnect-preserves-persistent-pin-failures", PersistentFailures);
    }

    private static BrowserLoginSelection Selection(WorkflowTests.Fixture fixture) =>
        AppController.CreateBrowserSelection(fixture.Controller.Store.Load().Identity.VaultId, default);

    private static void Success(bool cached)
    {
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.Settings.PinCacheMinutes = cached ? 5 : 0;
        fixture.Add("Unselected");
        string id = fixture.Add("Selected");
        byte[] before = fixture.Disk();
        int prompts = 0;
        int approvals = 0;
        fixture.Controller.PinPrompt = name =>
        {
            Assert.Equal("Selected", name);
            prompts++;
            return SecretBuffer.FromText("123456");
        };
        var selection = Selection(fixture);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var choice = fixture.Controller.FindBrowserLogins(selection, Context).Single(item => item.Name == "Selected");
            using var lease = fixture.Controller.Lease.Acquire();
            var material = fixture.Controller.AuthorizeBrowserLogin(selection, choice.Handle, Context, lease, approval =>
            {
                Assert.Equal(Context.Origin, approval.ClaimedOrigin);
                Assert.Equal("Selected", approval.Name);
                Assert.Equal("synthetic-user", approval.Username);
                approvals++;
                return true;
            }, () => { });
            try
            {
                Assert.Equal(id, material.Binding.RecordId);
                Assert.Equal("synthetic-user", material.Username);
                Assert.True(material.Password.Span.SequenceEqual("synthetic-password"u8), "The selected password changed.");
            }
            finally { material.Dispose(); }
            Assert.True(material.Password.IsClosed, "Selected password storage was not disposed.");
        }
        Assert.Equal(2, approvals);
        Assert.Equal(cached ? 0 : 2, prompts);
        fixture.Unchanged(before);
    }

    private static void Decline()
    {
        using var fixture = new WorkflowTests.Fixture();
        fixture.Add();
        fixture.Controller.PinPrompt = _ => throw new TestFailureException("A declined fill prompted for a PIN.");
        var selection = Selection(fixture);
        var choice = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        using var lease = fixture.Controller.Lease.Acquire();
        Assert.Throws<OperationCanceledException>(() => fixture.Controller.AuthorizeBrowserLogin(
            selection, choice.Handle, Context, lease, _ => false, () => { }));
        Assert.Throws<InvalidOperationException>(() => selection.Consume(choice.Handle, Context));
    }

    private static void ChangedRecord()
    {
        using var fixture = new WorkflowTests.Fixture();
        string id = fixture.Add();
        var selection = Selection(fixture);
        var choice = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        fixture.Controller.StageSave(WorkflowTests.Fixture.Input(id, "Changed"));
        using var lease = fixture.Controller.Lease.Acquire();
        Assert.Throws<InvalidOperationException>(() => fixture.Controller.AuthorizeBrowserLogin(
            selection, choice.Handle, Context, lease,
            _ => throw new TestFailureException("A stale record reached approval."), () => { }));
    }

    private static void LockDuringApproval()
    {
        using var fixture = new WorkflowTests.Fixture();
        fixture.Add();
        fixture.Controller.PinPrompt = _ => throw new TestFailureException("Lock did not prevent record PIN input.");
        var selection = Selection(fixture);
        var choice = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        using var lease = fixture.Controller.Lease.Acquire();
        try
        {
            Assert.Throws<OperationCanceledException>(() => fixture.Controller.AuthorizeBrowserLogin(
                selection, choice.Handle, Context, lease, _ => { SessionSecurity.Lock(); return true; }, () => { }));
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static void RevokeDuringPin()
    {
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.Settings.PinCacheMinutes = 0;
        fixture.Add();
        byte[] before = fixture.Disk();
        bool authorized = true;
        bool pinRequested = false;
        fixture.Controller.PinPrompt = _ =>
        {
            pinRequested = true;
            authorized = false;
            return SecretBuffer.FromText("123456");
        };
        var selection = Selection(fixture);
        var choice = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        using var lease = fixture.Controller.Lease.Acquire();
        Assert.Throws<InvalidOperationException>(() => fixture.Controller.AuthorizeBrowserLogin(
            selection, choice.Handle, Context, lease, _ => true, () =>
            {
                if (!authorized) throw new InvalidOperationException("Synthetic peer revoked.");
            }));
        Assert.True(pinRequested, "The test did not reach record PIN authorization.");
        fixture.Unchanged(before);
    }

    private static void PersistentFailures()
    {
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.Settings.PinCacheMinutes = 0;
        string id = fixture.Add();
        string vault = fixture.Controller.Store.Load().Identity.VaultId;
        byte[] before = fixture.Disk();
        fixture.Controller.PinPrompt = _ => SecretBuffer.FromText("654321");
        for (int attempt = 0; attempt < 5; attempt++)
        {
            // A new connection/selection cannot replace persistent retry state.
            var selection = Selection(fixture);
            var choice = fixture.Controller.FindBrowserLogins(selection, Context).Single();
            using var lease = fixture.Controller.Lease.Acquire();
            void Open() => fixture.Controller.AuthorizeBrowserLogin(selection, choice.Handle, Context, lease, _ => true, () => { });
            if (attempt < 4) Assert.Throws<VaultPinException>(Open);
            else Assert.Throws<VaultPinLockoutException>(Open);
        }
        var reopened = new PinLockoutStore(fixture.Controller.PinLockout.FilePath, fixture.Protector);
        var failure = Assert.Throws<VaultPinLockoutException>(() => reopened.RequireNotLocked(vault, id));
        Assert.Equal(5, failure.FailedAttempts);
        fixture.Unchanged(before);
    }
}
