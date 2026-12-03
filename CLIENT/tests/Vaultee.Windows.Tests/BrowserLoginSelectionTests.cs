using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserLoginSelectionTests
{
    private static readonly BrowserLoginContext Context = new(7, 0, "document-1", "https://example.test");

    internal static void Register()
    {
        TestRunner.Add("browser-lookup/exact-origin-and-signed-password-metadata", ExactOrigin);
        TestRunner.Add("browser-lookup/handle-is-bound-and-atomic", ScopedHandle);
        TestRunner.Add("browser-lookup/refuse-expired-or-changed-record", StaleHandle);
    }

    private static string Save(WorkflowTests.Fixture fixture, string name, string url)
    {
        string id = Guid.NewGuid().ToString("N");
        var input = WorkflowTests.Fixture.Input(id, name);
        input.Url = url;
        fixture.Controller.StageSave(input);
        return id;
    }

    private static void ExactOrigin()
    {
        using var fixture = new WorkflowTests.Fixture();
        Save(fixture, "Match", "HTTPS://EXAMPLE.TEST:443/login?synthetic=1");
        Save(fixture, "Suffix", "https://example.test.evil.test");
        Save(fixture, "Port", "https://example.test:8443");
        fixture.Add("Private note", note: true);
        fixture.Controller.PinPrompt = _ => throw new InvalidOperationException("Metadata lookup requested a PIN.");

        var selection = AppController.CreateBrowserSelection(fixture.Controller.Store.Load().Identity.VaultId, default);
        var match = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        Assert.Equal("Match", match.Name);
        Assert.Equal("synthetic-user", match.Username);
        Assert.Throws<InvalidDataException>(() => fixture.Controller.FindBrowserLogins(selection, Context with { FrameId = 1 }));
        Assert.Throws<InvalidDataException>(() => fixture.Controller.FindBrowserLogins(selection, Context with { Origin = "https://example.test/login" }));
        Assert.Throws<InvalidDataException>(() => fixture.Controller.FindBrowserLogins(selection, Context with { Origin = "https://xn--abc.example" }));
        var wrongVault = AppController.CreateBrowserSelection(Guid.NewGuid().ToString("N"), default);
        Assert.Throws<InvalidOperationException>(() => fixture.Controller.FindBrowserLogins(wrongVault, Context));
        var vault = fixture.Controller.Store.Load();
        vault.RevokedKeys.Add(vault.Records.First().Signature!.KeyId);
        Assert.Equal(0, selection.Find(vault, Context).Count);
    }

    private static void ScopedHandle()
    {
        using var fixture = new WorkflowTests.Fixture();
        string record = fixture.Add("Account");
        using var connection = new CancellationTokenSource();
        string vaultId = fixture.Controller.Store.Load().Identity.VaultId;
        var selection = AppController.CreateBrowserSelection(vaultId, connection.Token);
        var unrelated = AppController.CreateBrowserSelection(vaultId, default);
        var first = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        Assert.Throws<InvalidOperationException>(() => unrelated.Consume(first.Handle, Context));
        Assert.Throws<InvalidOperationException>(() => selection.Consume(first.Handle, Context with { DocumentId = "document-2" }));
        Assert.Throws<InvalidOperationException>(() => selection.Consume(first.Handle, Context with { TabId = 9 }));
        Assert.Throws<InvalidOperationException>(() => selection.Consume(first.Handle, Context with { Origin = "https://sub.example.test" }));
        var binding = selection.Consume(first.Handle, Context);
        Assert.Equal(record, binding.RecordId);
        Assert.Throws<InvalidOperationException>(() => selection.Consume(first.Handle, Context));

        var second = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        int accepted = 0;
        Parallel.Invoke(Consume, Consume);
        Assert.Equal(1, accepted);
        var third = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        connection.Cancel();
        Assert.Throws<OperationCanceledException>(() => selection.Consume(third.Handle, Context));
        Assert.Throws<OperationCanceledException>(() => binding.RequireCurrent(fixture.Controller.Store.Load()));

        void Consume()
        {
            try { selection.Consume(second.Handle, Context); }
            catch (InvalidOperationException) { return; }
            Interlocked.Increment(ref accepted);
        }
    }

    private static void StaleHandle()
    {
        using var fixture = new WorkflowTests.Fixture();
        string id = fixture.Add("Account");
        var clock = new ManualClock();
        var selection = new BrowserLoginSelection(fixture.Controller.Store.Load().Identity.VaultId, SessionSecurity.OperationToken, clock);
        var first = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        clock.Ticks += TimeSpan.TicksPerMinute;
        Assert.Throws<InvalidOperationException>(() => selection.Consume(first.Handle, Context));
        var second = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        selection.Invalidate();
        Assert.Throws<InvalidOperationException>(() => selection.Consume(second.Handle, Context));
        var third = fixture.Controller.FindBrowserLogins(selection, Context).Single();
        var binding = selection.Consume(third.Handle, Context);
        Assert.Equal(id, binding.RequireCurrent(fixture.Controller.Store.Load()).RecordId);

        var changed = fixture.Controller.Store.Load();
        changed.Records.Single().Metadata.Username = "other-user";
        Assert.Throws<InvalidOperationException>(() => binding.RequireCurrent(changed));
        changed = fixture.Controller.Store.Load();
        changed.Identity.VaultId = Guid.NewGuid().ToString("N");
        Assert.Throws<InvalidOperationException>(() => binding.RequireCurrent(changed));
    }

    private sealed class ManualClock : TimeProvider
    {
        internal long Ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Ticks;
    }
}
