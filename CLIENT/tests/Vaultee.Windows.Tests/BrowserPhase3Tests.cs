using System.Security.Cryptography;
using System.Text;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserPhase3Tests
{
    internal static void Register()
    {
        TestRunner.Add("browser-phase3/staging-binds-expiry-and-context", Staging);
        TestRunner.Add("browser-phase3/generate-authorizes-and-stages", Generate);
        TestRunner.Add("browser-phase3/generate-decline-and-policy", GenerateNegative);
        TestRunner.Add("browser-phase3/save-creates-and-detects-duplicate", Save);
        TestRunner.Add("browser-phase3/save-decline-and-refusal", SaveNegative);
        TestRunner.Add("browser-phase3/update-checks-seal-cas-and-idempotence", Update);
        TestRunner.Add("browser-phase3/secret-command-rate-limits", SecretLimits);
    }

    private static readonly BrowserCommandContext Context = new(7, "abc", "https://example.test");

    private static void Staging()
    {
        var clock = new ManualClock();
        using var staging = new BrowserPasswordStaging(clock);
        using var session = new CancellationTokenSource();
        using var authz = new CancellationTokenSource();
        var binding = new BrowserStagingBinding("vault", "https://example.test", 7, "abc", null, 0, null, session.Token, authz.Token);
        using var password = SecretBuffer.FromText("candidate-password");
        Assert.True(staging.TryStage(password, binding), "Staging rejected an empty slot.");
        Assert.False(staging.TryStage(password, binding), "Staging accepted a second candidate.");
        Assert.False(staging.TryTake(binding with { DocumentId = "other" }, out _), "Mismatched take succeeded.");
        Assert.False(staging.TryTake(binding, out _), "Consumed candidate was takeable twice.");
        Assert.True(staging.TryStage(password, binding), "Staging rejected after take.");
        clock.Ticks += 121 * TimeSpan.TicksPerSecond;
        Assert.False(staging.TryTake(binding, out _), "Expired candidate was takeable.");
        Assert.True(staging.TryStage(password, binding), "Staging rejected after expiry.");
        session.Cancel();
        try { staging.TryTake(binding, out _); }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("Take survived session cancellation.");
    }

    private static void Generate()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        using var lease = fixture.Controller.Lease.Acquire();
        using var staging = new BrowserPasswordStaging();
        using var authz = new CancellationTokenSource();
        var request = new BrowserGenerateRequest(RandomNumberGenerator.GetBytes(16), Context, 24, 0x0F);
        using var material = fixture.Controller.AuthorizeBrowserGenerate(request, lease, staging,
            approval => approval is { Length: 24, ClassMask: 0x0F, ClaimedOrigin: "https://example.test" },
            () => { }, authz.Token);
        string generated = Encoding.UTF8.GetString(material.Span);
        Assert.True(generated.Length == 24, "Generated length wrong.");
        Assert.True(generated.Any(char.IsUpper) && generated.Any(char.IsLower) &&
            generated.Any(char.IsDigit) && generated.Any(ch => PasswordGenerator.SpecialChars.Contains(ch)),
            "Generated password misses a class.");
        var binding = new BrowserStagingBinding(fixture.Controller.Store.Load().Identity.VaultId,
            "https://example.test", 7, "abc", null, 0, null, SessionSecurity.OperationToken, authz.Token);
        Assert.True(staging.TryTake(binding, out var staged), "Staged candidate missing.");
        using (staged) Assert.True(staged.Span.SequenceEqual(material.Span), "Staged copy differs.");
    }

    private static void GenerateNegative()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        using var lease = fixture.Controller.Lease.Acquire();
        using var staging = new BrowserPasswordStaging();
        using var authz = new CancellationTokenSource();
        var request = new BrowserGenerateRequest(RandomNumberGenerator.GetBytes(16), Context, 24, 0x0F);
        Assert.Throws<OperationCanceledException>(() => fixture.Controller.AuthorizeBrowserGenerate(
            request, lease, staging, _ => false, () => { }, authz.Token));
        var bad = new BrowserGenerateRequest(RandomNumberGenerator.GetBytes(16), Context, 8, 0x0F);
        Assert.Throws<InvalidDataException>(() => fixture.Controller.AuthorizeBrowserGenerate(
            bad, lease, staging, _ => true, () => { }, authz.Token));
    }

    private static void Save()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        using var lease = fixture.Controller.Lease.Acquire();
        var request = new BrowserSaveRequest(RandomNumberGenerator.GetBytes(16), Context, "New login",
            "new-user", "new-password-00"u8.ToArray());
        byte created = fixture.Controller.AuthorizeBrowserSave(request, lease, proposal =>
        {
            Assert.Equal("https://example.test", proposal.ClaimedOrigin);
            var input = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "New login");
            input.Url = "https://example.test";
            input.Username = "new-user";
            input.PasswordUtf8 = SecretBuffer.FromText("new-password-00");
            return input;
        }, () => { });
        Assert.Equal((byte)0, created);
        var saved = fixture.Controller.Store.Load().Records.Single(r => r.Metadata.Username == "new-user");
        Assert.Equal("https://example.test", saved.Metadata.Url);
        var duplicate = new BrowserSaveRequest(RandomNumberGenerator.GetBytes(16), Context, "New login",
            "new-user", "other-password"u8.ToArray());
        byte dupe = fixture.Controller.AuthorizeBrowserSave(duplicate, lease, _ =>
        {
            var input = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "New login");
            input.Url = "https://example.test";
            input.Username = "new-user";
            return input;
        }, () => { });
        Assert.Equal((byte)1, dupe);
        Assert.Equal(1, fixture.Controller.Store.Load().Records.Count(r => r.Metadata.Username == "new-user"));
    }

    private static void SaveNegative()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        using var lease = fixture.Controller.Lease.Acquire();
        var request = new BrowserSaveRequest(RandomNumberGenerator.GetBytes(16), Context, "N", "u", "p"u8.ToArray());
        Assert.Throws<OperationCanceledException>(() => fixture.Controller.AuthorizeBrowserSave(
            request, lease, _ => null, () => { }));
        byte refused = fixture.Controller.AuthorizeBrowserSave(request, lease, _ =>
        {
            var input = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "N");
            input.Url = "https://example.test/path?query=1";
            return input;
        }, () => { });
        Assert.Equal((byte)2, refused);
    }

    private static void Update()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        string id = fixture.Add("Account");
        var completed = new BrowserCompletedUpdates();
        var loginContext = new BrowserLoginContext(7, 0, "abc", "https://example.test");
        string vaultId = fixture.Controller.Store.Load().Identity.VaultId;
        using var operation = SessionSecurity.BeginOperation(out var session);
        var selection = new BrowserLoginSelection(vaultId, session);
        string handle = fixture.Controller.FindBrowserLogins(selection, loginContext).Single().Handle;
        var request = new BrowserUpdateRequest(RandomNumberGenerator.GetBytes(16), Context, handle,
            "rotated-password-0"u8.ToArray());
        byte updated;
        using (var lease = fixture.Controller.Lease.Acquire())
        {
            updated = fixture.Controller.AuthorizeBrowserUpdate(selection, request, lease, completed, _ =>
            {
                var input = WorkflowTests.Fixture.Input(id, "Account");
                input.Url = "https://example.test";
                input.Username = "synthetic-user";
                input.PasswordUtf8 = SecretBuffer.FromText("rotated-password-0");
                input.PinUtf8 = SecretBuffer.FromText("123456");
                return input;
            }, () => { });
        }
        Assert.Equal((byte)0, updated);
        var rotated = fixture.Controller.Store.Load().Records.Single(r => r.RecordId == id);
        Assert.Equal(2UL, rotated.RecordVersion);
        Assert.Equal("rotated-password-0", fixture.Password(id));
        // Same live-session request ID succeeds idempotently without a second write.
        byte replayed;
        using (var lease = fixture.Controller.Lease.Acquire())
        {
            replayed = fixture.Controller.AuthorizeBrowserUpdate(selection, request, lease, completed, _ =>
                throw new InvalidOperationException("Idempotent retry re-executed."), () => { });
        }
        Assert.Equal((byte)0, replayed);
        Assert.Equal(2UL, fixture.Controller.Store.Load().Records.Single(r => r.RecordId == id).RecordVersion);
        // A foreign handle resolves to stale instead of authorizing.
        var foreign = new BrowserUpdateRequest(RandomNumberGenerator.GetBytes(16), Context, new string('1', 32),
            "foreign-password-0"u8.ToArray());
        var foreignSelection = new BrowserLoginSelection(vaultId, session);
        fixture.Controller.FindBrowserLogins(foreignSelection, loginContext).Single();
        byte foreignResult;
        using (var lease = fixture.Controller.Lease.Acquire())
        {
            foreignResult = fixture.Controller.AuthorizeBrowserUpdate(foreignSelection, foreign, lease,
                new BrowserCompletedUpdates(), _ => throw new InvalidOperationException("Foreign handle reviewed."), () => { });
        }
        Assert.Equal((byte)1, foreignResult);
        // Concurrent edit during review loses compare-and-swap deterministically.
        var raceSelection = new BrowserLoginSelection(vaultId, session);
        string raceHandle = fixture.Controller.FindBrowserLogins(raceSelection, loginContext).Single().Handle;
        var race = new BrowserUpdateRequest(RandomNumberGenerator.GetBytes(16), Context, raceHandle,
            "race-password-00"u8.ToArray());
        byte stale;
        using (var lease = fixture.Controller.Lease.Acquire())
        {
            stale = fixture.Controller.AuthorizeBrowserUpdate(raceSelection, race, lease, new BrowserCompletedUpdates(), _ =>
            {
                var concurrent = WorkflowTests.Fixture.Input(id, "Account");
                concurrent.Url = "https://example.test";
                concurrent.PasswordUtf8 = SecretBuffer.FromText("concurrent-write");
                fixture.Controller.StageSave(concurrent);
                var input = WorkflowTests.Fixture.Input(id, "Account");
                input.Url = "https://example.test";
                input.PasswordUtf8 = SecretBuffer.FromText("race-password-00");
                input.PinUtf8 = SecretBuffer.FromText("123456");
                return input;
            }, () => { });
        }
        Assert.Equal((byte)1, stale);
        Assert.Equal("concurrent-write", fixture.Password(id));
    }

    private static void SecretLimits()
    {
        var clock = new ManualClock();
        var limiter = BrowserRateLimiter.SecretCommands(clock);
        Assert.True(limiter.TryAdmit("peer-a"), "First secret admission rejected.");
        Assert.True(limiter.TryAdmit("peer-a"), "Second secret admission rejected.");
        Assert.True(limiter.TryAdmit("peer-a"), "Third secret admission rejected.");
        Assert.False(limiter.TryAdmit("peer-a"), "Secret per-peer limit not enforced.");
        clock.Ticks += 61 * TimeSpan.TicksPerSecond;
        Assert.True(limiter.TryAdmit("peer-a"), "Secret window did not slide.");
    }

    private sealed class ManualClock : TimeProvider
    {
        internal long Ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Ticks;
    }
}
