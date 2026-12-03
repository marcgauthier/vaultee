using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserIntegrationServiceTests
{
    internal static void Register()
    {
        TestRunner.Add("browser-integration/opt-in-default-off", OptInDefaultOff);
        TestRunner.Add("browser-integration/enabled-without-store-ids-fail-closed", NoStoreIdsFailClosed);
        TestRunner.Add("browser-integration/rate-limiter-bounds-peers", RateLimiterBounds);
        TestRunner.Add("browser-integration/review-gate-peek-preserves-one-use-consume", PeekPreservesConsume);
    }

    private static void OptInDefaultOff()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        Assert.False(fixture.Controller.Settings.BrowserIntegrationEnabled, "Browser opt-in is on by default.");
        fixture.Controller.BrowserService.Refresh();
        Assert.False(fixture.Controller.BrowserService.IsRunning, "Integration runs while disabled.");
        Assert.True(fixture.Controller.BrowserService.StatusText.Contains("disabled", StringComparison.OrdinalIgnoreCase),
            "Status does not report disabled integration.");
    }

    private static void NoStoreIdsFailClosed()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.Settings.BrowserIntegrationEnabled = true;
        fixture.Controller.BrowserService.Refresh();
        // Test builds carry no production store IDs, so the normal listener
        // must refuse to start rather than fall back to development IDs.
        Assert.False(fixture.Controller.BrowserService.IsRunning, "Integration runs with no authorized extension.");
        if (BrowserIntegrationPolicy.ProductionIds.Count == 0 && BrowserIntegrationPolicy.IsEffectivelyEnabled(true))
            Assert.True(fixture.Controller.BrowserService.StatusText.Contains("no store extension ID", StringComparison.OrdinalIgnoreCase),
                "Status does not explain the missing store authorization: " + fixture.Controller.BrowserService.StatusText);
    }

    private static void RateLimiterBounds()
    {
        var clock = new ManualClock();
        var limiter = new BrowserRateLimiter(perPeerPerMinute: 2, globalPerMinute: 3, clock);
        Assert.True(limiter.TryAdmit("peer-a"), "First peer admission rejected.");
        Assert.True(limiter.TryAdmit("peer-a"), "Second peer admission rejected.");
        Assert.False(limiter.TryAdmit("peer-a"), "Per-peer limit not enforced.");
        Assert.True(limiter.TryAdmit("peer-b"), "Second peer rejected below global limit.");
        Assert.False(limiter.TryAdmit("peer-c"), "Global limit not enforced.");
        clock.Ticks += 61 * TimeSpan.TicksPerSecond;
        Assert.True(limiter.TryAdmit("peer-a"), "Window did not slide for peer-a.");
        Assert.True(limiter.TryAdmit("peer-c"), "Window did not slide for peer-c.");
    }

    private static void PeekPreservesConsume()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        string record = fixture.Add("Demo");
        var context = new BrowserLoginContext(7, 0, "abc", "https://example.test");
        using var operation = SessionSecurity.BeginOperation(out var session);
        var selection = new BrowserLoginSelection(fixture.Controller.Store.Load().Identity.VaultId, session);
        var choice = fixture.Controller.FindBrowserLogins(selection, context).Single();
        // The review-gate path validates without consuming.
        fixture.Controller.ValidateBrowserSelection(selection, choice.Handle, context);
        fixture.Controller.ValidateBrowserSelection(selection, choice.Handle, context);
        // The future dispatcher still consumes exactly once.
        var binding = selection.Consume(choice.Handle, context);
        Assert.Equal(record, binding.RecordId);
        Assert.Throws<InvalidOperationException>(() => selection.Consume(choice.Handle, context));
    }

    private sealed class ManualClock : TimeProvider
    {
        internal long Ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Ticks;
    }
}
