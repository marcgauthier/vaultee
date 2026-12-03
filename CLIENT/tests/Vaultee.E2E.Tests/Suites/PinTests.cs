using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Record PIN change and wrong-PIN rejection with real typing. Updates
// the shared PIN map so later transfer scenarios stay in sync.
internal static class PinTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/pin-change", ChangePin);
        TestRunner.Add("e2e/pin-view-wrong-rejected", ViewWrongRejected);
    }

    private static void ChangePin()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Change PIN…");
        var open = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(open, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var create = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(create, E2EContext.RecordPinNew);
        Thread.Sleep(500);
        E2EContext.RecordPins[E2EContext.RecordNameA] = E2EContext.RecordPinNew;

        // The new PIN opens the record.
        var live = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(live, E2EContext.RecordNameA);
        UiQuery.MenuClick(live, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPinNew);
        var view = UiQuery.FindWindow("View password", Step);
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");
    }

    private static void ViewWrongRejected()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        UiQuery.TypeInto(pin, "Record PIN", E2EContext.WrongPin, Step);
        Thread.Sleep(4000);
        Assert.True(UiQuery.TryFindWindow("Record PIN required") is not null,
            "Wrong record PIN opened the record.");
        Assert.True(UiQuery.TryFindWindow("View password") is null,
            "View opened with a wrong PIN.");
        NativeInput.Key(NativeInput.VK_ESCAPE);
        if (!UiQuery.WaitClosed(pin, Step))
            throw new InvalidOperationException("PIN dialog did not close on Escape.");
        Thread.Sleep(500);
    }
}
