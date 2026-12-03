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
        TestRunner.Add("e2e/pin-lockout-after-five-failures", LockoutAfterFiveFailures);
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
        if (!UiQuery.WaitClosed(pin, Step))
            throw new InvalidOperationException("PIN dialog did not submit.");
        string error = VaultFlows.ReadMessageText("Vaultee", main);
        Assert.True(error.StartsWith("The operation could not complete safely.", StringComparison.Ordinal),
            "Wrong PIN showed an unexpected error.");
        VaultFlows.AnswerMessageExcluding("Vaultee", "OK", main);
        Assert.True(UiQuery.TryFindWindow("View password") is null,
            "View opened with a wrong PIN.");
        Thread.Sleep(500);
    }

    private static void LockoutAfterFiveFailures()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", E2EContext.LockoutName, Step);
        UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        var create = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(create, E2EContext.LockoutPin);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close.");

        for (int attempt = 0; attempt < 4; attempt++)
        {
            var live = VaultFlows.MainWindow();
            VaultFlows.SelectListItem(live, E2EContext.LockoutName);
            UiQuery.MenuClick(live, "Items", "View");
            var pin = UiQuery.FindWindow("Record PIN required", Step);
            UiQuery.TypeInto(pin, "Record PIN", E2EContext.WrongPin, Step);
            if (!UiQuery.WaitClosed(pin, Step))
                throw new InvalidOperationException("PIN dialog did not submit.");
            VaultFlows.AnswerMessageExcluding("Vaultee", "OK", live);
            Assert.True(UiQuery.TryFindWindow("View password") is null,
                $"Wrong PIN #{attempt + 1} opened the record.");
            Thread.Sleep(500);
        }

        // The fifth failure trips the persistent lockout instead of the
        // generic error: the lockout warning names 5 failed attempts.
        var locked = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(locked, E2EContext.LockoutName);
        UiQuery.MenuClick(locked, "Items", "View");
        var fifth = UiQuery.FindWindow("Record PIN required", Step);
        UiQuery.TypeInto(fifth, "Record PIN", E2EContext.WrongPin, Step);
        if (!UiQuery.WaitClosed(fifth, Step))
            throw new InvalidOperationException("PIN dialog did not submit.");
        string lockedError = VaultFlows.ReadMessageText("Vaultee", locked);
        Assert.True(lockedError.StartsWith("Record PIN is temporarily locked after 5 failed attempts.",
            StringComparison.Ordinal), "Fifth failure did not report a lockout.");
        VaultFlows.AnswerMessageExcluding("Vaultee", "OK", locked);
        Thread.Sleep(500);

        var cleanup = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(cleanup, E2EContext.LockoutName);
        UiQuery.MenuClick(cleanup, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.LockoutName),
            "Lockout record was not deleted.");
    }
}
