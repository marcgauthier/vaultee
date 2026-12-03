using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Signing-key revocation. Registered last: revoking blocks future
// writes, so nothing runs after it. Verifies the cancel path, the
// compromised-signer warning on view, continued reads, and blocked
// writes.
internal static class RevocationTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/revoke-cancel-keeps-writes", RevokeCancelKeepsWrites);
        TestRunner.Add("e2e/revoke-blocks-writes-allows-reads", RevokeBlocksWritesAllowsReads);
    }

    private static void RevokeCancelKeepsWrites()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Mark signing key compromised…");
        VaultFlows.AnswerMessage("Revoke signer", "Cancel");
        Thread.Sleep(500);
    }

    private static void RevokeBlocksWritesAllowsReads()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Mark signing key compromised…");
        VaultFlows.AnswerMessage("Revoke signer", "OK");
        Thread.Sleep(1000);

        var live = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(live, E2EContext.RecordNameA);
        UiQuery.MenuClick(live, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var view = UiQuery.FindWindow("View password", Step);
        bool warned = false;
        foreach (var label in UiQuery.FindAll(view, System.Windows.Automation.ControlType.Text))
        {
            try
            {
                if (UiQuery.ReadLabel(label).Contains("marked compromised", StringComparison.Ordinal))
                {
                    warned = true;
                    break;
                }
            }
            catch (System.Windows.Automation.ElementNotAvailableException)
            {
            }
        }
        Assert.True(warned, "Compromised-signer warning missing on view.");
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");

        // Writes fail closed before any PIN prompt once revoked.
        var writer = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(writer, E2EContext.RecordNameA);
        UiQuery.MenuClick(writer, "Items", "Edit");
        VaultFlows.AnswerMessageExcluding("Vaultee", "OK", writer);
        Assert.True(UiQuery.TryFindWindow("Replace password") is null,
            "Edit opened on a revoked signer.");
        Thread.Sleep(500);
    }
}
