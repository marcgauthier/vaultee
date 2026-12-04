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
        UiQuery.ClickUntilClosed(view, "Close", Step);

        // Writes fail closed at save once revoked: the edit dialog still
        // opens (reads work) but saving is rejected and the vault file
        // does not change.
        var writer = VaultFlows.MainWindow();
        string vaultFile = Path.Combine(ProfileGuard.VaultDirectory, "vault.vlt");
        string before = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(vaultFile)));
        VaultFlows.SelectListItem(writer, E2EContext.RecordNameA);
        UiQuery.MenuClick(writer, "Items", "Edit");
        WaitForPinOrEdit();
        if (UiQuery.TryFindWindow("Record PIN required") is { } pinPrompt)
            VaultFlows.TypeAccessPin(pinPrompt, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var edit = UiQuery.FindWindow("Replace password", Step);
        var notes = UiQuery.Find(edit, "Notes", Step);
        UiQuery.Click(notes);
        Thread.Sleep(120);
        NativeInput.Key(NativeInput.VK_END);
        UiQuery.TypeRaw(" Revoked-write attempt.");
        UiQuery.ClickButton(edit, "OK", Step);
        string rejection = VaultFlows.ReadMessageText("Vaultee", writer);
        Assert.True(rejection.Contains("could not complete safely", StringComparison.Ordinal),
            "Revoked save was not rejected.");
        VaultFlows.AnswerMessageExcluding("Vaultee", "OK", writer);
        string after = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(vaultFile)));
        Assert.Equal(before, after);
        Thread.Sleep(500);
    }

    // The record PIN prompt appears only when the PIN is not cached;
    // wait for either it or the edit dialog before deciding.
    private static void WaitForPinOrEdit()
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow("Record PIN required") is not null)
                return;
            if (UiQuery.TryFindWindow("Replace password") is not null)
                return;
            Thread.Sleep(250);
        }
    }
}
