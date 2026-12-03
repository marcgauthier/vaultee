using System.Windows.Automation;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// First-run TPM enrollment with real typing. Runs first: ProfileGuard
// guarantees no vault exists, so the app always opens FirstRunForm.
internal static class EnrollmentTests
{
    private const string FirstRun = "Vaultee — create or import a local vault";

    public static void Register()
    {
        TestRunner.Add("e2e/first-run-restore-cancel", RestoreCancel);
        TestRunner.Add("e2e/enroll-cancel-at-pin", CancelAtPin);
        TestRunner.Add("e2e/enroll-tpm-create", CreateTpmVault);
    }

    private static void RestoreCancel()
    {
        AppDriver.Launch();
        var first = UiQuery.FindWindow(FirstRun, UiQuery.DefaultTimeout);
        var tpm = UiQuery.Find(first, "TPM-backed private store", ControlType.RadioButton, UiQuery.DefaultTimeout);
        UiQuery.Click(tpm);
        UiQuery.ClickButton(first, "Restore from backup…", UiQuery.DefaultTimeout);
        var certs = UiQuery.FindWindow("Optional recovery card", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(certs, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(certs, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Recovery card dialog did not close on Cancel.");
        Assert.True(UiQuery.TryFindWindow(FirstRun) is not null, "First-run window should still be open.");
        CloseFirstRun(first);
        Assert.False(File.Exists(Path.Combine(ProfileGuard.VaultDirectory, "vault.vlt")),
            "Cancelled restore created a vault file.");
    }

    private static void CancelAtPin()
    {
        AppDriver.Launch();
        var first = UiQuery.FindWindow(FirstRun, UiQuery.DefaultTimeout);
        var tpm = UiQuery.Find(first, "TPM-backed private store", ControlType.RadioButton, UiQuery.DefaultTimeout);
        UiQuery.Click(tpm);
        UiQuery.ClickButton(first, "Create vault", UiQuery.DefaultTimeout);
        var certs = UiQuery.FindWindow("Optional recovery card", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(certs, "Continue", UiQuery.DefaultTimeout);
        VaultFlows.AnswerMessage("TPM recovery", "Yes");
        var pin = UiQuery.FindWindow("Set vault pin", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(pin, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(pin, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("PIN dialog did not close on Cancel.");
        Assert.True(UiQuery.TryFindWindow(FirstRun) is not null, "First-run window should still be open.");
        CloseFirstRun(first);
        Assert.False(File.Exists(Path.Combine(ProfileGuard.VaultDirectory, "vault.vlt")),
            "Cancelled enrollment created a vault file.");
    }

    private static void CreateTpmVault()
    {
        AppDriver.Launch();
        var first = UiQuery.FindWindow(FirstRun, UiQuery.DefaultTimeout);
        var tpm = UiQuery.Find(first, "TPM-backed private store", ControlType.RadioButton, UiQuery.DefaultTimeout);
        UiQuery.Click(tpm);
        UiQuery.ClickButton(first, "Create vault", UiQuery.DefaultTimeout);
        var certs = UiQuery.FindWindow("Optional recovery card", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(certs, "Continue", UiQuery.DefaultTimeout);
        VaultFlows.AnswerMessage("TPM recovery", "Yes");
        var pin = UiQuery.FindWindow("Set vault pin", UiQuery.SlowTimeout);
        VaultFlows.TypeCreatePin(pin, E2EContext.VaultPin);
        var sheet = UiQuery.FindWindow("Vault recovery sheet", UiQuery.SlowTimeout);
        string phrase = VaultFlows.ReadRecoverySheet(sheet);
        Assert.Equal(12, phrase.Split(' ').Length);
        E2EContext.RecoveryPhrase = phrase;
        VaultFlows.CloseRecoverySheet(sheet);
        VaultFlows.MainWindow();
    }

    private static void CloseFirstRun(AutomationElement first)
    {
        var close = UiQuery.FindAll(first, ControlType.Button)
            .FirstOrDefault(b =>
            {
                try { return UiQuery.ReadLabel(b) == "Close"; }
                catch (ElementNotAvailableException) { return false; }
            }) ?? throw UiQuery.Fail("First-run window has no Close button.", first);
        UiQuery.Click(close);
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
        while (DateTime.UtcNow < deadline && AppDriver.IsRunning)
            Thread.Sleep(250);
        AppDriver.Stop();
    }
}
