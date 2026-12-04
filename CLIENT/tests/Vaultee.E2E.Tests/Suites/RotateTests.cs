using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Recovery-phrase rotation and encryption renewal with real typed
// per-record PINs. Runs after every flow that consumes the original
// phrase; later suites use the rotated one.
internal static class RotateTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/rotate-recovery-phrase", RotatePhrase);
        TestRunner.Add("e2e/renew-record-encryption", RenewEncryption);
        TestRunner.Add("e2e/rotate-cancel-keeps-phrase", RotateCancelKeepsPhrase);
        TestRunner.Add("e2e/renew-cancel-changes-nothing", RenewCancelChangesNothing);
    }

    private static void RotatePhrase()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string before = E2EContext.CurrentPhrase;
        UiQuery.MenuClick(main, "File", "Rotate recovery phrase…");
        VaultFlows.AnswerMessage("Rotate recovery", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(8));
        var sheet = UiQuery.FindWindow("Vault recovery sheet", UiQuery.SlowTimeout);
        string rotated = VaultFlows.ReadRecoverySheet(sheet);
        Assert.Equal(12, rotated.Split(' ').Length);
        Assert.True(rotated != before, "Rotation produced the same phrase.");
        E2EContext.RotatedPhrase = rotated;
        VaultFlows.CloseRecoverySheet(sheet);
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after rotation.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after rotation.");
        TransferAssertions.ContentsSurviveRestart();
    }

    private static void RenewEncryption()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Renew record encryption…");
        VaultFlows.AnswerMessage("Renew encryption", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(8));
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after renewal.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after renewal.");
        TransferAssertions.ContentsSurviveRestart();
    }

    private static void RotateCancelKeepsPhrase()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Rotate recovery phrase…");
        VaultFlows.AnswerMessage("Rotate recovery", "Cancel");
        Thread.Sleep(500);
        Assert.True(UiQuery.TryFindWindow("Vault recovery sheet") is null,
            "Cancelled rotation showed a new sheet.");
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Cancelled rotation damaged the vault.");
    }

    private static void RenewCancelChangesNothing()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Renew record encryption…");
        VaultFlows.AnswerMessage("Renew encryption", "Cancel");
        Thread.Sleep(500);
        Assert.True(UiQuery.TryFindWindow("Record PIN required") is null,
            "Cancelled renewal prompted for PINs.");
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Cancelled renewal damaged the vault.");
    }
}
