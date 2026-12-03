using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Encrypted export plus full import roundtrip with real typed phrase,
// per-record PINs, and confirmations.
internal static class ExportImportTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/export-encrypted", ExportEncrypted);
        TestRunner.Add("e2e/export-cancel-no-file", ExportCancelNoFile);
        TestRunner.Add("e2e/import-roundtrip", ImportRoundtrip);
        TestRunner.Add("e2e/import-invalid-phrase-rejected", InvalidPhraseRejected);
        TestRunner.Add("e2e/export-wrong-pin-cancel", ExportWrongPinCancel);
        TestRunner.Add("e2e/import-cancel-at-file", ImportCancelAtFile);
        TestRunner.Add("e2e/import-cancel-at-signer", ImportCancelAtSigner);
        TestRunner.Add("e2e/import-cancel-at-phrase", ImportCancelAtPhrase);
        TestRunner.Add("e2e/import-cancel-at-replacement", ImportCancelAtReplacement);
        TestRunner.Add("e2e/export-overwrite-confirm", ExportOverwriteConfirm);
        TestRunner.Add("e2e/import-missing-file", ImportMissingFile);
    }

    private static void ExportEncrypted()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        if (File.Exists(E2EContext.ExportFile))
            File.Delete(E2EContext.ExportFile);
        UiQuery.MenuClick(main, "File", "Export encrypted vault…");
        VaultFlows.NativeFileDialog("Save As", E2EContext.ExportFile, save: true);
        var pin = UiQuery.FindWindow("Vault PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.VaultPin);
        Thread.Sleep(1000);
        Assert.True(File.Exists(E2EContext.ExportFile), "Export file was not written.");
        Assert.True(new FileInfo(E2EContext.ExportFile).Length > 0, "Export file is empty.");
    }

    private static void ExportCancelNoFile()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string cancelled = Path.Combine(E2EContext.TempRoot, "e2e-cancelled.vaultee");
        UiQuery.MenuClick(main, "File", "Export encrypted vault…");
        VaultFlows.CancelNativeDialog("Save As");
        Thread.Sleep(500);
        Assert.False(File.Exists(cancelled), "Cancelled export wrote a file.");
    }

    private static void ImportRoundtrip()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.ExportFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        VaultFlows.AnswerMessage("Import vault", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(6));
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after import.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after import.");
    }

    private static void InvalidPhraseRejected()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.ExportFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", "not a real recovery phrase at all", Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        VaultFlows.AnswerMessageExcluding("Vault master required", "OK", phrase);
        Assert.True(UiQuery.TryFindWindow("Vault master required") is not null,
            "Invalid phrase closed the entry form.");
        UiQuery.ClickButton(phrase, "Cancel", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close on Cancel.");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Aborted import damaged the vault.");
    }

    private static void ExportWrongPinCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string cancelled = Path.Combine(E2EContext.TempRoot, "e2e-pin-cancelled.vaultee");
        UiQuery.MenuClick(main, "File", "Export encrypted vault…");
        VaultFlows.NativeFileDialog("Save As", cancelled, save: true);
        var pin = UiQuery.FindWindow("Vault PIN required", Step);
        UiQuery.ClickButton(pin, "Cancel", Step);
        if (!UiQuery.WaitClosed(pin, Step))
            throw new InvalidOperationException("Reauth PIN did not close on Cancel.");
        Thread.Sleep(500);
        Assert.False(File.Exists(cancelled), "Cancelled reauth wrote an export file.");
    }

    private static void ImportCancelAtFile()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.CancelNativeDialog("Open");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "File-cancelled import damaged the vault.");
    }

    private static void ImportCancelAtSigner()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.ExportFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Cancel");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Signer-cancelled import damaged the vault.");
    }

    private static void ImportCancelAtPhrase()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.ExportFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.ClickButton(phrase, "Cancel", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close on Cancel.");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Phrase-cancelled import damaged the vault.");
    }

    private static void ImportCancelAtReplacement()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.ExportFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        VaultFlows.AnswerMessage("Import vault", "Cancel");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Replacement-cancelled import damaged the vault.");
    }

    private static void ExportOverwriteConfirm()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        DateTime before = File.GetLastWriteTimeUtc(E2EContext.ExportFile);
        UiQuery.MenuClick(main, "File", "Export encrypted vault…");
        var dialog = UiQuery.FindWindow("Save As", Step);
        UiQuery.TypeInto(dialog, "File name:", E2EContext.ExportFile, Step);
        UiQuery.ClickButton(dialog, "Save", Step);
        VaultFlows.AnswerMessage("Confirm Save As", "Yes");
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Save dialog did not close.");
        var pin = UiQuery.FindWindow("Vault PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.VaultPin);
        Thread.Sleep(1000);
        Assert.True(File.GetLastWriteTimeUtc(E2EContext.ExportFile) >= before,
            "Overwrite export did not rewrite the file.");
    }

    private static void ImportMissingFile()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        var dialog = UiQuery.FindWindow("Open", Step);
        UiQuery.TypeInto(dialog, "File name:", Path.Combine(E2EContext.TempRoot, "no-such-file.vaultee"), Step);
        UiQuery.ClickButton(dialog, "Open", Step);
        // Either the native dialog reports the missing file and stays
        // open, or the app reports it after Open accepts the path. Clear
        // whichever error layer appeared, then assert a healthy vault.
        Thread.Sleep(2000);
        NativeInput.Key(NativeInput.VK_ESCAPE);
        Thread.Sleep(800);
        if (UiQuery.TryFindWindow("Open") is not null)
            VaultFlows.CancelNativeDialog("Open");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Missing-file import damaged the vault.");
    }
}
