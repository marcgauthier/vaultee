using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Portable TPM export with generated code and with a user password,
// plus both import roundtrips and a mismatch rejection.
internal static class PortableTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/portable-export-code", ExportCode);
        TestRunner.Add("e2e/portable-import-code", ImportCode);
        TestRunner.Add("e2e/portable-export-password", ExportPassword);
        TestRunner.Add("e2e/portable-import-password", ImportPassword);
        TestRunner.Add("e2e/portable-password-mismatch-rejected", PasswordMismatchRejected);
        TestRunner.Add("e2e/portable-choice-cancel", ChoiceCancel);
    }

    private static void ExportCode()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        if (File.Exists(E2EContext.PortableCodeFile))
            File.Delete(E2EContext.PortableCodeFile);
        UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
        var choice = UiQuery.FindWindow("Portable export", Step);
        UiQuery.ClickButton(choice, "OK", Step);
        if (!UiQuery.WaitClosed(choice, Step))
            throw new InvalidOperationException("Portable export choice did not close.");
        VaultFlows.NativeFileDialog("Save As", E2EContext.PortableCodeFile, save: true);
        var pin = UiQuery.FindWindow("Vault PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.VaultPin);
        var sheet = UiQuery.FindWindow("Portable export code", UiQuery.SlowTimeout);
        string code = VaultFlows.ReadRecoverySheet(sheet);
        Assert.Equal(12, code.Split(' ').Length);
        E2EContext.PortableCode = code;
        VaultFlows.CloseRecoverySheet(sheet);
        Assert.True(File.Exists(E2EContext.PortableCodeFile), "Portable export was not written.");
    }

    private static void ImportCode()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.PortableCodeFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var code = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(code, "Export code", E2EContext.PortableCode, Step);
        UiQuery.ClickButton(code, "OK", Step);
        if (!UiQuery.WaitClosed(code, Step))
            throw new InvalidOperationException("Export code entry did not close.");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        VaultFlows.AnswerMessage("Import vault", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(6));
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after code import.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after code import.");
    }

    private static void ExportPassword()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        if (File.Exists(E2EContext.PortablePasswordFile))
            File.Delete(E2EContext.PortablePasswordFile);
        UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
        var choice = UiQuery.FindWindow("Portable export", Step);
        var radio = UiQuery.Find(choice, "My own password", System.Windows.Automation.ControlType.RadioButton, Step);
        UiQuery.Click(radio);
        UiQuery.ClickButton(choice, "OK", Step);
        if (!UiQuery.WaitClosed(choice, Step))
            throw new InvalidOperationException("Portable export choice did not close.");
        VaultFlows.NativeFileDialog("Save As", E2EContext.PortablePasswordFile, save: true);
        var password = UiQuery.FindWindow("Export password", Step);
        UiQuery.TypeInto(password, "Export password", E2EContext.ExportPassword, Step);
        UiQuery.TypeInto(password, "Confirm export password", E2EContext.ExportPassword, Step);
        UiQuery.ClickButton(password, "OK", Step);
        if (!UiQuery.WaitClosed(password, Step))
            throw new InvalidOperationException("Export password did not close.");
        var pin = UiQuery.FindWindow("Vault PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.VaultPin);
        Thread.Sleep(1000);
        Assert.True(File.Exists(E2EContext.PortablePasswordFile), "Password portable export was not written.");
    }

    private static void ImportPassword()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.PortablePasswordFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var password = UiQuery.FindWindow("Export password", Step);
        UiQuery.TypeInto(password, "Export password", E2EContext.ExportPassword, Step);
        UiQuery.ClickButton(password, "OK", Step);
        if (!UiQuery.WaitClosed(password, Step))
            throw new InvalidOperationException("Export password entry did not close.");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        VaultFlows.AnswerMessage("Import vault", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(6));
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after password import.");
    }

    private static void PasswordMismatchRejected()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string rejected = Path.Combine(E2EContext.TempRoot, "e2e-rejected.vaultee");
        UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
        var choice = UiQuery.FindWindow("Portable export", Step);
        var radio = UiQuery.Find(choice, "My own password", System.Windows.Automation.ControlType.RadioButton, Step);
        UiQuery.Click(radio);
        UiQuery.ClickButton(choice, "OK", Step);
        if (!UiQuery.WaitClosed(choice, Step))
            throw new InvalidOperationException("Portable export choice did not close.");
        VaultFlows.NativeFileDialog("Save As", rejected, save: true);
        var password = UiQuery.FindWindow("Export password", Step);
        UiQuery.TypeInto(password, "Export password", E2EContext.ExportPassword, Step);
        UiQuery.TypeInto(password, "Confirm export password", E2EContext.ExportPassword + "x", Step);
        UiQuery.ClickButton(password, "OK", Step);
        VaultFlows.AnswerMessageExcluding("Export password", "OK", password);
        UiQuery.ClickButton(password, "Cancel", Step);
        if (!UiQuery.WaitClosed(password, Step))
            throw new InvalidOperationException("Export password did not close on Cancel.");
        Thread.Sleep(500);
        Assert.False(File.Exists(rejected), "Mismatched export password wrote a file.");
    }

    private static void ChoiceCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
        var choice = UiQuery.FindWindow("Portable export", Step);
        UiQuery.ClickButton(choice, "Cancel", Step);
        if (!UiQuery.WaitClosed(choice, Step))
            throw new InvalidOperationException("Portable export choice did not close on Cancel.");
        Thread.Sleep(500);
        Assert.True(UiQuery.TryFindWindow("Save As") is null,
            "Choice-cancel opened a save dialog.");
    }
}
