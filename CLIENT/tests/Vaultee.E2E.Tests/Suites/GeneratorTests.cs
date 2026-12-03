using System.Windows.Automation;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Password generator dialog: standalone use, clipboard copy, class
// toggles, and the in-record Generate button.
internal static class GeneratorTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/generate-file-use", FileGenerateUse);
        TestRunner.Add("e2e/generate-file-copy", FileGenerateCopy);
        TestRunner.Add("e2e/generate-toggle-classes", ToggleClasses);
        TestRunner.Add("e2e/generate-custom-length", CustomLength);
        TestRunner.Add("e2e/generate-open-cancel", OpenCancel);
        TestRunner.Add("e2e/generate-in-record-fills", InRecordFills);
    }

    private static void FileGenerateUse()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Generate password…");
        var dialog = UiQuery.FindWindow("Generate password", Step);
        UiQuery.ClickButton(dialog, "Generate", Step);
        Thread.Sleep(300);
        UiQuery.ClickButton(dialog, "Use", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Generate password did not close on Use.");
    }

    private static void FileGenerateCopy()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Generate password…");
        var dialog = UiQuery.FindWindow("Generate password", Step);
        UiQuery.ClickButton(dialog, "Generate", Step);
        Thread.Sleep(300);
        UiQuery.ClickButton(dialog, "Copy", Step);
        Thread.Sleep(500);
        Assert.True(ReadClipboardText().Length > 0, "Generate+Copy left the clipboard empty.");
        System.Windows.Forms.Clipboard.Clear();
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Generate password did not close on Cancel.");
    }

    private static void ToggleClasses()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Generate password…");
        var dialog = UiQuery.FindWindow("Generate password", Step);
        UiQuery.CheckBox(dialog, "Special", false, Step);
        UiQuery.ClickButton(dialog, "Generate", Step);
        Thread.Sleep(300);
        var result = UiQuery.Find(dialog, "Generated password", Step);
        var value = (ValuePattern)result.GetCurrentPattern(ValuePattern.Pattern);
        Assert.Equal(24, value.Current.Value.Length);
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Generate password did not close on Cancel.");
    }

    private static void CustomLength()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Generate password…");
        var dialog = UiQuery.FindWindow("Generate password", Step);
        var spinner = UiQuery.FindAll(dialog, System.Windows.Automation.ControlType.Spinner).FirstOrDefault()
            ?? throw new InvalidOperationException("Generate dialog has no length spinner.");
        UiQuery.Click(spinner);
        Thread.Sleep(150);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.TypeText("32");
        Thread.Sleep(120);
        UiQuery.ClickButton(dialog, "Generate", Step);
        Thread.Sleep(300);
        var result = UiQuery.Find(dialog, "Generated password", Step);
        var value = (ValuePattern)result.GetCurrentPattern(ValuePattern.Pattern);
        Assert.Equal(32, value.Current.Value.Length);
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Generate password did not close on Cancel.");
    }

    private static void OpenCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Generate password…");
        var dialog = UiQuery.FindWindow("Generate password", Step);
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Generate password did not close on Cancel.");
    }

    private static void InRecordFills()
    {
        const string name = "E2E Generated";
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", name, Step);
        UiQuery.ClickButton(dialog, "Generate…", Step);
        var generator = UiQuery.FindWindow("Generate password", Step);
        UiQuery.ClickButton(generator, "Generate", Step);
        Thread.Sleep(300);
        UiQuery.ClickButton(generator, "Use", Step);
        if (!UiQuery.WaitClosed(generator, Step))
            throw new InvalidOperationException("Generate password did not close on Use.");
        UiQuery.ClickButton(dialog, "OK", Step);
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.RecordPinB);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close.");
        var live = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(live, name);
        UiQuery.MenuClick(live, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), name),
            "Generated test record was not deleted.");
    }

    private static string ReadClipboardText()
    {
        for (int attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                if (System.Windows.Forms.Clipboard.ContainsText())
                    return System.Windows.Forms.Clipboard.GetText();
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
            }
            Thread.Sleep(250);
        }
        return "";
    }
}
