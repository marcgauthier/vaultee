using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Real clipboard copy flows. Runs on the disposable test desktop where
// replacing clipboard contents is expected.
internal static class ClipboardTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/clipboard-copy-username", CopyUsername);
        TestRunner.Add("e2e/clipboard-copy-password", CopyPassword);
        TestRunner.Add("e2e/clipboard-copy-note", CopyNote);
    }

    private static void CopyUsername()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Copy username");
        Thread.Sleep(500);
        Assert.Equal(E2EContext.Username, ReadClipboard());
    }

    private static void CopyPassword()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Copy password / note");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        Thread.Sleep(500);
        Assert.True(E2EContext.StrongPassword == ReadClipboard(), "Copied password differs.");
        System.Windows.Forms.Clipboard.Clear();
    }

    private static void CopyNote()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.NoteListName);
        UiQuery.MenuClick(main, "Items", "Copy password / note");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.NoteListName]);
        Thread.Sleep(500);
        Assert.True(E2EContext.NoteBody == ReadClipboard(), "Copied note differs.");
        System.Windows.Forms.Clipboard.Clear();
    }

    private static string ReadClipboard()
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
        throw new InvalidOperationException("Clipboard has no text.");
    }
}
