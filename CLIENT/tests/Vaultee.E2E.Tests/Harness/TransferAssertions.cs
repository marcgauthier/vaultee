using System.Windows.Forms;

namespace Vaultee.E2E.Tests.Harness;

internal static class TransferAssertions
{
    public static void ContentsSurviveRestart()
    {
        AppDriver.Stop();
        VaultFlows.EnsureApp();
        Verify(E2EContext.RecordNameA, E2EContext.StrongPassword);
        Verify(E2EContext.RecordNameB, E2EContext.StrongPassword);
        Verify(E2EContext.NoteListName, E2EContext.NoteBody);
    }

    private static void Verify(string name, string expected)
    {
        Clipboard.Clear();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, name);
        UiQuery.MenuClick(main, "Items", "Copy password / note");
        var pin = UiQuery.FindWindow("Record PIN required", UiQuery.DefaultTimeout);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[name]);
        var timer = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            while (timer.Elapsed < UiQuery.DefaultTimeout)
            {
                try
                {
                    if (Clipboard.ContainsText() && Clipboard.GetText() == expected) return;
                }
                catch (System.Runtime.InteropServices.ExternalException) { }
                Thread.Sleep(100);
            }
            throw new TestFailureException("Restored secret contents differ from the fixture.");
        }
        finally { Clipboard.Clear(); }
    }
}
