using System.Windows.Automation;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Selective recovery: restore a deleted entry from an archive, resolve
// a conflict with keep-both, and cancel the preview.
internal static class MergeTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    private static string MergeFile => Path.Combine(E2EContext.TempRoot, "e2e-merge.vaultee");

    public static void Register()
    {
        TestRunner.Add("e2e/merge-recover-deleted", RecoverDeleted);
        TestRunner.Add("e2e/merge-conflict-keep-both", ConflictKeepBoth);
        TestRunner.Add("e2e/merge-preview-cancel", PreviewCancel);
        TestRunner.Add("e2e/merge-skip-keeps-vault", SkipKeepsVault);
        TestRunner.Add("e2e/merge-take-incoming-reverts", TakeIncomingReverts);
        TestRunner.Add("e2e/merge-cancel-at-file", CancelAtFile);
    }

    private static void ExportSnapshot()
    {
        var main = VaultFlows.MainWindow();
        if (File.Exists(MergeFile))
            File.Delete(MergeFile);
        UiQuery.MenuClick(main, "File", "Export encrypted vault…");
        VaultFlows.NativeFileDialog("Save As", MergeFile, save: true);
        Thread.Sleep(1500);
        Assert.True(File.Exists(MergeFile), "Merge snapshot was not written.");
    }

    private static void RecoverDeleted()
    {
        VaultFlows.EnsureApp();
        ExportSnapshot();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.NoteListName);
        UiQuery.MenuClick(main, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.NoteListName),
            "Note was not deleted.");

        var live = VaultFlows.MainWindow();
        UiQuery.MenuClick(live, "File", "Recover selected entries…");
        VaultFlows.NativeFileDialog("Open", MergeFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        var preview = UiQuery.FindWindow("Recover selected entries", Step);
        UiQuery.ClickButton(preview, "Recover selected", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("Merge preview did not close.");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(6));
        Thread.Sleep(1000);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.NoteListName),
            "Deleted note was not recovered.");
    }

    private static void ConflictKeepBoth()
    {
        VaultFlows.EnsureApp();
        ExportSnapshot();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Edit");
        var open = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(open, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var dialog = UiQuery.FindWindow("Replace password", Step);
        var notes = UiQuery.Find(dialog, "Notes", Step);
        UiQuery.Click(notes);
        Thread.Sleep(120);
        NativeInput.Key(NativeInput.VK_END);
        UiQuery.TypeRaw(" Merge.");
        UiQuery.ClickButton(dialog, "OK", Step);
        DateTime pumpUntil = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTime.UtcNow < pumpUntil)
        {
            var followUp = UiQuery.TryFindWindow("Record PIN required");
            if (followUp is null)
                break;
            VaultFlows.TypeAccessPin(followUp, E2EContext.RecordPins[E2EContext.RecordNameA]);
            pumpUntil = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        }
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Replace password did not close.");

        var live = VaultFlows.MainWindow();
        UiQuery.MenuClick(live, "File", "Recover selected entries…");
        VaultFlows.NativeFileDialog("Open", MergeFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        var preview = UiQuery.FindWindow("Recover selected entries", Step);
        var row = FindPreviewRow(preview, E2EContext.RecordNameA);
        UiQuery.Click(row);
        Thread.Sleep(300);
        UiQuery.ClickButton(preview, "Action…", Step);
        VaultFlows.ClickPopupItem("Keep both copies");
        Thread.Sleep(300);
        UiQuery.ClickButton(preview, "Recover selected", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("Merge preview did not close.");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(6));
        Thread.Sleep(1000);
        Assert.Equal(2, CountListItems(VaultFlows.MainWindow(), "E2E Bank"));

        // Remove the kept-both copy so later suites see a known vault.
        var relive = VaultFlows.MainWindow();
        var copy = FindCopyItem(relive, "E2E Bank", E2EContext.RecordNameA);
        UiQuery.Click(copy);
        Thread.Sleep(200);
        UiQuery.MenuClick(relive, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(500);
        Assert.Equal(1, CountListItems(VaultFlows.MainWindow(), "E2E Bank"));
    }

    private static void PreviewCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Recover selected entries…");
        VaultFlows.NativeFileDialog("Open", MergeFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        var preview = UiQuery.FindWindow("Recover selected entries", Step);
        UiQuery.ClickButton(preview, "Cancel", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("Merge preview did not close on Cancel.");
        Thread.Sleep(500);
    }

    private static void SkipKeepsVault()
    {
        VaultFlows.EnsureApp();
        ExportSnapshot();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Edit");
        var open = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(open, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var dialog = UiQuery.FindWindow("Replace password", Step);
        var notes = UiQuery.Find(dialog, "Notes", Step);
        UiQuery.Click(notes);
        Thread.Sleep(120);
        NativeInput.Key(NativeInput.VK_END);
        UiQuery.TypeRaw(" Skiptest.");
        UiQuery.ClickButton(dialog, "OK", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Replace password did not close.");

        var live = VaultFlows.MainWindow();
        UiQuery.MenuClick(live, "File", "Recover selected entries…");
        VaultFlows.NativeFileDialog("Open", MergeFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        var preview = UiQuery.FindWindow("Recover selected entries", Step);
        UiQuery.Click(FindPreviewRow(preview, E2EContext.RecordNameA));
        Thread.Sleep(300);
        UiQuery.ClickButton(preview, "Action…", Step);
        VaultFlows.ClickPopupItem("Skip this entry");
        Thread.Sleep(300);
        UiQuery.ClickButton(preview, "Recover selected", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("Merge preview did not close.");
        Thread.Sleep(1000);
        Assert.True(ReadRecordNotes(E2EContext.RecordNameA).Contains("Skiptest.", StringComparison.Ordinal),
            "Skipped merge changed the record.");
    }

    private static void TakeIncomingReverts()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Recover selected entries…");
        VaultFlows.NativeFileDialog("Open", MergeFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        var preview = UiQuery.FindWindow("Recover selected entries", Step);
        UiQuery.ClickButton(preview, "Recover selected", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("Merge preview did not close.");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(6));
        Thread.Sleep(1000);
        Assert.False(ReadRecordNotes(E2EContext.RecordNameA).Contains("Skiptest.", StringComparison.Ordinal),
            "Take-incoming did not revert the record.");
    }

    private static string ReadRecordNotes(string name)
    {
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, name);
        UiQuery.MenuClick(main, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[name]);
        var view = UiQuery.FindWindow("View password", Step);
        var field = UiQuery.Find(view, "Notes", Step);
        var value = (ValuePattern)field.GetCurrentPattern(ValuePattern.Pattern);
        string text = value.Current.Value;
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");
        return text;
    }

    private static void CancelAtFile()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Recover selected entries…");
        VaultFlows.CancelNativeDialog("Open");
        Thread.Sleep(500);
        Assert.True(UiQuery.TryFindWindow("Recover selected entries") is null,
            "File-cancel opened the merge preview.");
    }

    private static AutomationElement FindPreviewRow(AutomationElement preview, string name)
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            foreach (var row in UiQuery.FindAll(preview, ControlType.ListItem))
            {
                try
                {
                    if (UiQuery.ReadLabel(row).Contains(name, StringComparison.Ordinal))
                        return row;
                    foreach (var cell in UiQuery.FindAll(row, ControlType.Text))
                    {
                        if (UiQuery.ReadLabel(cell).Contains(name, StringComparison.Ordinal))
                            return row;
                    }
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(300);
        }
        throw UiQuery.Fail($"Preview row '{name}' not found.", preview);
    }

    private static int CountListItems(AutomationElement main, string fragment)
    {
        int count = 0;
        foreach (var item in UiQuery.FindAll(main, ControlType.ListItem)
            .Concat(UiQuery.FindAll(main, ControlType.DataItem)))
        {
            try
            {
                if (UiQuery.ReadLabel(item).Contains(fragment, StringComparison.Ordinal))
                    count++;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return count;
    }

    private static AutomationElement FindCopyItem(AutomationElement main, string fragment, string original)
    {
        foreach (var item in UiQuery.FindAll(main, ControlType.ListItem)
            .Concat(UiQuery.FindAll(main, ControlType.DataItem)))
        {
            try
            {
                string label = UiQuery.ReadLabel(item);
                if (label.Contains(fragment, StringComparison.Ordinal) && label != original)
                    return item;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        throw UiQuery.Fail("Kept-both copy not found.", main);
    }
}
