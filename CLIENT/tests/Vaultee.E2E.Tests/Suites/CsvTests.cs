using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// CSV import: full mapping/preview/batch-PIN flow, duplicate handling,
// and mapping validation.
internal static class CsvTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/csv-import-full", ImportFull);
        TestRunner.Add("e2e/csv-reimport-duplicates-unchecked", ReimportDuplicates);
        TestRunner.Add("e2e/csv-mapping-requires-name", MappingRequiresName);
        TestRunner.Add("e2e/csv-preview-cancel", PreviewCancel);
        TestRunner.Add("e2e/csv-skipped-rows-listed", SkippedRowsListed);
        TestRunner.Add("e2e/csv-duplicate-selected-imports", DuplicateSelectedImports);
        TestRunner.Add("e2e/csv-file-cancel", FileCancel);
    }

    private static void ImportFull()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        File.WriteAllText(E2EContext.CsvFile,
            "name,password,url,username\n" +
            $"{E2EContext.CsvName1},E2e-Csv-1!xQ,https://shop.e2e.example,csv.user1\n" +
            $"{E2EContext.CsvName2},E2e-Csv-2!xQ,https://forum.e2e.example,csv.user2\n");
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.NativeFileDialog("Open", E2EContext.CsvFile, save: false);
        var mapping = UiQuery.FindWindow("Import from CSV — map columns", Step);
        UiQuery.ClickButton(mapping, "Continue", Step);
        if (!UiQuery.WaitClosed(mapping, Step))
            throw new InvalidOperationException("CSV mapping did not close.");
        var preview = UiQuery.FindWindow("Import from CSV — review entries", Step);
        UiQuery.ClickButton(preview, "Import selected", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("CSV preview did not close.");
        VaultFlows.AnswerMessage("Import from CSV", "OK");
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.CsvBatchPin);
        Thread.Sleep(1000);
        E2EContext.RecordPins[E2EContext.CsvName1] = E2EContext.CsvBatchPin;
        E2EContext.RecordPins[E2EContext.CsvName2] = E2EContext.CsvBatchPin;
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.CsvName1), "CSV record 1 missing.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.CsvName2), "CSV record 2 missing.");
    }

    private static void ReimportDuplicates()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.NativeFileDialog("Open", E2EContext.CsvFile, save: false);
        var mapping = UiQuery.FindWindow("Import from CSV — map columns", Step);
        UiQuery.ClickButton(mapping, "Continue", Step);
        if (!UiQuery.WaitClosed(mapping, Step))
            throw new InvalidOperationException("CSV mapping did not close.");
        var preview = UiQuery.FindWindow("Import from CSV — review entries", Step);
        var import = UiQuery.Find(preview, "Import selected", System.Windows.Automation.ControlType.Button, Step);
        Assert.False(import.Current.IsEnabled, "Duplicate-only import should disable Import selected.");
        UiQuery.ClickButton(preview, "Cancel", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("CSV preview did not close on Cancel.");
    }

    private static void MappingRequiresName()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.NativeFileDialog("Open", E2EContext.CsvFile, save: false);
        var mapping = UiQuery.FindWindow("Import from CSV — map columns", Step);
        UiQuery.SelectComboItem(mapping, "Name column", "(ignore)", Step);
        var cont = UiQuery.Find(mapping, "Continue", System.Windows.Automation.ControlType.Button, Step);
        Assert.False(cont.Current.IsEnabled, "Unmapped Name column should disable Continue.");
        UiQuery.ClickButton(mapping, "Cancel", Step);
        if (!UiQuery.WaitClosed(mapping, Step))
            throw new InvalidOperationException("CSV mapping did not close on Cancel.");
    }

    private static void PreviewCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string file = Path.Combine(E2EContext.TempRoot, "e2e-cancel.csv");
        File.WriteAllText(file, "name,password\nE2E CancelledCsv,E2e-Csv-9!xQ\n");
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.NativeFileDialog("Open", file, save: false);
        var mapping = UiQuery.FindWindow("Import from CSV — map columns", Step);
        UiQuery.ClickButton(mapping, "Continue", Step);
        if (!UiQuery.WaitClosed(mapping, Step))
            throw new InvalidOperationException("CSV mapping did not close.");
        var preview = UiQuery.FindWindow("Import from CSV — review entries", Step);
        UiQuery.ClickButton(preview, "Cancel", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("CSV preview did not close on Cancel.");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), "E2E CancelledCsv"),
            "Cancelled CSV preview imported entries.");
    }

    private static void SkippedRowsListed()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string file = Path.Combine(E2EContext.TempRoot, "e2e-skipped.csv");
        File.WriteAllText(file, "name,password\nE2E CsvOk,E2e-Csv-8!xQ\n,E2e-Csv-noname!xQ\n");
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.NativeFileDialog("Open", file, save: false);
        var mapping = UiQuery.FindWindow("Import from CSV — map columns", Step);
        UiQuery.ClickButton(mapping, "Continue", Step);
        if (!UiQuery.WaitClosed(mapping, Step))
            throw new InvalidOperationException("CSV mapping did not close.");
        var preview = UiQuery.FindWindow("Import from CSV — review entries", Step);
        var skipped = UiQuery.Find(preview, "Skipped rows", Step);
        var value = (System.Windows.Automation.ValuePattern)skipped.GetCurrentPattern(System.Windows.Automation.ValuePattern.Pattern);
        Assert.True(value.Current.Value.Contains("Line 3", StringComparison.Ordinal),
            "Nameless CSV row was not reported skipped.");
        UiQuery.ClickButton(preview, "Cancel", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("CSV preview did not close on Cancel.");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), "E2E CsvOk"),
            "Cancelled CSV preview imported entries.");
    }

    private static void DuplicateSelectedImports()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.NativeFileDialog("Open", E2EContext.CsvFile, save: false);
        var mapping = UiQuery.FindWindow("Import from CSV — map columns", Step);
        UiQuery.ClickButton(mapping, "Continue", Step);
        if (!UiQuery.WaitClosed(mapping, Step))
            throw new InvalidOperationException("CSV mapping did not close.");
        var preview = UiQuery.FindWindow("Import from CSV — review entries", Step);
        var rows = UiQuery.FindAll(preview, System.Windows.Automation.ControlType.ListItem);
        Assert.True(rows.Count >= 2, "Duplicate preview should list both rows.");
        foreach (var row in rows)
        {
            var toggle = (System.Windows.Automation.TogglePattern)row.GetCurrentPattern(System.Windows.Automation.TogglePattern.Pattern);
            if (toggle.Current.ToggleState != System.Windows.Automation.ToggleState.On)
                UiQuery.Click(row);
            Thread.Sleep(200);
        }
        UiQuery.ClickButton(preview, "Import selected", Step);
        if (!UiQuery.WaitClosed(preview, Step))
            throw new InvalidOperationException("CSV preview did not close.");
        VaultFlows.AnswerMessage("Import from CSV", "OK");
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.CsvBatchPin);
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.Equal(2, CountListItems(live, E2EContext.CsvName1));
        Assert.Equal(2, CountListItems(live, E2EContext.CsvName2));
    }

    private static void FileCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import from CSV…");
        VaultFlows.CancelNativeDialog("Open");
        Thread.Sleep(500);
        Assert.True(UiQuery.TryFindWindow("Import from CSV — map columns") is null,
            "File-cancel opened the mapping dialog.");
    }

    private static int CountListItems(System.Windows.Automation.AutomationElement main, string fragment)
    {
        int count = 0;
        foreach (var item in UiQuery.FindAll(main, System.Windows.Automation.ControlType.ListItem)
            .Concat(UiQuery.FindAll(main, System.Windows.Automation.ControlType.DataItem)))
        {
            try
            {
                if (UiQuery.ReadLabel(item).Contains(fragment, StringComparison.Ordinal))
                    count++;
            }
            catch (System.Windows.Automation.ElementNotAvailableException)
            {
            }
        }
        return count;
    }
}
