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
}
