using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

internal static class ValidationTests
{
    public static void Register()
    {
        foreach (string value in new[] { "", " ", "   " })
        {
            string input = value;
            TestRunner.Add("e2e/validation-required-name-length-" + value.Length, () => RequiredName(input));
        }
        foreach (int length in new[] { 0, 1, 11 })
        {
            int size = length;
            TestRunner.Add("e2e/validation-export-password-length-" + length, () => ShortExportPassword(size));
        }
        TestRunner.Add("e2e/validation-pin-partial-and-cancel", PartialPin);
    }

    private static void RequiredName(string input)
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var form = UiQuery.FindWindow("Add password", UiQuery.DefaultTimeout);
        UiQuery.TypeInto(form, "Name", input, UiQuery.DefaultTimeout);
        UiQuery.TypeInto(form, "Password", E2EContext.StrongPassword, UiQuery.DefaultTimeout);
        UiQuery.ClickButton(form, "OK", UiQuery.DefaultTimeout);
        string error = VaultFlows.ReadMessageText("Add password", form);
        Assert.True(error.StartsWith("Name is required.", StringComparison.Ordinal), "Required-name validation did not run.");
        VaultFlows.AnswerMessageExcluding("Add password", "OK", form);
        Assert.True(UiQuery.TryFindWindow("Set record pin") is null, "Invalid record requested a PIN.");
        UiQuery.ClickUntilClosed(form, "Cancel", UiQuery.DefaultTimeout);
    }

    private static void ShortExportPassword(int length)
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string file = Path.Combine(E2EContext.TempRoot, "short-" + length + ".vaultee");
        UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
        var choice = UiQuery.FindWindow("Portable export", UiQuery.DefaultTimeout);
        UiQuery.ClickRadioButton(choice, "My own password", UiQuery.DefaultTimeout);
        UiQuery.ClickUntilClosed(choice, "OK", UiQuery.DefaultTimeout);
        VaultFlows.NativeFileDialog("Save As", file, save: true);
        var password = UiQuery.FindWindow("Export password", UiQuery.DefaultTimeout);
        string input = ScenarioData.Token("short-password")[..length];
        UiQuery.TypeInto(password, "Export password", input, UiQuery.DefaultTimeout);
        UiQuery.TypeInto(password, "Confirm export password", input, UiQuery.DefaultTimeout);
        UiQuery.ClickButton(password, "OK", UiQuery.DefaultTimeout);
        string error = VaultFlows.ReadMessageText("Export password", password);
        Assert.True(error.Contains("at least", StringComparison.Ordinal), "Short password did not produce length validation.");
        VaultFlows.AnswerMessageExcluding("Export password", "OK", password);
        UiQuery.ClickUntilClosed(password, "Cancel", UiQuery.DefaultTimeout);
        Assert.False(File.Exists(file), "Rejected export created a file.");
    }

    private static void PartialPin()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        string name = "Partial PIN " + ScenarioData.Token("partial-pin");
        UiQuery.MenuClick(main, "Items", "Add password");
        var form = UiQuery.FindWindow("Add password", UiQuery.DefaultTimeout);
        UiQuery.TypeInto(form, "Name", name, UiQuery.DefaultTimeout);
        UiQuery.TypeInto(form, "Password", E2EContext.StrongPassword, UiQuery.DefaultTimeout);
        UiQuery.ClickButton(form, "OK", UiQuery.DefaultTimeout);
        var pin = UiQuery.FindWindow("Set record pin", UiQuery.DefaultTimeout);
        var field = UiQuery.Find(pin, "Record PIN", UiQuery.DefaultTimeout);
        UiQuery.Click(field);
        NativeInput.TypeText(E2EContext.RecordPinA[..5]);
        Assert.True(UiQuery.TryFindWindow("Set record pin") is not null, "Partial PIN submitted.");
        UiQuery.ClickUntilClosed(pin, "Cancel", UiQuery.DefaultTimeout);
        UiQuery.ClickUntilClosed(form, "Cancel", UiQuery.DefaultTimeout);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), name), "Cancelled PIN saved a record.");
    }
}
