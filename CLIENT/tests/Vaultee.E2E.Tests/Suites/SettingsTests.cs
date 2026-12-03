using System.Windows.Automation;
using Microsoft.Win32;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Settings dialog with real typing. Runs before record tests: it pins
// deterministic preferences (PIN cache off, idle lock at max) that the
// rest of the suite relies on.
internal static class SettingsTests
{
    public static void Register()
    {
        TestRunner.Add("e2e/settings-open-save-roundtrip", OpenSaveRoundtrip);
        TestRunner.Add("e2e/settings-preferences-persist", PreferencesPersist);
        TestRunner.Add("e2e/settings-launch-toggle-roundtrip", LaunchToggleRoundtrip);
    }

    private static void OpenSaveRoundtrip()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(settings, "Save", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(settings, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Save.");
    }

    private static void PreferencesPersist()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        // Spinner order is creation order: cache, idle, max age, reveal.
        var spinners = UiQuery.FindAll(settings, ControlType.Spinner);
        Assert.Equal(4, spinners.Count);
        // Focus the first spinner, then Tab through in order.
        UiQuery.Click(spinners[0]);
        Thread.Sleep(150);
        foreach (string value in new[] { "0", "120", "31", "16" })
        {
            NativeInput.SelectAll();
            Thread.Sleep(80);
            NativeInput.TypeText(value);
            Thread.Sleep(120);
            NativeInput.Key(NativeInput.VK_TAB);
            Thread.Sleep(150);
        }
        UiQuery.ClickButton(settings, "Save", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(settings, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Save.");

        UiQuery.MenuClick(main, "File", "Settings…");
        var reopened = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        var again = UiQuery.FindAll(reopened, ControlType.Spinner);
        string[] expected = ["0", "120", "31", "16"];
        Assert.Equal(4, again.Count);
        for (int i = 0; i < 4; i++)
        {
            var value = (ValuePattern)again[i].GetCurrentPattern(ValuePattern.Pattern);
            Assert.Equal(expected[i], value.Current.Value.Split('.')[0]);
        }
        UiQuery.ClickButton(reopened, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(reopened, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Cancel.");
    }

    private static void LaunchToggleRoundtrip()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        var launch = UiQuery.Find(settings, "Launch at Windows login", ControlType.CheckBox, UiQuery.DefaultTimeout);
        if (!launch.Current.IsEnabled)
        {
            UiQuery.ClickButton(settings, "Cancel", UiQuery.DefaultTimeout);
            throw new TestSkippedException("Launch at login is machine-managed on this computer.");
        }
        UiQuery.CheckBox(settings, "Launch at Windows login", true, UiQuery.DefaultTimeout);
        UiQuery.ClickButton(settings, "Save", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(settings, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Save.");
        Assert.True(ReadRunValue() is not null, "Launch at login did not write the Run value.");

        UiQuery.MenuClick(main, "File", "Settings…");
        var reopened = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        UiQuery.CheckBox(reopened, "Launch at Windows login", false, UiQuery.DefaultTimeout);
        UiQuery.ClickButton(reopened, "Save", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(reopened, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Save.");
        Assert.True(ReadRunValue() is null, "Launch at login did not remove the Run value.");
    }

    private static string? ReadRunValue()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
        return key?.GetValue("Vaultee") as string;
    }
}
