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
        TestRunner.Add("e2e/settings-certs-disabled-for-hardware", CertsDisabledForHardware);
        TestRunner.Add("e2e/settings-pq-fingerprint-shown", PqFingerprintShown);
        TestRunner.Add("e2e/settings-cancel-discards", CancelDiscards);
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
        (string Label, string Value)[] rows =
        [
            ("PIN cache minutes", "0"),
            ("Lock after idle minutes", "120"),
            ("Password change limit (days)", "31"),
            ("Show password timeout (seconds)", "16"),
        ];
        foreach (var (label, value) in rows)
        {
            var spinner = UiQuery.FindSpinnerByLabel(settings, label, UiQuery.DefaultTimeout);
            UiQuery.Click(spinner);
            Thread.Sleep(150);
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
        foreach (var (label, expected) in rows)
        {
            var spinner = UiQuery.FindSpinnerByLabel(reopened, label, UiQuery.DefaultTimeout);
            Assert.Equal(expected, UiQuery.ReadSpinnerValue(spinner));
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

    private static void CertsDisabledForHardware()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        var combos = UiQuery.FindAll(settings, System.Windows.Automation.ControlType.ComboBox);
        Assert.True(combos.Count >= 3, "Expected encryption/signing/recovery combos.");
        for (int i = 0; i < 3; i++)
            Assert.False(combos[i].Current.IsEnabled, "Hardware-enrolled vault must lock its certificate picks.");
        UiQuery.ClickButton(settings, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(settings, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Cancel.");
    }

    private static void PqFingerprintShown()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        var box = UiQuery.Find(settings, "Post-quantum key fingerprint", UiQuery.DefaultTimeout);
        var value = (System.Windows.Automation.ValuePattern)box.GetCurrentPattern(System.Windows.Automation.ValuePattern.Pattern);
        Assert.True(value.Current.Value.Length > 0, "PQ fingerprint field is empty.");
        UiQuery.ClickButton(settings, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(settings, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Cancel.");
    }

    private static void CancelDiscards()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        var idle = UiQuery.FindSpinnerByLabel(settings, "Lock after idle minutes", UiQuery.DefaultTimeout);
        UiQuery.Click(idle);
        Thread.Sleep(150);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.TypeText("5");
        Thread.Sleep(120);
        UiQuery.ClickButton(settings, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(settings, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Cancel.");

        UiQuery.MenuClick(main, "File", "Settings…");
        var reopened = UiQuery.FindWindow("Certificates and preferences", UiQuery.DefaultTimeout);
        var kept = UiQuery.FindSpinnerByLabel(reopened, "Lock after idle minutes", UiQuery.DefaultTimeout);
        Assert.Equal("120", UiQuery.ReadSpinnerValue(kept));
        UiQuery.ClickButton(reopened, "Cancel", UiQuery.DefaultTimeout);
        if (!UiQuery.WaitClosed(reopened, UiQuery.DefaultTimeout))
            throw new InvalidOperationException("Settings did not close on Cancel.");
    }
}
