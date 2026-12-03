using Microsoft.Win32;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Enterprise administrative policies through HKCU: printing kill
// switch and the portable-export passphrase floor. Each test cleans
// its values; the runner preflight refuses stale policy keys.
internal static class PolicyTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;
    private const string PolicyKey = @"Software\Policies\Vaultee";

    public static void Register()
    {
        TestRunner.Add("e2e/policy-printing-disabled", PrintingDisabled);
        TestRunner.Add("e2e/policy-passphrase-floor", PassphraseFloor);
        TestRunner.Add("e2e/policy-reauth-accept", ReauthAccept);
        TestRunner.Add("e2e/policy-reauth-cancel", ReauthCancel);
    }

    private static void PrintingDisabled()
    {
        VaultFlows.EnsureApp();
        WritePolicy("AllowPrinting", 0);
        try
        {
            Thread.Sleep(2500);
            var main = VaultFlows.MainWindow();
            UiQuery.MenuClick(main, "File", "Recovery sheet…");
            var sheet = UiQuery.FindWindow("Vault recovery sheet", Step);
            var print = UiQuery.Find(sheet, "Print…", System.Windows.Automation.ControlType.Button, Step);
            Assert.False(print.Current.IsEnabled, "Print must disable when policy forbids printing.");
            VaultFlows.CloseRecoverySheet(sheet);
        }
        finally
        {
            ClearPolicy();
        }
    }

    private static void PassphraseFloor()
    {
        VaultFlows.EnsureApp();
        WritePolicy("MinExportPassphraseLength", 20);
        try
        {
            Thread.Sleep(2500);
            var main = VaultFlows.MainWindow();
            UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
            var choice = UiQuery.FindWindow("Portable export", Step);
            var radio = UiQuery.Find(choice, "My own password", System.Windows.Automation.ControlType.RadioButton, Step);
            UiQuery.Click(radio);
            UiQuery.ClickButton(choice, "OK", Step);
            if (!UiQuery.WaitClosed(choice, Step))
                throw new InvalidOperationException("Portable export choice did not close.");
            VaultFlows.NativeFileDialog("Save As", System.IO.Path.Combine(E2EContext.TempRoot, "e2e-floor.vaultee"), save: true);
            var password = UiQuery.FindWindow("Export password", Step);
            UiQuery.TypeInto(password, "Export password", "twelve-chars", Step);
            UiQuery.TypeInto(password, "Confirm export password", "twelve-chars", Step);
            UiQuery.ClickButton(password, "OK", Step);
            VaultFlows.AnswerMessageExcluding("Export password", "OK", password);
            UiQuery.ClickButton(password, "Cancel", Step);
            if (!UiQuery.WaitClosed(password, Step))
                throw new InvalidOperationException("Export password did not close on Cancel.");
        }
        finally
        {
            ClearPolicy();
        }
    }

    private static void ReauthAccept()
    {
        VaultFlows.EnsureApp();
        WritePolicy("RequireReauthOnExport", 1);
        try
        {
            Thread.Sleep(2500);
            var main = VaultFlows.MainWindow();
            string file = System.IO.Path.Combine(E2EContext.TempRoot, "e2e-reauth.vaultee");
            if (System.IO.File.Exists(file))
                System.IO.File.Delete(file);
            UiQuery.MenuClick(main, "File", "Export encrypted vault…");
            VaultFlows.NativeFileDialog("Save As", file, save: true);
            var pin = UiQuery.FindWindow("Vault PIN required", Step);
            VaultFlows.TypeAccessPin(pin, E2EContext.VaultPin);
            Thread.Sleep(1000);
            Assert.True(System.IO.File.Exists(file), "Reauthed export was not written.");
        }
        finally
        {
            ClearPolicy();
        }
    }

    private static void ReauthCancel()
    {
        VaultFlows.EnsureApp();
        WritePolicy("RequireReauthOnExport", 1);
        try
        {
            Thread.Sleep(2500);
            var main = VaultFlows.MainWindow();
            string file = System.IO.Path.Combine(E2EContext.TempRoot, "e2e-reauth-cancelled.vaultee");
            UiQuery.MenuClick(main, "File", "Export encrypted vault…");
            VaultFlows.NativeFileDialog("Save As", file, save: true);
            var pin = UiQuery.FindWindow("Vault PIN required", Step);
            UiQuery.ClickButton(pin, "Cancel", Step);
            if (!UiQuery.WaitClosed(pin, Step))
                throw new InvalidOperationException("Reauth PIN did not close on Cancel.");
            Thread.Sleep(500);
            Assert.False(System.IO.File.Exists(file), "Cancelled reauth wrote an export file.");
        }
        finally
        {
            ClearPolicy();
        }
    }

    private static void WritePolicy(string name, int value)
    {
        using var key = Registry.CurrentUser.CreateSubKey(PolicyKey)
            ?? throw new InvalidOperationException("Cannot write the test policy key.");
        key.SetValue(name, value, RegistryValueKind.DWord);
    }

    private static void ClearPolicy()
    {
        Registry.CurrentUser.DeleteSubKeyTree(PolicyKey, throwOnMissingSubKey: false);
    }
}
