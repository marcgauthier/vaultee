using System.Security.Cryptography.X509Certificates;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// First-run disaster recovery: wipe the vault, then restore a standard
// export through the fresh-enrollment path with real typing, including
// the independently trusted .cer signer pick. Runs second to last: it
// re-enrolls the TPM identity, so only revocation runs after it.
internal static class RestoreTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/first-run-restore-tpm", RestoreTpm);
    }

    private static void RestoreTpm()
    {
        VaultFlows.EnsureApp();
        string archive = Path.Combine(E2EContext.TempRoot, "e2e-restore.vaultee");
        var main = VaultFlows.MainWindow();
        if (File.Exists(archive))
            File.Delete(archive);
        UiQuery.MenuClick(main, "File", "Export encrypted vault…");
        VaultFlows.NativeFileDialog("Save As", archive, save: true);
        Thread.Sleep(1500);
        Assert.True(File.Exists(archive), "Restore snapshot was not written.");
        IReadOnlyList<string> cers = ExportTpmSignerCers();
        Assert.True(cers.Count != 0, "No TPM platform certificate found.");

        AppDriver.Stop();
        Directory.Delete(ProfileGuard.VaultDirectory, recursive: true);
        AppDriver.Launch();
        var first = UiQuery.FindWindow("Vaultee — create or import a local vault", Step);
        var tpm = UiQuery.Find(first, "TPM-backed private store", System.Windows.Automation.ControlType.RadioButton, Step);
        UiQuery.Click(tpm);
        UiQuery.ClickButton(first, "Restore from backup…", Step);
        var certs = UiQuery.FindWindow("Optional recovery card", Step);
        UiQuery.ClickButton(certs, "Continue", Step);
        VaultFlows.AnswerMessage("TPM recovery", "Yes");
        var pin = UiQuery.FindWindow("Set vault pin", UiQuery.SlowTimeout);
        VaultFlows.TypeCreatePin(pin, E2EContext.VaultPin);
        VaultFlows.NativeFileDialog("Open", archive, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "No");
        Thread.Sleep(3000);
        foreach (System.Windows.Automation.AutomationElement window in UiQuery.Desktop.FindAll(
            System.Windows.Automation.TreeScope.Children,
            new System.Windows.Automation.PropertyCondition(
                System.Windows.Automation.AutomationElement.ControlTypeProperty,
                System.Windows.Automation.ControlType.Window)))
        {
            try
            {
                Console.WriteLine($"SNAPSHOT Window '{window.Current.Name}' class '{window.Current.ClassName}'");
            }
            catch (System.Windows.Automation.ElementNotAvailableException)
            {
            }
        }
        // Try platform certificates newest-first until the archive
        // accepts one as its signer; dismiss rejections and continue.
        bool accepted = false;
        foreach (string cer in cers)
        {
            VaultFlows.NativeFileDialog("Select the independently trusted source signing certificate", cer, save: false);
            Thread.Sleep(1500);
            if (UiQuery.TryFindWindow("Vault master required") is not null)
            {
                accepted = true;
                break;
            }
            NativeInput.Key(NativeInput.VK_ESCAPE);
            Thread.Sleep(800);
        }
        Assert.True(accepted, "No TPM certificate was accepted as the archive signer.");
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickUntilClosed(phrase, "OK", Step);
        VaultFlows.AnswerMessage("Import vault", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(8));
        if (!UiQuery.WaitClosed(first, UiQuery.SlowTimeout))
            throw new InvalidOperationException("First-run restore did not finish.");
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after restore.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after restore.");
    }

    // Exports Platform-Crypto-Provider certificates with private keys,
    // newest first, as independently-trusted-signer candidates.
    private static IReadOnlyList<string> ExportTpmSignerCers()
    {
        var found = new List<(DateTime NotBefore, byte[] Raw)>();
        using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadOnly);
            foreach (var cert in store.Certificates)
            {
                try
                {
                    if (!cert.HasPrivateKey)
                        continue;
                    using var key = cert.GetRSAPrivateKey() as System.Security.Cryptography.RSACng;
                    if (key?.Key.Provider?.Provider != "Microsoft Platform Crypto Provider")
                        continue;
                    found.Add((cert.NotBefore, cert.RawData));
                }
                finally
                {
                    cert.Dispose();
                }
            }
        }
        var paths = new List<string>();
        int index = 0;
        foreach (var (_, raw) in found.OrderByDescending(c => c.NotBefore).Take(8))
        {
            string cer = Path.Combine(E2EContext.TempRoot, $"e2e-signer-{index++}.cer");
            File.WriteAllBytes(cer, raw);
            paths.Add(cer);
        }
        return paths;
    }
}
