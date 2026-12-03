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
        var reauth = UiQuery.FindWindow("Vault PIN required", Step);
        VaultFlows.TypeAccessPin(reauth, E2EContext.VaultPin);
        Thread.Sleep(1000);
        Assert.True(File.Exists(archive), "Restore snapshot was not written.");
        string cer = ExportTpmSignerCer();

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
        VaultFlows.NativeFileDialog("Select the independently trusted source signing certificate", cer, save: false);
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickButton(phrase, "OK", Step);
        if (!UiQuery.WaitClosed(phrase, Step))
            throw new InvalidOperationException("Phrase entry did not close.");
        VaultFlows.AnswerMessage("Import vault", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(8));
        if (!UiQuery.WaitClosed(first, UiQuery.SlowTimeout))
            throw new InvalidOperationException("First-run restore did not finish.");
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after restore.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after restore.");
    }

    // Exports the newest Platform-Crypto-Provider certificate with a
    // private key as the independently trusted source signer.
    private static string ExportTpmSignerCer()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        X509Certificate2? newest = null;
        foreach (var cert in store.Certificates)
        {
            try
            {
                if (!cert.HasPrivateKey)
                    continue;
                using var key = cert.GetRSAPrivateKey() as System.Security.Cryptography.RSACng;
                if (key?.Key.Provider?.Provider != "Microsoft Platform Crypto Provider")
                    continue;
                if (newest is null || cert.NotBefore > newest.NotBefore)
                {
                    newest?.Dispose();
                    newest = new X509Certificate2(cert);
                }
            }
            finally
            {
                cert.Dispose();
            }
        }
        if (newest is null)
            throw new InvalidOperationException("No TPM platform certificate found in the user store.");
        try
        {
            string cer = Path.Combine(E2EContext.TempRoot, "e2e-signer.cer");
            File.WriteAllBytes(cer, newest.RawData);
            return cer;
        }
        finally
        {
            newest.Dispose();
        }
    }
}
