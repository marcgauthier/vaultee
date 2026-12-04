using System.Security.Cryptography.X509Certificates;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// First-run disaster recovery: wipe the vault, then restore a portable
// TPM export through the fresh-enrollment path with real typing,
// including the independently trusted .cer signer pick. A standard
// export cannot work here: it is sealed to the wiped TPM key, and the
// manual requires the portable export for cardless TPM vaults. Runs
// second to last: it re-enrolls the TPM identity, so only revocation
// runs after it.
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
        UiQuery.MenuClick(main, "File", "Export portable vault (TPM)…");
        var choice = UiQuery.FindWindow("Portable export", Step);
        UiQuery.ClickUntilClosed(choice, "OK", Step);
        VaultFlows.NativeFileDialog("Save As", archive, save: true);
        var sheet = UiQuery.FindWindow("Portable export code", UiQuery.SlowTimeout);
        string code = VaultFlows.ReadRecoverySheet(sheet);
        Assert.Equal(12, code.Split(' ').Length);
        VaultFlows.CloseRecoverySheet(sheet);
        Assert.True(File.Exists(archive), "Restore snapshot was not written.");
        string cer = ExportSignerCerByThumbprint();

        AppDriver.Stop();
        Directory.Delete(ProfileGuard.VaultDirectory, recursive: true);
        AppDriver.Launch();
        var first = UiQuery.FindWindow("Vaultee — create or import a local vault", Step);
        UiQuery.ClickRadioButton(first, "TPM-backed private store", Step);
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
        var secret = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(secret, "Export code", code, Step);
        UiQuery.ClickUntilClosed(secret, "OK", Step);
        var phrase = UiQuery.FindWindow("Vault master required", Step);
        UiQuery.TypeInto(phrase, "Recovery phrase", E2EContext.CurrentPhrase, Step);
        UiQuery.ClickUntilClosed(phrase, "OK", Step);
        VaultFlows.AnswerMessage("Import vault", "OK");
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(8));
        if (!UiQuery.WaitClosed(first, UiQuery.SlowTimeout))
        {
            UiShots.Capture(first, "restore-stuck");
            throw UiQuery.Fail("First-run restore did not finish.", first);
        }
        Thread.Sleep(1000);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Record A missing after restore.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Note missing after restore.");
        TransferAssertions.ContentsSurviveRestart();
    }

    // Exports the vault's actual signing certificate, located by the
    // thumbprint captured at enrollment, falling back to the settings
    // file when enrollment was filtered out of the run.
    private static string ExportSignerCerByThumbprint()
    {
        string? want = E2EContext.EnrolledSignerThumbprint;
        if (string.IsNullOrWhiteSpace(want))
        {
            using var settings = System.Text.Json.JsonDocument.Parse(
                File.ReadAllText(Path.Combine(ProfileGuard.VaultDirectory, "local-settings.json")));
            want = settings.RootElement.TryGetProperty("SignThumbprint", out var element)
                ? element.GetString() : null;
        }
        if (string.IsNullOrWhiteSpace(want))
            throw new InvalidOperationException("Live vault has no signing thumbprint.");
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        foreach (var cert in store.Certificates)
        {
            try
            {
                if (!string.Equals(cert.Thumbprint, want, StringComparison.OrdinalIgnoreCase))
                    continue;
                string cer = Path.Combine(E2EContext.TempRoot, "e2e-signer.cer");
                File.WriteAllBytes(cer, cert.RawData);
                return cer;
            }
            finally
            {
                cert.Dispose();
            }
        }
        throw new InvalidOperationException("Signing certificate not found in the user store.");
    }
}
