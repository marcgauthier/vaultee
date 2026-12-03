// Cross-profile DPAPI isolation probes. Each test runs in a child process
// logged on as a synthetic local user (see
// CLIENT/tests/xprofile/Test-CrossProfileIsolation.ps1): setup-vault runs
// as user A with a real TPM, negative-open and positive-import run as user
// B. Without VAULTEE_XPROFILE_ROLE they skip, keeping normal suites green.
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class XProfileTests
{
    internal static void Register()
    {
        TestRunner.Add("xprofile/setup-vault", SetupVault);
        TestRunner.Add("xprofile/negative-open", NegativeOpen);
        TestRunner.Add("xprofile/positive-import", PositiveImport);
    }

    private sealed record StageSecrets(string Phrase, string RecordPin, string ExportCode, string RecordId, string Password, string? PqKeyId);

    private static string Role()
    {
        string? role = Environment.GetEnvironmentVariable("VAULTEE_XPROFILE_ROLE");
        if (string.IsNullOrEmpty(role))
            throw new TestSkippedException("Set VAULTEE_XPROFILE_ROLE to run cross-profile probes.");
        return role;
    }

    private static string RequiredEnv(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        if (string.IsNullOrEmpty(value))
            throw new TestSkippedException($"Set {name} to run cross-profile probes.");
        return value;
    }

    private static void RequireRole(string want)
    {
        string role = Role();
        if (!role.Equals(want, StringComparison.OrdinalIgnoreCase))
            throw new TestSkippedException($"Requires VAULTEE_XPROFILE_ROLE={want}.");
    }

    // Runs as user A: enrolls a real TPM vault, saves one record,
    // exports a portable archive, and stages the recovery materials
    // (phrase, record PIN, export code, signer certificate) for the
    // user-B probes. The driver wipes the staging directory after.
    // Probes run detached (no console capture), so failures are also
    // written to the staging directory for the driver to report.
    private static void Run(string label, Action body)
    {
        try
        {
            body();
        }
        catch (TestSkippedException)
        {
            throw;
        }
        catch (Exception ex)
        {
            try
            {
                string? stage = Environment.GetEnvironmentVariable("VAULTEE_XPROFILE_STAGE");
                if (!string.IsNullOrEmpty(stage))
                    File.WriteAllText(Path.Combine(stage, label + ".error"), ex.ToString());
            }
            catch { }
            throw;
        }
    }

    private static void SetupVault()
    {
        RequireRole("A");
        Run("setup-A", SetupVaultCore);
    }

    private static void SetupVaultCore()
    {
        string dir = RequiredEnv("VAULTEE_XPROFILE_DIR");
        string stage = RequiredEnv("VAULTEE_XPROFILE_STAGE");
        if (Directory.Exists(dir))
            Directory.Delete(dir, true);
        Directory.CreateDirectory(stage);
        using var controller = new AppController(dir);
        using var vaultPin = SecretBuffer.FromText("123456");
        string phrase = controller.CreateTpmVault(vaultPin);
        string recordId = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var input = new SecretInput
        {
            RecordId = recordId,
            Name = "cross-profile secret",
            Url = "https://profile-a.test",
            Username = "user-a",
            PasswordUtf8 = SecretBuffer.FromText("correct horse battery staple"),
            NotesUtf8 = SecretBuffer.FromText(""),
            PinUtf8 = SecretBuffer.FromText("654321"),
            Created = now,
            Modified = now,
            PasswordChanged = now,
        };
        controller.StageSave(input);
        using var code = VaultTransfer.GenerateExportCode();
        string exportFile = Path.Combine(stage, "profile-a.vaultee");
        controller.ExportPortable(exportFile, code, ExportSecretKind.GeneratedCode);
        File.WriteAllBytes(Path.Combine(stage, "signer.cer"), controller.SignCert!.RawData);
        var secrets = new StageSecrets(phrase, "654321", VaultMnemonic.ToPhrase(code.Span), recordId, "correct horse battery staple",
            controller.Store.Load().Identity.PqSigningKeyId);
        File.WriteAllText(Path.Combine(stage, "secrets.json"), JsonSerializer.Serialize(secrets));
    }

    // Runs as user B against a copy of user A's vault directory:
    // opening it must fail closed at DPAPI unprotection. If the
    // vault opens, profile isolation is broken and the test fails.
    private static void NegativeOpen()
    {
        RequireRole("B");
        Run("negative-B", NegativeOpenCore);
    }

    private static void NegativeOpenCore()
    {
        string dir = RequiredEnv("VAULTEE_XPROFILE_DIR");
        using var controller = new AppController(dir);
        try
        {
            using var lease = controller.Lease.Acquire();
            var records = controller.ListRecords();
            throw new TestFailureException(
                $"ISOLATION BROKEN: profile B opened profile A's vault ({records.Count} record(s) listed).");
        }
        catch (CryptographicException ex) when (ex.Message.StartsWith("DPAPI unprotection failed", StringComparison.Ordinal))
        {
            Console.WriteLine($"Expected DPAPI refusal: {ex.Message}");
            File.WriteAllText(Path.Combine(RequiredEnv("VAULTEE_XPROFILE_STAGE"), "negative-B.done"), ex.Message);
        }
    }

    // Runs as user B with a fresh directory: enrolls B's own TPM
    // vault, imports A's portable export with the staged code,
    // phrase, and record PIN, and opens the recovered record. This
    // is the positive control proving B's profile works and the
    // authorized path is intact.
    private static void PositiveImport()
    {
        RequireRole("B");
        Run("positive-B", PositiveImportCore);
    }

    private static void PositiveImportCore()
    {
        string dir = RequiredEnv("VAULTEE_XPROFILE_DIR");
        string stage = RequiredEnv("VAULTEE_XPROFILE_STAGE");
        if (Directory.Exists(dir))
            Directory.Delete(dir, true);
        var secrets = JsonSerializer.Deserialize<StageSecrets>(File.ReadAllText(Path.Combine(stage, "secrets.json")))
            ?? throw new TestFailureException("Missing staged secrets.");
        using var controller = new AppController(dir);
        using var vaultPin = SecretBuffer.FromText("789012");
        controller.CreateTpmVault(vaultPin);
        using var signer = new X509Certificate2(File.ReadAllBytes(Path.Combine(stage, "signer.cer")));
        using var code = VaultMnemonic.ToEntropy(secrets.ExportCode);
        string exportFile = Path.Combine(stage, "profile-a.vaultee");
        using var archive = secrets.PqKeyId is null
            ? controller.ReadPortableImport(exportFile, signer, code)
            : controller.ReadPortableImportV4(exportFile, signer, code, secrets.PqKeyId);
        controller.PinPrompt = _ => SecretBuffer.FromText(secrets.RecordPin);
        using var master = VaultMnemonic.ToEntropy(secrets.Phrase);
        controller.ImportPortable(archive, master);
        using var lease = controller.Lease.Acquire();
        using var record = controller.OpenRecord(secrets.RecordId, lease);
        Assert.Equal(secrets.Password, record.PasswordString());
        File.WriteAllText(Path.Combine(stage, "positive-B.done"), "recovered " + secrets.RecordId);
    }
}
