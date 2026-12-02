using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;
internal static class HardwareTests
{
    internal static void Register()
    {
        TestRunner.Add("hardware/tpm-enrollment-and-restart", TpmEnrollmentAndRestart);
        TestRunner.Add("hardware/tpm-key-is-non-exportable", TpmKeyIsNonExportable);
        TestRunner.Add("hardware/tpm-portable-export-roundtrip", TpmPortableRoundtrip);
        TestRunner.Add("hardware/card-create-save-open-export-import", Lifecycle);
        TestRunner.Add("hardware/reseal-preserves-enrolled-card", Renewal);
        TestRunner.Add("windows-login/run-key-roundtrip-and-restore", LoginStartup);
    }

    private static LocalVaultSnapshot ReadStandard(string path, RSA key, RSA signer, AppController controller)
    {
        if (VaultTransfer.PeekExport(path).Version == 3)
            return VaultTransfer.ReadV3(path, key, signer, controller.Store.Load().Identity.PqSigningKeyId!);
        return VaultTransfer.Read(path, key, signer);
    }

    private static void TpmEnrollmentAndRestart()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1 on a disposable Windows TPM test profile.");
        UiWorkflowTests.Interactive();
        string directory = Directory.CreateTempSubdirectory("vaultee-tpm-enrollment-").FullName;
        VaultHardwareBinding? binding = null;
        try
        {
            using var pin = SecretBuffer.FromText("517294");
            string phrase;
            using (var controller = new AppController(directory))
            {
                Assert.Throws<InvalidOperationException>(() => controller.CreateVault());
                Assert.False(controller.Store.Exists, "Enrollment-free creation wrote a vault.");
                phrase = controller.CreateTpmVault(pin);
                binding = controller.ReadHardwareBinding();
                Assert.Equal(VaultHardwareBinding.Tpm, binding!.Mode);
                controller.StageSave(WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "TPM example"));
                controller.Export(Path.Combine(directory, "test.vaultee"));
            }

            SessionSecurity.Lock();
            using var restarted = new AppController(directory);
            restarted.ReloadCertificates();
            restarted.PinPrompt = _ => SecretBuffer.FromText("123456");
            using (var unapprovedKey = CngKey.Open(binding!.TpmKeyName!,
                new CngProvider("Microsoft Platform Crypto Provider"), CngKeyOpenOptions.Silent))
            using (var unapprovedRsa = new RSACng(unapprovedKey))
                Assert.Throws<CryptographicException>(() => unapprovedRsa.SignData([0], HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
            using var wrong = SecretBuffer.FromText("517295");
            Assert.Throws<CryptographicException>(() => SessionSecurity.Unlock(attempt => restarted.VerifyTpmUnlock(wrong, attempt)));
            Assert.True(SessionSecurity.IsLocked, "Wrong PIN unlocked the TPM vault.");
            SessionSecurity.Unlock(attempt => restarted.VerifyTpmUnlock(pin, attempt));
            string id = restarted.ListRecords().Single().RecordId;
            Check(restarted, id);
            SessionSecurity.Lock();
            Assert.Throws<CryptographicException>(() => SessionSecurity.Unlock(attempt => restarted.VerifyTpmUnlock(wrong, attempt)));
            SessionSecurity.Unlock(attempt => restarted.VerifyTpmUnlock(pin, attempt));
            using var key = TpmVaultKey.Open(binding!.TpmKeyName!, pin);
            using var rsa = new RSACng(key);
            using var signer = restarted.SignCert!.GetRSAPublicKey()!;
            var archive = ReadStandard(Path.Combine(directory, "test.vaultee"), rsa, signer, restarted);
            Assert.Equal(1, archive.Version);
            Assert.True(archive.Hardware is null, "A portable export contained the hardware binding.");
            byte[] previous = File.ReadAllBytes(restarted.Store.FilePath);
            using (var wrongMaster = new SecretBuffer(VaultMnemonic.EntropyBytes))
                Assert.Throws<CryptographicException>(() => restarted.Import(archive, wrongMaster));
            Assert.True(previous.SequenceEqual(File.ReadAllBytes(restarted.Store.FilePath)),
                "Rejected restore modified the enrolled vault.");
            using var master = VaultMnemonic.ToEntropy(phrase);
            restarted.Import(archive, master);
            Assert.Equal(binding, restarted.ReadHardwareBinding());
            Check(restarted, id);
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            if (binding is not null)
            {
                using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, binding.Signing, false))
                {
                    using (certificate)
                        store.Remove(certificate);
                }
                TpmVaultKey.DeleteOwnedKey(binding.TpmKeyName!);
            }
            Directory.Delete(directory, recursive: true);
        }
    }

    // The TPM private key must never leave its chip: no export policy, no PIN-less
    // use, and no private-material export. A different computer therefore holds
    // no key that can open a TPM-only export; see also
    // recovery-transfer/tpm-export-to-different-computer.
    private static void TpmKeyIsNonExportable()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1 on a disposable Windows TPM test profile.");
        UiWorkflowTests.Interactive();
        string directory = Directory.CreateTempSubdirectory("vaultee-tpm-noexport-").FullName;
        VaultHardwareBinding? binding = null;
        try
        {
            using var pin = SecretBuffer.FromText("517294");
            string archivePath = Path.Combine(directory, "tpm.vaultee");
            using (var controller = new AppController(directory))
            {
                controller.CreateTpmVault(pin);
                binding = controller.ReadHardwareBinding();
                Assert.Equal(VaultHardwareBinding.Tpm, binding!.Mode);
                using var key = TpmVaultKey.Open(binding.TpmKeyName!, pin);
                Assert.Equal(CngExportPolicies.None, key.ExportPolicy);
                using var rsa = new RSACng(key);
                Assert.Throws<CryptographicException>(() => { rsa.ExportParameters(true); });
                controller.StageSave(WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "TPM example"));
                controller.Export(archivePath);
            }

            SessionSecurity.Lock();
            using var restarted = new AppController(directory);
            restarted.ReloadCertificates();
            SessionSecurity.Unlock(attempt => restarted.VerifyTpmUnlock(pin, attempt));
            using var signer = restarted.SignCert!.GetRSAPublicKey()!;
            using var localKey = TpmVaultKey.Open(binding!.TpmKeyName!, pin);
            using var localRsa = new RSACng(localKey);
            var archive = ReadStandard(archivePath, localRsa, signer, restarted);
            Assert.Equal(1, archive.Version);
            Assert.True(archive.Hardware is null, "A portable export contained the hardware binding.");
            Assert.Equal(0, archive.DeviceMaster.Length);
            using var stranger = RSA.Create(2048);
            Assert.Throws<CryptographicException>(() => ReadStandard(archivePath, stranger, signer, restarted));
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            if (binding is not null)
            {
                using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, binding.Signing, false))
                {
                    using (certificate)
                        store.Remove(certificate);
                }
                TpmVaultKey.DeleteOwnedKey(binding.TpmKeyName!);
            }
            Directory.Delete(directory, recursive: true);
        }
    }

    // Portable export against a real TPM chip: the export translates
    // record keys through the TPM unwrap, the wrong code fails, and
    // re-import reseals to the same enrolled TPM with content intact.
    private static void TpmPortableRoundtrip()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1 on a disposable Windows TPM test profile.");
        UiWorkflowTests.Interactive();
        string directory = Directory.CreateTempSubdirectory("vaultee-tpm-portable-").FullName;
        VaultHardwareBinding? binding = null;
        try
        {
            using var pin = SecretBuffer.FromText("517294");
            string file = Path.Combine(directory, "portable.vaultee");
            using var code = VaultTransfer.GenerateExportCode();
            using (var controller = new AppController(directory))
            {
                controller.CreateTpmVault(pin);
                binding = controller.ReadHardwareBinding();
                controller.PinPrompt = _ => SecretBuffer.FromText("123456");
                controller.StageSave(WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "TPM portable"));
                controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
            }

            SessionSecurity.Lock();
            using var restarted = new AppController(directory);
            restarted.ReloadCertificates();
            SessionSecurity.Unlock(attempt => restarted.VerifyTpmUnlock(pin, attempt));
            restarted.PinPrompt = _ => SecretBuffer.FromText("123456");
            string? pqId = VaultTransfer.PeekExport(file).Version == 4
                ? restarted.Store.Load().Identity.PqSigningKeyId
                : null;
            using var wrong = VaultTransfer.GenerateExportCode();
            Assert.Throws<CryptographicException>(() =>
            {
                if (pqId is null)
                    restarted.ReadPortableImport(file, restarted.SignCert!, wrong);
                else
                    restarted.ReadPortableImportV4(file, restarted.SignCert!, wrong, pqId);
            });
            using var archive = pqId is null
                ? restarted.ReadPortableImport(file, restarted.SignCert!, code)
                : restarted.ReadPortableImportV4(file, restarted.SignCert!, code, pqId);
            using var master = VaultMnemonic.ToEntropy(restarted.RecoveryPhrase());
            restarted.ImportPortable(archive, master);
            Assert.Equal(binding, restarted.ReadHardwareBinding());
            Check(restarted, restarted.ListRecords().Single().RecordId);
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            if (binding is not null)
            {
                using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, binding.Signing, false))
                {
                    using (certificate)
                        store.Remove(certificate);
                }
                TpmVaultKey.DeleteOwnedKey(binding.TpmKeyName!);
            }
            Directory.Delete(directory, recursive: true);
        }
    }

    private static string Required(string key) => Environment.GetEnvironmentVariable(key) ?? throw new TestFailureException("Hardware test configuration missing: " + key);
    private sealed class Fixture : IDisposable
    {
        private readonly string directory = Path.Combine(Path.GetTempPath(), "vaultee-real-card-" + Guid.NewGuid().ToString("N"));
        internal readonly AppController Controller;
        internal readonly string Phrase;
        internal Fixture()
        {
            if (Environment.GetEnvironmentVariable("VAULTEE_TEST_HARDWARE") != "1")
                throw new TestSkippedException("Requires VAULTEE_TEST_HARDWARE=1 and dedicated test smart cards; provider PIN prompts are interactive.");
            Controller = new AppController(directory);
            Controller.Settings.EncThumbprint = Required("VAULTEE_TEST_CARD_ENC_THUMBPRINT");
            Controller.Settings.SignThumbprint = Required("VAULTEE_TEST_CARD_SIGN_THUMBPRINT");
            Controller.Settings.RecoveryThumbprint = Environment.GetEnvironmentVariable("VAULTEE_TEST_CARD_RECOVERY_THUMBPRINT");
            Controller.ReloadCertificates();
            if (!Controller.CertificatesReady)
                throw new TestFailureException("Configured hardware certificates are unavailable.");
            Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
            Phrase = Controller.CreateCardVault();
        }

        internal string Add()
        {
            var id = Guid.NewGuid().ToString("N");
            Controller.StageSave(WorkflowTests.Fixture.Input(id, "hardware-synthetic"));
            return id;
        }

        internal string FilePath => Path.Combine(directory, "hardware.vaultee");

        public void Dispose()
        {
            Controller.Dispose();
            Directory.Delete(directory, true);
        }
    }

    private static void LoginStartup()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_LOGIN") != "1")
            throw new TestSkippedException("Requires VAULTEE_TEST_WINDOWS_LOGIN=1; temporarily updates only the current user Vaultee Run value and restores it.");
        using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true) ?? throw new TestFailureException("Run key unavailable.");
        var original = key.GetValue("Vaultee");
        var kind = original is null ? Microsoft.Win32.RegistryValueKind.String : key.GetValueKind("Vaultee");
        try
        {
            LoginHelper.SetLaunchAtLogin(false);
            Assert.False(LoginHelper.IsLaunchAtLogin(), "Disable did not remove startup entry.");
            LoginHelper.SetLaunchAtLogin(true);
            Assert.True(LoginHelper.IsLaunchAtLogin(), "Enable did not add startup entry.");
            Assert.Equal("\"" + Application.ExecutablePath + "\"", key.GetValue("Vaultee") as string);
        }
        finally
        {
            if (original is null)
                key.DeleteValue("Vaultee", false);
            else
                key.SetValue("Vaultee", original, kind);
        }
    }

    private static void Check(AppController controller, string id)
    {
        using var lease = controller.Lease.Acquire();
        using var record = controller.OpenRecord(id, lease);
        Assert.True(record.PasswordString() == "synthetic-password", "Hardware password round trip failed.");
    }

    private static void Lifecycle()
    {
        using var source = new Fixture();
        var id = source.Add();
        Check(source.Controller, id);
        source.Controller.Export(source.FilePath);
        using var destination = new Fixture();
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.Import(destination.Controller.ReadImport(source.FilePath), master);
        Check(destination.Controller, id);
        destination.Controller.Delete(id);
        Assert.Equal(0, destination.Controller.ListRecords().Count);
    }

    private static void Renewal()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_HARDWARE") != "1")
            throw new TestSkippedException("Requires real-card test opt-in.");
        const string replacement = "0000000000000000000000000000000000000000";
        using var source = new Fixture();
        var id = source.Add();
        var before = source.Controller.Store.Load().Records.Single();
        source.Controller.Settings.EncThumbprint = replacement;
        source.Controller.ReloadCertificates();
        Assert.NotEqual(replacement, source.Controller.Settings.EncThumbprint,
            "Preferences must not override a hardware enrollment.");
        source.Controller.ResealAll(false);
        var after = source.Controller.Store.Load().Records.Single();
        Assert.Equal(before.Sealed.KeyId, after.Sealed.KeyId);
        Check(source.Controller, id);
        Assert.Equal(before.RecordVersion, after.RecordVersion);
    }
}
