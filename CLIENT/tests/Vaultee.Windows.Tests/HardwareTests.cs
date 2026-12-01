using System.Security.Cryptography;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;
internal static class HardwareTests
{
    internal static void Register()
    {
        TestRunner.Add("hardware/card-create-save-open-export-import", Lifecycle);
        TestRunner.Add("hardware/renew-to-replacement-card", Renewal);
        TestRunner.Add("windows-login/run-key-roundtrip-and-restore", LoginStartup);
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
            Phrase = Controller.CreateVault();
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
        var replacement = Required("VAULTEE_TEST_CARD_NEW_ENC_THUMBPRINT");
        using var source = new Fixture();
        var id = source.Add();
        var before = source.Controller.Store.Load().Records.Single();
        source.Controller.Settings.EncThumbprint = replacement;
        source.Controller.ReloadCertificates();
        source.Controller.ResealAll(false);
        var after = source.Controller.Store.Load().Records.Single();
        Assert.NotEqual(before.Sealed.KeyId, after.Sealed.KeyId, "Replacement card must have a different certificate.");
        Check(source.Controller, id);
        Assert.Equal(before.RecordVersion, after.RecordVersion);
    }
}
