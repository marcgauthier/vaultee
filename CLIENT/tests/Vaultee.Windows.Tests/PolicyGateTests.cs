using Microsoft.Win32;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class PolicyGateTests
{
    internal static void Register()
    {
        TestRunner.Add("policy-gates/export-blocked-by-machine-policy", ExportBlocked);
        TestRunner.Add("policy-gates/import-and-csv-blocked", ImportBlocked);
        TestRunner.Add("policy-gates/portable-passphrase-floor", PassphraseFloor);
        TestRunner.Add("policy-gates/export-reauth-fresh-proof", ExportReauth);
        TestRunner.Add("policy-gates/effective-idle-cache-and-restrictions", EffectiveRestrictions);
        TestRunner.Add("policy-gates/backup-location-restricted", BackupLocation);
        TestRunner.Add("policy-gates/session-deadline-locks", SessionDeadlineLocks);
        TestRunner.Add("policy-gates/registry-reader-types", RegistryReaderTypes);
        TestRunner.Add("policy-gates/registry-watcher-fires", RegistryWatcherFires);
    }

    private static EnterprisePolicy Deny(string name)
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[name] = 0;
        return EnterprisePolicy.Load(machine, null);
    }

    private static void EnsureUnlocked() => SessionSecurity.Unlock(() => { });

    private static void ExportBlocked()
    {
        EnsureUnlocked();
        using var f = new WorkflowTests.Fixture(policyProvider: () => Deny(EnterprisePolicy.Names.AllowEncryptedExport));
        byte[] before = f.Disk();
        string file = Path.Combine(f.DirectoryPath, "blocked.vaultee");
        Assert.Throws<PolicyViolationException>(() => f.Controller.Export(file));
        Assert.False(File.Exists(file), "Blocked export created a file.");
        f.Unchanged(before);

        using var allowed = new WorkflowTests.Fixture();
        string ok = Path.Combine(allowed.DirectoryPath, "ok.vaultee");
        allowed.Controller.Export(ok);
        Assert.True(File.Exists(ok), "Unrestricted export did not produce a file.");
    }

    private static void ImportBlocked()
    {
        EnsureUnlocked();
        using var f = new WorkflowTests.Fixture(policyProvider: () => Deny(EnterprisePolicy.Names.AllowVaultImport));
        byte[] before = f.Disk();
        using var master = SecretBuffer.FromText("1234567890123456");
        Assert.Throws<PolicyViolationException>(() => f.Controller.Import(new LocalVaultSnapshot(), master));
        using var batchPin = SecretBuffer.FromText("123456");
        Assert.Throws<PolicyViolationException>(() => f.Controller.ImportCsv([], batchPin));
        f.Unchanged(before);

        using var p = new WorkflowTests.Fixture(policyProvider: () => Deny(EnterprisePolicy.Names.AllowPortableImport));
        using var archive = new PortableArchive(new LocalVaultSnapshot(), ExportSecretKind.GeneratedCode,
            SecretBuffer.FromText("0123456789abcdef0123456789abcdef"), new Dictionary<string, byte[]>());
        Assert.Throws<PolicyViolationException>(() => p.Controller.MergePortable(archive, master, []));
    }

    private static void PassphraseFloor()
    {
        EnsureUnlocked();
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MinExportPassphraseLength] = 20;
        var policy = EnterprisePolicy.Load(machine, null);
        using var f = new WorkflowTests.Fixture(policyProvider: () => policy);
        using var shortSecret = SecretBuffer.FromText("1234567890123456789");
        Assert.Equal(19, shortSecret.Length);
        Assert.Throws<PolicyViolationException>(() => f.Controller.ExportPortable(
            Path.Combine(f.DirectoryPath, "short.vaultee"), shortSecret, ExportSecretKind.UserPassword));
        using var longSecret = SecretBuffer.FromText("twenty-characters!!!");
        string file = Path.Combine(f.DirectoryPath, "long.vaultee");
        f.Controller.ExportPortable(file, longSecret, ExportSecretKind.UserPassword);
        Assert.True(File.Exists(file), "Policy-compliant portable export did not produce a file.");
    }

    private static void ExportReauth()
    {
        EnsureUnlocked();
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.RequireReauthOnExport] = 1;
        var policy = EnterprisePolicy.Load(machine, null);
        using var f = new WorkflowTests.Fixture(policyProvider: () => policy);
        // Synthetic certificates carry private keys, so the fresh hardware
        // proof succeeds without any card.
        string file = Path.Combine(f.DirectoryPath, "reauth.vaultee");
        f.Controller.Export(file);
        Assert.True(File.Exists(file), "Export with fresh proof did not produce a file.");

        using var g = new WorkflowTests.Fixture(policyProvider: () => policy);
        g.Controller.Settings.EncThumbprint = null;
        g.Controller.Settings.SignThumbprint = null;
        g.Controller.ReloadCertificates();
        Assert.Throws<InvalidOperationException>(() =>
            g.Controller.Export(Path.Combine(g.DirectoryPath, "nokeys.vaultee")));
    }

    private static void EffectiveRestrictions()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 120;
        machine.Dwords[EnterprisePolicy.Names.MaxPINCacheSeconds] = 300;
        machine.Dwords[EnterprisePolicy.Names.MaxFailedUnlockAttempts] = 3;
        machine.Dwords[EnterprisePolicy.Names.AllowLocalBackup] = 0;
        var policy = EnterprisePolicy.Load(machine, null);
        using var f = new WorkflowTests.Fixture(policyProvider: () => policy);
        f.Controller.Settings.IdleLockMinutes = 15;
        f.Controller.Settings.PinCacheMinutes = 10;
        Assert.Equal(2, f.Controller.EffectiveIdleLockMinutes());
        Assert.Equal(5, f.Controller.EffectivePinCacheMinutes());
        f.Controller.RefreshPolicy();
        Assert.Equal(3, f.Controller.PinLockout.MaxAttempts);
        Assert.False(f.Controller.Store.AllowLocalBackup, "AllowLocalBackup=0 was not applied.");
    }

    private static void BackupLocation()
    {
        EnsureUnlocked();
        string adminDir = Path.Combine(Path.GetTempPath(), "vaultee-policy-admin-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(adminDir);
        try
        {
            var machine = new MemoryPolicyReader();
            machine.Dwords[EnterprisePolicy.Names.AllowUserBackupLocation] = 0;
            machine.Strings[EnterprisePolicy.Names.VaultStoragePath] = adminDir;
            var policy = EnterprisePolicy.Load(machine, null);
            using var f = new WorkflowTests.Fixture(policyProvider: () => policy);
            Assert.Throws<PolicyViolationException>(() => f.Controller.Export(
                Path.Combine(f.DirectoryPath, "outside.vaultee")));
            string inside = Path.Combine(adminDir, "inside.vaultee");
            f.Controller.Export(inside);
            Assert.True(File.Exists(inside), "Export to the admin directory did not produce a file.");
        }
        finally
        {
            Directory.Delete(adminDir, true);
        }
    }

    private static void SessionDeadlineLocks()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Requires interactive test desktop.");
        SessionSecurity.Unlock(() => { });
        long now = 0;
        int? limit = 300;
        using var deadline = new SessionDeadline(() => limit, () => now, startTimer: false);
        try
        {
            now = 299999;
            deadline.Poll();
            SessionSecurity.RequireUnlocked();
            now = 300000;
            deadline.Poll();
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
            SessionSecurity.Unlock(() => { });
            limit = null;
            now += 10_000_000;
            deadline.Poll();
            SessionSecurity.RequireUnlocked();
        }
        finally
        {
            deadline.Dispose();
            SessionSecurity.Unlock(() => { });
        }
    }

    private static void RegistryReaderTypes()
    {
        string path = @"SOFTWARE\VaulteePolicyReaderTest-" + Guid.NewGuid().ToString("N");
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        try
        {
            using (var key = baseKey.CreateSubKey(path))
            {
                if (key is null)
                    throw new TestSkippedException("Could not create a test registry key.");
                key.SetValue("D1", 1, RegistryValueKind.DWord);
                key.SetValue("Big", unchecked((int)0xFFFFFFFF), RegistryValueKind.DWord);
                key.SetValue("S1", "hello", RegistryValueKind.String);
                key.SetValue("M1", new[] { "a", "b" }, RegistryValueKind.MultiString);
                key.SetValue("Wrong", "x", RegistryValueKind.String);
            }
            var reader = new WindowsPolicyReader(RegistryHive.CurrentUser, path);
            Assert.True(reader.TryReadDword("D1", out uint d1) && d1 == 1, "DWORD read failed.");
            Assert.True(reader.TryReadDword("Big", out uint big) && big == 0xFFFFFFFF, "High-bit DWORD failed.");
            Assert.False(reader.TryReadDword("Wrong", out _), "String value read as DWORD.");
            Assert.False(reader.TryReadDword("Missing", out _), "Missing value read as DWORD.");
            Assert.True(reader.TryReadString("S1", out string? s1) && s1 == "hello", "String read failed.");
            Assert.False(reader.TryReadString("D1", out _), "DWORD value read as string.");
            Assert.True(reader.TryReadMultiString("M1", out string[]? m1) && m1 is ["a", "b"], "Multi-string read failed.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            throw new TestSkippedException("Registry test key is not writable here.");
        }
        finally
        {
            baseKey.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
        }
    }

    private static void RegistryWatcherFires()
    {
        string path = @"SOFTWARE\VaulteePolicyWatcherTest-" + Guid.NewGuid().ToString("N");
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        try
        {
            using (var key = baseKey.CreateSubKey(path))
            {
                if (key is null)
                    throw new TestSkippedException("Could not create a test registry key.");
                key.SetValue("Tick", 0, RegistryValueKind.DWord);
            }
            using var fired = new ManualResetEventSlim(false);
            using var watcher = new PolicyWatcher(RegistryHive.CurrentUser, () => fired.Set(), path);
            bool observed = false;
            for (int round = 0; round < 6 && !observed; round++)
            {
                using (var key = baseKey.OpenSubKey(path, writable: true))
                    key?.SetValue("Tick", round + 1, RegistryValueKind.DWord);
                observed = fired.Wait(2000);
            }
            Assert.True(observed, "Registry change was not reported.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            throw new TestSkippedException("Registry test key is not writable here.");
        }
        finally
        {
            baseKey.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
        }
    }
}
