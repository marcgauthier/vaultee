using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

public static class PolicyTests
{
    public static void Register()
    {
        TestRunner.Add("policy/defaults-preserve-current-behavior", DefaultsPreserveCurrentBehavior);
        TestRunner.Add("policy/machine-beats-user", MachineBeatsUser);
        TestRunner.Add("policy/invalid-machine-falls-back-to-user", InvalidMachineFallsBackToUser);
        TestRunner.Add("policy/invalid-user-means-not-configured", InvalidUserMeansNotConfigured);
        TestRunner.Add("policy/boolean-rejects-non-boolean", BooleanRejectsNonBoolean);
        TestRunner.Add("policy/idle-clamp-keeps-shorter-user-choice", IdleClampKeepsShorterUserChoice);
        TestRunner.Add("policy/pin-cache-cap-and-disable", PinCacheCapAndDisable);
        TestRunner.Add("policy/session-deadline-range", SessionDeadlineRange);
        TestRunner.Add("policy/export-gates-throw-with-source", ExportGatesThrowWithSource);
        TestRunner.Add("policy/passphrase-floor-only-rises", PassphraseFloorOnlyRises);
        TestRunner.Add("policy/backup-location-restriction", BackupLocationRestriction);
        TestRunner.Add("policy/server-schema-parses", ServerSchemaParses);
        TestRunner.Add("policy/string-bounds-reject", StringBoundsReject);
        TestRunner.Add("policy/reader-failure-means-not-configured", ReaderFailureMeansNotConfigured);
        TestRunner.Add("policy/lockout-threshold-default-five", LockoutThresholdDefault);
        TestRunner.Add("policy/lockout-threshold-policy-tightens", LockoutThresholdTightens);
        TestRunner.Add("policy/lockout-threshold-clamped", LockoutThresholdClamped);
    }

    private static void DefaultsPreserveCurrentBehavior()
    {
        var policy = EnterprisePolicy.Load(null, null);
        Assert.True(policy.EncryptedExportAllowed, "encrypted export default");
        Assert.True(policy.PortableExportAllowed, "portable export default");
        Assert.True(policy.VaultImportAllowed, "vault import default");
        Assert.True(policy.PortableImportAllowed, "portable import default");
        Assert.True(policy.PrintingAllowed, "printing default");
        Assert.True(policy.LocalBackupAllowed, "local backup default");
        Assert.True(policy.PinCacheAllowed, "PIN cache default");
        Assert.False(policy.ReauthOnExportRequired, "re-auth default");
        Assert.False(policy.LockOnMinimizeEnabled, "minimize lock default");
        Assert.False(policy.BackupLocationRestricted, "backup location default");
        Assert.Equal(5, policy.FailedUnlockThreshold);
        Assert.Equal(12, policy.ExportPassphraseFloor);
        Assert.Equal(5, policy.EffectiveIdleLockMinutes(5));
        Assert.Equal(10, policy.EffectivePinCacheMinutes(10));
        Assert.Null(policy.MaxSessionSeconds);
        Assert.Null(policy.VaultStoragePath);
        Assert.Equal(PolicySource.Default, policy.SourceOf(EnterprisePolicy.Names.AllowEncryptedExport));
    }

    private static void MachineBeatsUser()
    {
        var machine = new MemoryPolicyReader();
        var user = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 300;
        user.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 600;
        machine.Dwords[EnterprisePolicy.Names.AllowEncryptedExport] = 0;
        user.Dwords[EnterprisePolicy.Names.AllowEncryptedExport] = 1;
        var policy = EnterprisePolicy.Load(machine, user);
        Assert.Equal(300u, policy.MaxIdleLockSeconds);
        Assert.False(policy.EncryptedExportAllowed, "machine deny wins");
        Assert.Equal(PolicySource.MachinePolicy, policy.SourceOf(EnterprisePolicy.Names.AllowEncryptedExport));
        Assert.Equal(5, policy.EffectiveIdleLockMinutes(15));
    }

    private static void InvalidMachineFallsBackToUser()
    {
        var machine = new MemoryPolicyReader();
        var user = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 30; // Below the 60s floor.
        user.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 600;
        machine.Dwords[EnterprisePolicy.Names.AllowEncryptedExport] = 7; // Not a boolean.
        user.Dwords[EnterprisePolicy.Names.AllowEncryptedExport] = 0;
        var policy = EnterprisePolicy.Load(machine, user);
        Assert.Equal(600u, policy.MaxIdleLockSeconds);
        Assert.False(policy.EncryptedExportAllowed, "user deny survives invalid machine value");
    }

    private static void InvalidUserMeansNotConfigured()
    {
        var user = new MemoryPolicyReader();
        user.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 99999;
        user.Dwords[EnterprisePolicy.Names.AllowEncryptedExport] = 2;
        var policy = EnterprisePolicy.Load(null, user);
        Assert.Null(policy.MaxIdleLockSeconds);
        Assert.True(policy.EncryptedExportAllowed, "invalid user value is Not Configured");
    }

    private static void BooleanRejectsNonBoolean()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.RequireReauthOnExport] = 2;
        var policy = EnterprisePolicy.Load(machine, null);
        Assert.False(policy.ReauthOnExportRequired, "non-boolean is Not Configured, default off");
        machine.Dwords[EnterprisePolicy.Names.RequireReauthOnExport] = 1;
        Assert.True(EnterprisePolicy.Load(machine, null).ReauthOnExportRequired, "explicit 1 enables");
    }

    private static void IdleClampKeepsShorterUserChoice()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 300;
        var policy = EnterprisePolicy.Load(machine, null);
        Assert.Equal(2, policy.EffectiveIdleLockMinutes(2));
        Assert.Equal(5, policy.EffectiveIdleLockMinutes(15));
        Assert.Equal(5, policy.EffectiveIdleLockMinutes(120));
        machine.Dwords[EnterprisePolicy.Names.MaxIdleLockSeconds] = 90;
        Assert.Equal(1, EnterprisePolicy.Load(machine, null).EffectiveIdleLockMinutes(15));
    }

    private static void PinCacheCapAndDisable()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MaxPINCacheSeconds] = 300;
        Assert.Equal(5, EnterprisePolicy.Load(machine, null).EffectivePinCacheMinutes(10));
        Assert.Equal(2, EnterprisePolicy.Load(machine, null).EffectivePinCacheMinutes(2));
        machine.Dwords[EnterprisePolicy.Names.MaxPINCacheSeconds] = 30;
        Assert.Equal(0, EnterprisePolicy.Load(machine, null).EffectivePinCacheMinutes(10));
        machine.Dwords.Remove(EnterprisePolicy.Names.MaxPINCacheSeconds);
        machine.Dwords[EnterprisePolicy.Names.AllowPINCache] = 0;
        Assert.Equal(0, EnterprisePolicy.Load(machine, null).EffectivePinCacheMinutes(10));
    }

    private static void SessionDeadlineRange()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MaxSessionSeconds] = 60; // Below the 300s floor.
        Assert.Null(EnterprisePolicy.Load(machine, null).MaxSessionSeconds);
        machine.Dwords[EnterprisePolicy.Names.MaxSessionSeconds] = 28800;
        Assert.Equal(28800u, EnterprisePolicy.Load(machine, null).MaxSessionSeconds);
    }

    private static void ExportGatesThrowWithSource()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.AllowEncryptedExport] = 0;
        var policy = EnterprisePolicy.Load(machine, null);
        var error = Assert.Throws<PolicyViolationException>(() => policy.RequireEncryptedExport());
        Assert.Contains(error.Message, "machine policy");
        Assert.Contains(error.Message, EnterprisePolicy.Names.AllowEncryptedExport);
        var user = new MemoryPolicyReader();
        user.Dwords[EnterprisePolicy.Names.AllowPortableExport] = 0;
        var userPolicy = Assert.Throws<PolicyViolationException>(() =>
            EnterprisePolicy.Load(null, user).RequirePortableExport());
        Assert.Contains(userPolicy.Message, "user policy");
        EnterprisePolicy.Default.RequireEncryptedExport();
        EnterprisePolicy.Default.RequirePortableExport();
        EnterprisePolicy.Default.RequireVaultImport();
        EnterprisePolicy.Default.RequirePortableImport();
        EnterprisePolicy.Default.RequirePrinting();
    }

    private static void PassphraseFloorOnlyRises()
    {
        var machine = new MemoryPolicyReader();
        machine.Dwords[EnterprisePolicy.Names.MinExportPassphraseLength] = 4; // Below built-in 12.
        Assert.Equal(12, EnterprisePolicy.Load(machine, null).ExportPassphraseFloor);
        machine.Dwords[EnterprisePolicy.Names.MinExportPassphraseLength] = 16;
        var policy = EnterprisePolicy.Load(machine, null);
        Assert.Equal(16, policy.ExportPassphraseFloor);
        Assert.Throws<PolicyViolationException>(() => policy.RequireExportPassphraseLength(15));
        policy.RequireExportPassphraseLength(16);
        machine.Dwords[EnterprisePolicy.Names.MinExportPassphraseLength] = 200; // Above dialog max 128.
        Assert.Equal(12, EnterprisePolicy.Load(machine, null).ExportPassphraseFloor);
    }

    private static void BackupLocationRestriction()
    {
        string adminDir = Path.Combine(Path.GetTempPath(), "VaulteePolicyTest-" + Guid.NewGuid().ToString("N"));
        try
        {
            var machine = new MemoryPolicyReader();
            machine.Dwords[EnterprisePolicy.Names.AllowUserBackupLocation] = 0;
            Assert.False(EnterprisePolicy.Load(machine, null).BackupLocationRestricted,
                "restriction needs the admin directory too");
            machine.Strings[EnterprisePolicy.Names.VaultStoragePath] = adminDir;
            var policy = EnterprisePolicy.Load(machine, null);
            Assert.True(policy.BackupLocationRestricted, "both values restrict");
            policy.RequireBackupLocation(Path.Combine(adminDir, "export.vaultee"));
            Assert.Throws<PolicyViolationException>(() =>
                policy.RequireBackupLocation(Path.Combine(Path.GetTempPath(), "elsewhere.vaultee")));
            // A sibling directory sharing a name prefix must not match.
            Assert.Throws<PolicyViolationException>(() =>
                policy.RequireBackupLocation(adminDir + "-sibling" + Path.DirectorySeparatorChar + "x.vaultee"));
        }
        finally
        {
            if (Directory.Exists(adminDir))
                Directory.Delete(adminDir, true);
        }
    }

    private static void ServerSchemaParses()
    {
        var machine = new MemoryPolicyReader();
        machine.Strings[EnterprisePolicy.Names.ServerURL] = "https://vault.example.com";
        machine.Dwords[EnterprisePolicy.Names.RequireMutualTLS] = 1;
        machine.Dwords[EnterprisePolicy.Names.MaxOfflineDays] = 30;
        machine.MultiStrings[EnterprisePolicy.Names.TrustedServerCA] = ["CN=Example Root", "CN=Example Issuing"];
        var policy = EnterprisePolicy.Load(machine, null);
        Assert.Equal("https://vault.example.com", policy.ServerURL);
        Assert.Equal(true, policy.RequireMutualTLS);
        Assert.Equal(30u, policy.MaxOfflineDays);
        Assert.NotNull(policy.TrustedServerCA);
        Assert.Equal(2, policy.TrustedServerCA!.Length);
        Assert.Equal(PolicySource.MachinePolicy, policy.SourceOf(EnterprisePolicy.Names.ServerURL));
        Assert.Null(EnterprisePolicy.Default.ServerURL);
        Assert.Null(EnterprisePolicy.Default.RequireMutualTLS);
    }

    private static void StringBoundsReject()
    {
        var machine = new MemoryPolicyReader();
        machine.Strings[EnterprisePolicy.Names.ServerURL] = new string('x', EnterprisePolicy.MaxStringLength + 1);
        Assert.Null(EnterprisePolicy.Load(machine, null).ServerURL);
        machine.Strings[EnterprisePolicy.Names.ServerURL] = "https://vault.example.com";
        Assert.Equal("https://vault.example.com", EnterprisePolicy.Load(machine, null).ServerURL);
        machine.MultiStrings[EnterprisePolicy.Names.TrustedServerCA] = [];
        Assert.Null(EnterprisePolicy.Load(machine, null).TrustedServerCA);
        var tooMany = new string[EnterprisePolicy.MaxListEntries + 1];
        Array.Fill(tooMany, "x");
        machine.MultiStrings[EnterprisePolicy.Names.TrustedServerCA] = tooMany;
        Assert.Null(EnterprisePolicy.Load(machine, null).TrustedServerCA);
    }

    private sealed class ThrowingReader : IPolicyValueReader
    {
        public bool TryReadDword(string name, out uint value) => throw new UnauthorizedAccessException();
        public bool TryReadString(string name, out string? value) => throw new UnauthorizedAccessException();
        public bool TryReadMultiString(string name, out string[]? value) => throw new UnauthorizedAccessException();
    }

    private static void ReaderFailureMeansNotConfigured()
    {
        var policy = EnterprisePolicy.Load(new ThrowingReader(), new ThrowingReader());
        Assert.True(policy.EncryptedExportAllowed, "unreadable policy is Not Configured");
        Assert.Equal(PolicySource.Default, policy.SourceOf(EnterprisePolicy.Names.AllowEncryptedExport));
    }

    private sealed class XorProtector : Vaultee.Core.Crypto.IDataProtector
    {
        public byte[] Protect(byte[] plaintext) => plaintext.Select(b => (byte)(b ^ 0x5A)).ToArray();
        public byte[] Unprotect(byte[] blob) => blob.Select(b => (byte)(b ^ 0x5A)).ToArray();
    }

    private static PinLockoutStore NewLockoutStore(string dir)
    {
        Directory.CreateDirectory(dir);
        DateTimeOffset now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
        return new PinLockoutStore(Path.Combine(dir, "pin-lockout.dat"), new XorProtector(), () => now);
    }

    private static void LockoutThresholdDefault()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-policy-lockout-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = NewLockoutStore(dir);
            Assert.Equal(5, store.MaxAttempts);
            for (int i = 0; i < 4; i++)
                store.RecordFailure("vault-1", "rec-1");
            Assert.Throws<VaultPinLockoutException>(() => store.RecordFailure("vault-1", "rec-1"));
        }
        finally { Directory.Delete(dir, true); }
    }

    private static void LockoutThresholdTightens()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-policy-lockout-" + Guid.NewGuid().ToString("N"));
        try
        {
            var machine = new MemoryPolicyReader();
            machine.Dwords[EnterprisePolicy.Names.MaxFailedUnlockAttempts] = 3;
            var store = NewLockoutStore(dir);
            store.MaxAttempts = EnterprisePolicy.Load(machine, null).FailedUnlockThreshold;
            store.RecordFailure("vault-1", "rec-1");
            store.RecordFailure("vault-1", "rec-1");
            var locked = Assert.Throws<VaultPinLockoutException>(() => store.RecordFailure("vault-1", "rec-1"));
            Assert.Equal(TimeSpan.FromMinutes(1), locked.RemainingLockout);
        }
        finally { Directory.Delete(dir, true); }
    }

    private static void LockoutThresholdClamped()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-policy-lockout-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = NewLockoutStore(dir);
            store.MaxAttempts = 1;
            Assert.Equal(3, store.MaxAttempts);
            store.MaxAttempts = 100;
            Assert.Equal(10, store.MaxAttempts);
            var machine = new MemoryPolicyReader();
            machine.Dwords[EnterprisePolicy.Names.MaxFailedUnlockAttempts] = 2; // Below the 3 floor.
            Assert.Equal(5, EnterprisePolicy.Load(machine, null).FailedUnlockThreshold);
        }
        finally { Directory.Delete(dir, true); }
    }
}
