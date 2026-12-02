// Enterprise administrative policy snapshot. Reads the merged machine/user
// registry layers through IPolicyValueReader and resolves each known setting
// to an effective value plus its controlling source. An absent, mistyped, or
// out-of-range value always means Not Configured: the next layer applies.
// Snapshots are immutable; holders swap the reference when policies reload.
using System.Diagnostics.CodeAnalysis;

namespace Vaultee.Core.Storage;

public enum PolicySource
{
    Default,
    UserPreference,
    UserPolicy,
    MachinePolicy
}

public sealed class PolicyViolationException(string message) : InvalidOperationException(message);

// One administrative layer: the machine key or the user policy key.
public interface IPolicyValueReader
{
    bool TryReadDword(string name, out uint value);
    bool TryReadString(string name, out string? value);
    bool TryReadMultiString(string name, out string[]? value);
}

// In-memory reader for tests and non-registry hosts.
public sealed class MemoryPolicyReader : IPolicyValueReader
{
    public Dictionary<string, uint> Dwords { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, string> Strings { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, string[]> MultiStrings { get; } = new(StringComparer.Ordinal);

    public bool TryReadDword(string name, out uint value) => Dwords.TryGetValue(name, out value);
    public bool TryReadString(string name, out string? value)
    {
        if (Strings.TryGetValue(name, out string? found) && found is not null)
        {
            value = found;
            return true;
        }
        value = null;
        return false;
    }
    public bool TryReadMultiString(string name, out string[]? value) => MultiStrings.TryGetValue(name, out value);
}

public sealed class EnterprisePolicy
{
    public const string SubKeyPath = @"SOFTWARE\Policies\Vaultee";
    public const int MaxStringLength = 1024;
    public const int MaxListEntries = 128;

    // Phase 1 setting names (authentication/session, export/import, server/sync schema).
    public static class Names
    {
        public const string MaxIdleLockSeconds = "MaxIdleLockSeconds";
        public const string MaxPINCacheSeconds = "MaxPINCacheSeconds";
        public const string MaxSessionSeconds = "MaxSessionSeconds";
        public const string AllowPINCache = "AllowPINCache";
        public const string AllowPINPersistence = "AllowPINPersistence";
        public const string RequireSmartCard = "RequireSmartCard";
        public const string AllowPasswordOnlyUnlock = "AllowPasswordOnlyUnlock";
        public const string AllowWindowsHello = "AllowWindowsHello";
        public const string LockOnSmartCardRemoval = "LockOnSmartCardRemoval";
        public const string LockOnWindowsLock = "LockOnWindowsLock";
        public const string LockOnSleep = "LockOnSleep";
        public const string LockOnSessionDisconnect = "LockOnSessionDisconnect";
        public const string LockOnUserSwitch = "LockOnUserSwitch";
        public const string LockOnMinimize = "LockOnMinimize";
        public const string MaxFailedUnlockAttempts = "MaxFailedUnlockAttempts";
        public const string RequireSecureDesktop = "RequireSecureDesktop";
        public const string AllowPortableExport = "AllowPortableExport";
        public const string AllowPlaintextExport = "AllowPlaintextExport";
        public const string AllowEncryptedExport = "AllowEncryptedExport";
        public const string AllowBulkExport = "AllowBulkExport";
        public const string AllowPrinting = "AllowPrinting";
        public const string AllowVaultImport = "AllowVaultImport";
        public const string AllowPortableImport = "AllowPortableImport";
        public const string AllowLocalBackup = "AllowLocalBackup";
        public const string AllowUserBackupLocation = "AllowUserBackupLocation";
        public const string RequireReauthOnExport = "RequireReauthOnExport";
        public const string MinExportPassphraseLength = "MinExportPassphraseLength";
        public const string AllowAttachments = "AllowAttachments";
        public const string MaxAttachmentSizeMB = "MaxAttachmentSizeMB";
        public const string VaultStoragePath = "VaultStoragePath";
        public const string ServerURL = "ServerURL";
        public const string AllowUserServerOverride = "AllowUserServerOverride";
        public const string AllowSynchronization = "AllowSynchronization";
        public const string RequireMutualTLS = "RequireMutualTLS";
        public const string RequireTLS13 = "RequireTLS13";
        public const string AllowInvalidCertificates = "AllowInvalidCertificates";
        public const string TrustedServerCA = "TrustedServerCA";
        public const string TrustedClientCA = "TrustedClientCA";
        public const string RequireCertificateRevocationCheck = "RequireCertificateRevocationCheck";
        public const string AllowOfflineMode = "AllowOfflineMode";
        public const string MaxOfflineDays = "MaxOfflineDays";
        public const string SyncIntervalSeconds = "SyncIntervalSeconds";
        public const string RequireSyncOnUnlock = "RequireSyncOnUnlock";
        public const string AllowPersonalVaults = "AllowPersonalVaults";
    }

    private readonly Dictionary<string, uint> machineDwords = new(StringComparer.Ordinal);
    private readonly Dictionary<string, uint> userDwords = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> machineStrings = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> userStrings = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string[]> machineLists = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string[]> userLists = new(StringComparer.Ordinal);

    private EnterprisePolicy() { }

    public static readonly EnterprisePolicy Default = new();

    private static readonly string[] DwordNames =
    [
        Names.MaxIdleLockSeconds, Names.MaxPINCacheSeconds, Names.MaxSessionSeconds,
        Names.AllowPINCache, Names.AllowPINPersistence, Names.RequireSmartCard,
        Names.AllowPasswordOnlyUnlock, Names.AllowWindowsHello,
        Names.LockOnSmartCardRemoval, Names.LockOnWindowsLock, Names.LockOnSleep,
        Names.LockOnSessionDisconnect, Names.LockOnUserSwitch, Names.LockOnMinimize,
        Names.MaxFailedUnlockAttempts, Names.RequireSecureDesktop,
        Names.AllowPortableExport, Names.AllowPlaintextExport, Names.AllowEncryptedExport,
        Names.AllowBulkExport, Names.AllowPrinting, Names.AllowVaultImport,
        Names.AllowPortableImport, Names.AllowLocalBackup, Names.AllowUserBackupLocation,
        Names.RequireReauthOnExport, Names.MinExportPassphraseLength,
        Names.AllowAttachments, Names.MaxAttachmentSizeMB,
        Names.AllowUserServerOverride, Names.AllowSynchronization, Names.RequireMutualTLS,
        Names.RequireTLS13, Names.AllowInvalidCertificates,
        Names.RequireCertificateRevocationCheck, Names.AllowOfflineMode,
        Names.MaxOfflineDays, Names.SyncIntervalSeconds, Names.RequireSyncOnUnlock,
        Names.AllowPersonalVaults,
    ];

    private static readonly string[] StringNames = [Names.VaultStoragePath, Names.ServerURL];
    private static readonly string[] ListNames = [Names.TrustedServerCA, Names.TrustedClientCA];

    public static EnterprisePolicy Load(IPolicyValueReader? machine, IPolicyValueReader? user)
    {
        var policy = new EnterprisePolicy();
        foreach (string name in DwordNames)
        {
            if (TryRead(machine, name, out uint m))
                policy.machineDwords[name] = m;
            if (TryRead(user, name, out uint u))
                policy.userDwords[name] = u;
        }
        foreach (string name in StringNames)
        {
            if (TryReadText(machine, name, out string? m))
                policy.machineStrings[name] = m;
            if (TryReadText(user, name, out string? u))
                policy.userStrings[name] = u;
        }
        foreach (string name in ListNames)
        {
            if (TryReadList(machine, name, out string[]? m))
                policy.machineLists[name] = m;
            if (TryReadList(user, name, out string[]? u))
                policy.userLists[name] = u;
        }
        return policy;

        static bool TryRead(IPolicyValueReader? reader, string name, out uint value)
        {
            value = 0;
            if (reader is null)
                return false;
            try { return reader.TryReadDword(name, out value); }
            catch { return false; }
        }

        static bool TryReadText(IPolicyValueReader? reader, string name, [NotNullWhen(true)] out string? value)
        {
            value = null;
            if (reader is null || !TryGet(reader, name, out string? raw) || raw is null)
                return false;
            raw = raw.Trim();
            if (raw.Length == 0 || raw.Length > MaxStringLength || raw.Contains('\0'))
                return false;
            value = raw;
            return true;

            static bool TryGet(IPolicyValueReader reader, string name, out string? value)
            {
                value = null;
                try { return reader.TryReadString(name, out value); }
                catch { return false; }
            }
        }

        static bool TryReadList(IPolicyValueReader? reader, string name, [NotNullWhen(true)] out string[]? value)
        {
            value = null;
            string[]? raw = null;
            try { reader?.TryReadMultiString(name, out raw); }
            catch { raw = null; }
            if (raw is null || raw.Length == 0 || raw.Length > MaxListEntries)
                return false;
            var cleaned = new List<string>(raw.Length);
            foreach (string entry in raw)
            {
                if (entry is null)
                    return false;
                string trimmed = entry.Trim();
                if (trimmed.Length == 0 || trimmed.Length > MaxStringLength || trimmed.Contains('\0'))
                    return false;
                cleaned.Add(trimmed);
            }
            value = cleaned.ToArray();
            return true;
        }
    }

    private uint? Bound(string name, uint min, uint max)
    {
        if (machineDwords.TryGetValue(name, out uint m) && m >= min && m <= max)
            return m;
        // A mistyped or out-of-range machine value does not poison the user layer.
        if (machineDwords.ContainsKey(name))
            return userDwords.TryGetValue(name, out uint u) && u >= min && u <= max ? u : null;
        return userDwords.TryGetValue(name, out uint u2) && u2 >= min && u2 <= max ? u2 : null;
    }

    private bool? Flag(string name)
    {
        if (machineDwords.TryGetValue(name, out uint m))
            return m <= 1 ? m == 1 : BoundFallback();
        if (userDwords.TryGetValue(name, out uint u))
            return u <= 1 ? u == 1 : null;
        return null;

        bool? BoundFallback() =>
            userDwords.TryGetValue(name, out uint u) && u <= 1 ? u == 1 : null;
    }

    private string? Text(string name) =>
        machineStrings.TryGetValue(name, out string? m) ? m :
        userStrings.TryGetValue(name, out string? u) ? u : null;

    private string[]? List(string name) =>
        machineLists.TryGetValue(name, out string[]? m) ? m :
        userLists.TryGetValue(name, out string[]? u) ? u : null;

    public PolicySource SourceOf(string name)
    {
        if (machineDwords.ContainsKey(name) || machineStrings.ContainsKey(name) || machineLists.ContainsKey(name))
            return PolicySource.MachinePolicy;
        if (userDwords.ContainsKey(name) || userStrings.ContainsKey(name) || userLists.ContainsKey(name))
            return PolicySource.UserPolicy;
        return PolicySource.Default;
    }

    private string OriginOf(string name) => SourceOf(name) switch
    {
        PolicySource.MachinePolicy => "machine policy",
        PolicySource.UserPolicy => "user policy",
        _ => "policy"
    };

    // Administrative upper bound in seconds, or null when Not Configured.
    public uint? MaxIdleLockSeconds => Bound(Names.MaxIdleLockSeconds, 60, 7200);
    public uint? MaxPINCacheSeconds => Bound(Names.MaxPINCacheSeconds, 0, 7200);
    public uint? MaxSessionSeconds => Bound(Names.MaxSessionSeconds, 300, 86400);

    public bool PinCacheAllowed => Flag(Names.AllowPINCache) ?? true;
    public bool LockOnMinimizeEnabled => Flag(Names.LockOnMinimize) ?? false;
    public int FailedUnlockThreshold => (int)(Bound(Names.MaxFailedUnlockAttempts, 3, 10) ?? 5);

    public bool EncryptedExportAllowed => Flag(Names.AllowEncryptedExport) ?? true;
    public bool PortableExportAllowed => Flag(Names.AllowPortableExport) ?? true;
    public bool VaultImportAllowed => Flag(Names.AllowVaultImport) ?? true;
    public bool PortableImportAllowed => Flag(Names.AllowPortableImport) ?? true;
    public bool PrintingAllowed => Flag(Names.AllowPrinting) ?? true;
    public bool LocalBackupAllowed => Flag(Names.AllowLocalBackup) ?? true;
    public bool ReauthOnExportRequired => Flag(Names.RequireReauthOnExport) ?? false;

    // Effective floor for portable-export passwords. The built-in minimum 12
    // always applies; an administrative value can only raise it (to 128, the
    // longest password the export dialog accepts).
    public int ExportPassphraseFloor
    {
        get
        {
            uint bound = Bound(Names.MinExportPassphraseLength, 0, 128) ?? 0;
            return (int)Math.Max(12, bound);
        }
    }

    public string? VaultStoragePath => Text(Names.VaultStoragePath);

    // Export destinations are restricted only when the administrator both
    // forbids user-chosen locations and configures the required directory.
    public bool BackupLocationRestricted => (Flag(Names.AllowUserBackupLocation) ?? true) == false
        && VaultStoragePath is not null;

    // Reserved schema (Phase 1): parsed and reported, no enforcement surface yet.
    public bool PlaintextExportConfigured => Flag(Names.AllowPlaintextExport) ?? false;
    public bool BulkExportConfigured => Flag(Names.AllowBulkExport) ?? false;
    public bool AttachmentsConfigured => Flag(Names.AllowAttachments) ?? false;
    public uint? MaxAttachmentSizeMB => Bound(Names.MaxAttachmentSizeMB, 1, 1024);
    public bool SecureDesktopRequired => Flag(Names.RequireSecureDesktop) ?? false;
    public string? ServerURL => Text(Names.ServerURL);
    public bool? AllowUserServerOverride => Flag(Names.AllowUserServerOverride);
    public bool? AllowSynchronization => Flag(Names.AllowSynchronization);
    public bool? RequireMutualTLS => Flag(Names.RequireMutualTLS);
    public bool? RequireTLS13 => Flag(Names.RequireTLS13);
    public bool? AllowInvalidCertificates => Flag(Names.AllowInvalidCertificates);
    public string[]? TrustedServerCA => List(Names.TrustedServerCA);
    public string[]? TrustedClientCA => List(Names.TrustedClientCA);
    public bool? RequireCertificateRevocationCheck => Flag(Names.RequireCertificateRevocationCheck);
    public bool? AllowOfflineMode => Flag(Names.AllowOfflineMode);
    public uint? MaxOfflineDays => Bound(Names.MaxOfflineDays, 1, 3650);
    public uint? SyncIntervalSeconds => Bound(Names.SyncIntervalSeconds, 5, 86400);
    public bool? RequireSyncOnUnlock => Flag(Names.RequireSyncOnUnlock);
    public bool? AllowPersonalVaults => Flag(Names.AllowPersonalVaults);

    // Effective idle-lock minutes: the user's preference clamped to the
    // administrative maximum. A shorter user choice always survives.
    public int EffectiveIdleLockMinutes(int userMinutes)
    {
        int user = Math.Clamp(userMinutes, 1, 120);
        if (MaxIdleLockSeconds is not { } cap)
            return user;
        return Math.Min(user, Math.Max(1, (int)(cap / 60)));
    }

    // Effective PIN-cache minutes: zero when caching is disallowed or the
    // administrative cap is under a minute, otherwise the user's clamped choice.
    public int EffectivePinCacheMinutes(int userMinutes)
    {
        if (!PinCacheAllowed)
            return 0;
        int user = Math.Clamp(userMinutes, 0, 120);
        if (MaxPINCacheSeconds is not { } cap)
            return user;
        return Math.Min(user, (int)(cap / 60));
    }

    public void RequireEncryptedExport()
    {
        if (!EncryptedExportAllowed)
            throw new PolicyViolationException(
                $"Encrypted export is disabled by {OriginOf(Names.AllowEncryptedExport)} ({Names.AllowEncryptedExport}). Contact your system administrator.");
    }

    public void RequirePortableExport()
    {
        if (!PortableExportAllowed)
            throw new PolicyViolationException(
                $"Portable export is disabled by {OriginOf(Names.AllowPortableExport)} ({Names.AllowPortableExport}). Contact your system administrator.");
    }

    public void RequireVaultImport()
    {
        if (!VaultImportAllowed)
            throw new PolicyViolationException(
                $"Vault import is disabled by {OriginOf(Names.AllowVaultImport)} ({Names.AllowVaultImport}). Contact your system administrator.");
    }

    public void RequirePortableImport()
    {
        if (!PortableImportAllowed)
            throw new PolicyViolationException(
                $"Portable import is disabled by {OriginOf(Names.AllowPortableImport)} ({Names.AllowPortableImport}). Contact your system administrator.");
    }

    public void RequirePrinting()
    {
        if (!PrintingAllowed)
            throw new PolicyViolationException(
                $"Printing is disabled by {OriginOf(Names.AllowPrinting)} ({Names.AllowPrinting}). Contact your system administrator.");
    }

    // Coarse backstop: the export dialog enforces the exact character floor;
    // the controller rejects trivially short secrets for password exports.
    public void RequireExportPassphraseLength(int utf16CodeUnits)
    {
        if (utf16CodeUnits < ExportPassphraseFloor)
            throw new PolicyViolationException(
                $"The export password must be at least {ExportPassphraseFloor} characters under {OriginOf(Names.MinExportPassphraseLength)} ({Names.MinExportPassphraseLength}).");
    }

    public void RequireBackupLocation(string exportPath)
    {
        if (!BackupLocationRestricted)
            return;
        string required = Path.GetFullPath(VaultStoragePath!);
        string full = Path.GetFullPath(exportPath);
        if (!full.StartsWith(required + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
            !full.Equals(required, StringComparison.OrdinalIgnoreCase))
            throw new PolicyViolationException(
                $"Exports must be saved under the administrator-configured directory ({Names.VaultStoragePath}). Contact your system administrator.");
    }
}
