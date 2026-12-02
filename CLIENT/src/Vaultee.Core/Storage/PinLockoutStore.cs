using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public sealed class PinRetryStateMissingException() : IOException(
    "Initialized PIN retry state is missing. Restore the current pin-lockout.dat under this Windows profile.");

public sealed class PinLockoutState
{
    public int Version { get; set; } = 1;
    public Dictionary<string, PinLockoutEntry> Records { get; set; } = new(StringComparer.Ordinal);
}

public sealed class PinLockoutEntry
{
    public int FailedAttempts { get; set; }
    public string LastFailureUtc { get; set; } = "";
    public string? LockedUntilUtc { get; set; }
}

// Persists per-record failed PIN attempt counts and escalating cooldown
// lockouts in a current-user DPAPI-protected local file. Record identifiers
// are stored only as domain-separated SHA-256 hashes (never names or PINs).
// Corrupt or unreadable state files fail closed rather than clearing lockouts.
public sealed class PinLockoutStore
{
    public const int MaxAttemptsBeforeLockout = 5;
    public const int MaxBytes = 1024 * 1024;
    public const int MaxEntries = 20_000;
    private static readonly TimeSpan ClockRollbackTolerance = TimeSpan.FromMinutes(1);
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = false,
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private readonly object gate = new();
    private readonly IDataProtector protector;
    private readonly Func<DateTimeOffset> clock;
    private string MarkerPath => FilePath + ".initialized";

    public string FilePath { get; }

    // Administrative failed-attempt threshold (MaxFailedUnlockAttempts).
    // Defaults to 5; clamped to 3..10 so a policy can tighten or modestly
    // relax the retry budget but never remove the lockout.
    public int MaxAttempts
    {
        get { lock (gate) return maxAttempts; }
        set { lock (gate) maxAttempts = Math.Clamp(value, 3, 10); }
    }
    private int maxAttempts = MaxAttemptsBeforeLockout;

    public PinLockoutStore(string filePath, IDataProtector protector, Func<DateTimeOffset>? clock = null)
    {
        FilePath = Path.GetFullPath(filePath);
        this.protector = protector ?? throw new ArgumentNullException(nameof(protector));
        this.clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public static string RecordKey(string vaultId, string recordId)
    {
        if (string.IsNullOrWhiteSpace(vaultId))
            throw new ArgumentException("Vault ID is required.", nameof(vaultId));
        if (string.IsNullOrWhiteSpace(recordId))
            throw new ArgumentException("Record ID is required.", nameof(recordId));
        byte[] input = Encoding.UTF8.GetBytes("VAULTEE/PIN-LOCKOUT/1/" + vaultId + "/" + recordId);
        return Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
    }

    public static TimeSpan LockoutDurationForFailures(int failedAttempts)
    {
        if (failedAttempts < MaxAttemptsBeforeLockout)
            return TimeSpan.Zero;
        return failedAttempts switch
        {
            5 => TimeSpan.FromMinutes(1),
            6 => TimeSpan.FromMinutes(5),
            7 => TimeSpan.FromMinutes(15),
            8 => TimeSpan.FromHours(1),
            _ => TimeSpan.FromHours(24)
        };
    }

    // Escalating cooldown relative to the configured threshold: the first
    // lockout hits at MaxAttempts, then 5m/15m/1h/24h per further failure.
    public TimeSpan LockoutDuration(int failedAttempts)
    {
        int threshold;
        lock (gate) threshold = maxAttempts;
        if (failedAttempts < threshold)
            return TimeSpan.Zero;
        return (failedAttempts - threshold) switch
        {
            0 => TimeSpan.FromMinutes(1),
            1 => TimeSpan.FromMinutes(5),
            2 => TimeSpan.FromMinutes(15),
            3 => TimeSpan.FromHours(1),
            _ => TimeSpan.FromHours(24)
        };
    }

    public static string FormatLockoutMessage(int failedAttempts, TimeSpan remaining)
    {
        string wait;
        if (remaining.TotalHours >= 1)
        {
            int hours = (int)Math.Ceiling(remaining.TotalHours);
            wait = hours == 1 ? "1 hour" : $"{hours} hours";
        }
        else if (remaining.TotalMinutes >= 1)
        {
            int minutes = (int)Math.Ceiling(remaining.TotalMinutes);
            wait = minutes == 1 ? "1 minute" : $"{minutes} minutes";
        }
        else
        {
            int seconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
            wait = seconds == 1 ? "1 second" : $"{seconds} seconds";
        }
        return $"Record PIN is temporarily locked after {failedAttempts} failed attempts. Try again in {wait}.";
    }

    public void RequireNotLocked(string vaultId, string recordId)
    {
        lock (gate)
        {
            var state = LoadUnlocked();
            string key = RecordKey(vaultId, recordId);
            if (!state.Records.TryGetValue(key, out var entry) || string.IsNullOrEmpty(entry.LockedUntilUtc))
                return;

            var now = clock();
            var lockedUntil = DateTimeOffset.Parse(entry.LockedUntilUtc);
            var lastFailure = DateTimeOffset.Parse(entry.LastFailureUtc);

            // Fail closed if the system clock was moved noticeably backwards while locked.
            if (now < lastFailure - ClockRollbackTolerance)
            {
                TimeSpan expected = lockedUntil > lastFailure ? lockedUntil - lastFailure : LockoutDuration(entry.FailedAttempts);
                if (expected <= TimeSpan.Zero)
                    expected = TimeSpan.FromMinutes(1);
                throw new VaultPinLockoutException(
                    FormatLockoutMessage(entry.FailedAttempts, expected),
                    entry.FailedAttempts,
                    expected,
                    lockedUntil);
            }

            if (now < lockedUntil)
            {
                TimeSpan remaining = lockedUntil - now;
                throw new VaultPinLockoutException(
                    FormatLockoutMessage(entry.FailedAttempts, remaining),
                    entry.FailedAttempts,
                    remaining,
                    lockedUntil);
            }
        }
    }

    public void RecordFailure(string vaultId, string recordId)
    {
        lock (gate)
        {
            var state = LoadUnlocked();
            string key = RecordKey(vaultId, recordId);
            if (!state.Records.TryGetValue(key, out var entry))
            {
                if (state.Records.Count >= MaxEntries)
                    throw new InvalidDataException("PIN lockout state limit exceeded.");
                entry = new PinLockoutEntry();
                state.Records[key] = entry;
            }

            var now = clock();
            entry.FailedAttempts = entry.FailedAttempts < int.MaxValue ? entry.FailedAttempts + 1 : int.MaxValue;
            entry.LastFailureUtc = now.ToString("O");
            TimeSpan lockout = LockoutDuration(entry.FailedAttempts);
            if (lockout > TimeSpan.Zero)
            {
                var until = now + lockout;
                entry.LockedUntilUtc = until.ToString("O");
                SaveUnlocked(state);
                throw new VaultPinLockoutException(
                    FormatLockoutMessage(entry.FailedAttempts, lockout),
                    entry.FailedAttempts,
                    lockout,
                    until);
            }

            entry.LockedUntilUtc = null;
            SaveUnlocked(state);
        }
    }

    public void RecordSuccess(string vaultId, string recordId)
    {
        lock (gate)
        {
            var state = LoadUnlocked();
            string key = RecordKey(vaultId, recordId);
            if (state.Records.Remove(key))
                SaveUnlocked(state);
        }
    }

    public void RemoveRecord(string vaultId, string recordId) => RecordSuccess(vaultId, recordId);

    public int GetFailedAttempts(string vaultId, string recordId)
    {
        lock (gate)
        {
            var state = LoadUnlocked();
            return state.Records.TryGetValue(RecordKey(vaultId, recordId), out var entry) ? entry.FailedAttempts : 0;
        }
    }

    public DateTimeOffset? GetLockedUntilUtc(string vaultId, string recordId)
    {
        lock (gate)
        {
            var state = LoadUnlocked();
            if (!state.Records.TryGetValue(RecordKey(vaultId, recordId), out var entry) || string.IsNullOrEmpty(entry.LockedUntilUtc))
                return null;
            return DateTimeOffset.Parse(entry.LockedUntilUtc);
        }
    }

    private PinLockoutState LoadUnlocked()
    {
        if (!Exists(FilePath))
        {
            if (Exists(MarkerPath) || Exists(FilePath + ".previous"))
                throw new PinRetryStateMissingException();
            var initial = new PinLockoutState();
            SaveUnlocked(initial, sessionBound: true);
            EnsureMarker();
            return initial;
        }

        using var file = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length == 0 || file.Length > MaxBytes)
            throw new InvalidDataException("Invalid PIN lockout state size.");
        byte[] blob = new byte[(int)file.Length];
        byte[]? plain = null;
        try
        {
            file.ReadExactly(blob);
            plain = protector.Unprotect(blob);
            if (plain.Length == 0 || plain.Length > MaxBytes)
                throw new InvalidDataException("Invalid PIN lockout state payload.");
            using (var doc = JsonDocument.Parse(plain, new JsonDocumentOptions { MaxDepth = 8 }))
                CheckDuplicates(doc.RootElement);
            var state = JsonSerializer.Deserialize<PinLockoutState>(plain, Options)
                ?? throw new InvalidDataException("Missing PIN lockout state.");
            Validate(state);
            EnsureMarker();
            return state;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
            if (plain is not null)
                CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private void EnsureMarker()
    {
        if (!Exists(MarkerPath))
            LocalVaultStore.Publish(MarkerPath, [1]);
    }

    private static void CheckDuplicates(JsonElement node)
    {
        if (node.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in node.EnumerateObject())
            {
                if (!names.Add(p.Name))
                    throw new InvalidDataException("Duplicate property in PIN lockout state.");
                CheckDuplicates(p.Value);
            }
        }
        else if (node.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in node.EnumerateArray())
                CheckDuplicates(item);
        }
    }

    private void SaveUnlocked(PinLockoutState state, bool sessionBound = false)
    {
        Validate(state);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(state, Options);
        try
        {
            if (bytes.Length > MaxBytes - 4096)
                throw new InvalidDataException("PIN lockout state is too large.");
            byte[] blob = protector.Protect(bytes);
            try
            {
                // Persist the result of an already completed PIN attempt even if
                // the session locked while the card provider was working.
                LocalVaultStore.Publish(FilePath, blob, new LocalVaultStore.PublicationFiles(), sessionBound);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void Validate(PinLockoutState state)
    {
        if (state.Version != 1 || state.Records is null || state.Records.Count > MaxEntries)
            throw new InvalidDataException("Invalid PIN lockout state.");
        foreach (var kv in state.Records)
        {
            if (kv.Key.Length != 64 || kv.Value is null || kv.Value.FailedAttempts < 1)
                throw new InvalidDataException("Invalid PIN lockout entry.");
            if (!DateTimeOffset.TryParse(kv.Value.LastFailureUtc, out _))
                throw new InvalidDataException("Invalid PIN lockout timestamp.");
            if (kv.Value.LockedUntilUtc is not null && !DateTimeOffset.TryParse(kv.Value.LockedUntilUtc, out _))
                throw new InvalidDataException("Invalid PIN lockout expiry.");
        }
    }
}
