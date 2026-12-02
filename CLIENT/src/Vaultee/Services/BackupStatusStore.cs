using System.Security.Cryptography;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

internal enum BackupProtection { Card, Tpm, GeneratedCode, Password }

internal sealed record BackupStatus(string VaultId, string Fingerprint, DateTimeOffset ExportedAt,
    BackupProtection Protection, bool RecoveryCardIncluded, bool RequiresPq, DateTimeOffset? VerifiedAt = null);

internal readonly record struct BackupVerification(int RecordCount, bool MatchesLatest, bool StatusSaved);

internal sealed class BackupStatusStore(string directory, IDataProtector protector)
{
    private readonly string path = Path.GetFullPath(Path.Combine(directory, "backup-status.dat"));
    private readonly object gate = new();

    internal bool OwnsPath(string candidate) =>
        string.Equals(candidate, path, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(candidate, path + ".previous", StringComparison.OrdinalIgnoreCase);

    internal BackupStatus? Read(string vaultId)
    {
        lock (gate)
        {
            var status = Load();
            return status?.VaultId == vaultId ? status : null;
        }
    }

    internal bool RecordExport(BackupStatus status)
    {
        lock (gate)
            return TrySave(status);
    }

    internal BackupVerification RecordVerification(string vaultId, string fingerprint, int count, DateTimeOffset verifiedAt)
    {
        lock (gate)
        {
            var status = Load();
            if (status is null || status.VaultId != vaultId || status.Fingerprint != fingerprint)
                return new(count, false, false);
            return new(count, true, TrySave(status with { VerifiedAt = verifiedAt }));
        }
    }

    private BackupStatus? Load()
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length is < 1 or > 8192)
                return null;
            var ciphertext = new byte[(int)stream.Length];
            stream.ReadExactly(ciphertext);
            var plain = protector.Unprotect(ciphertext);
            try
            {
                var status = JsonSerializer.Deserialize<BackupStatus>(plain);
                return status is not null && StrictJson.IsLowerHex(status.VaultId, 32) &&
                    status.Fingerprint is { Length: 64 } fingerprint && fingerprint.All(Uri.IsHexDigit) &&
                    Enum.IsDefined(status.Protection) && status.ExportedAt != default
                    ? status : null;
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return null;
        }
    }

    private bool TrySave(BackupStatus status)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(status);
        try
        {
            LocalVaultStore.Publish(path, protector.Protect(plain));
            return true;
        }
        catch (Exception ex) when (IsWriteFailure(ex) ||
            ex is AggregateException aggregate && aggregate.Flatten().InnerExceptions.All(IsWriteFailure))
        {
            return false;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static bool IsWriteFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidOperationException or OperationCanceledException;
}
