// PWV2 size bounds shared by every client parser, decryptor and
// transport reader. Mirrors SECURITY.md sections 4 and 8. A server
// may impose lower limits, never raise these.
namespace Vaultee.Core.Crypto;

public static class Pwv2Limits
{
    // Whole encrypted snapshot incl. RSA/Base64 overhead.
    public const int EnvelopeBytes = 1024 * 1024;

    // Record manifest length.
    public const int MaxRecords = 10000;

    // Single compact history record JSON.
    public const int HistoryRecordBytes = 8 * 1024;

    // JSON nesting anywhere in envelope/history/plaintext.
    public const int MaxJsonDepth = 16;

    // Decompressed plaintext budgets.
    public const int MaxIndexExpanded = 16 * 1024 * 1024;
    public const int MaxRecordExpanded = 128 * 1024;

    // Plaintext field budgets (UTF-8 bytes).
    public const int MaxNameField = 4 * 1024;
    public const int MaxPasswordField = 16 * 1024;
    public const int MaxNotesField = 64 * 1024;

    // Small metadata/error responses (profile, errors, recovery list).
    public const int SmallResponseBytes = 64 * 1024;

    // Admin backup payloads: one backup file, and the backup list
    // (~5000 entries). Mirrors the server's default max_backup_bytes;
    // servers with a higher cap still enforce their own limit.
    public const int BackupBytes = 256 * 1024 * 1024;
    public const int BackupListBytes = 1024 * 1024;

    // History proof budgets: 100 entries or 256 KiB per page, 16 MiB and
    // 512 pages total.
    public const int HistoryPageEntries = 100;
    public const int HistoryPageBytes = 256 * 1024;
    public const int HistoryTotalBytes = 16 * 1024 * 1024;
    public const int HistoryMaxPages = 512;

    // Encrypted staging/conflict budgets.
    public const int StagingMaxEntries = 30;
    public const long StagingMaxBytes = 32L * 1024 * 1024;
}
