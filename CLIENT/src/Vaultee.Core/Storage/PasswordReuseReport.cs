namespace Vaultee.Core.Storage;

public sealed record PasswordReuseEntry(
    string RecordId,
    string Name,
    string Url,
    string Username);

public sealed record PasswordReuseGroup(
    IReadOnlyList<PasswordReuseEntry> Entries);

public sealed record PasswordReuseSkipped(
    string RecordId,
    string Name,
    string Reason);

public sealed record PasswordReuseResult(
    IReadOnlyList<PasswordReuseGroup> Groups,
    IReadOnlyList<PasswordReuseSkipped> Skipped,
    int CheckedCount);

// Groups opened passwords by their SHA-256 hash. Hashes arrive
// from the caller (which zeroes them after this returns) and are
// never stored here; only equal-hash groups of two or more
// password records are reported. Secure notes are excluded.
public static class PasswordReuseReport
{
    public static PasswordReuseResult Evaluate(
        IEnumerable<(CredentialMetadata Metadata, byte[] Hash)> checkedPasswords,
        IEnumerable<(CredentialMetadata Metadata, string Reason)>? skipped = null)
    {
        ArgumentNullException.ThrowIfNull(checkedPasswords);
        var byHash = new Dictionary<string, List<PasswordReuseEntry>>(StringComparer.Ordinal);
        int checkedCount = 0;
        foreach ((CredentialMetadata meta, byte[] hash) in checkedPasswords)
        {
            ArgumentNullException.ThrowIfNull(meta);
            ArgumentNullException.ThrowIfNull(hash);
            if (hash.Length != 32)
                throw new ArgumentException("Password hashes must be 32-byte SHA-256 values.", nameof(checkedPasswords));
            if (string.Equals(meta.RecordType, "secure-note", StringComparison.Ordinal))
                continue;
            checkedCount++;
            string key = Convert.ToHexString(hash);
            if (!byHash.TryGetValue(key, out var group))
            {
                group = new List<PasswordReuseEntry>();
                byHash[key] = group;
            }
            group.Add(new PasswordReuseEntry(meta.RecordId, meta.Name, meta.Url, meta.Username));
        }

        var groups = byHash.Values
            .Where(g => g.Count >= 2)
            .Select(g => new PasswordReuseGroup(g
                .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(e => e.RecordId, StringComparer.Ordinal)
                .ToList()))
            .OrderBy(g => g.Entries[0].Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(g => g.Entries[0].RecordId, StringComparer.Ordinal)
            .ToList();

        var skippedList = (skipped ?? Enumerable.Empty<(CredentialMetadata, string)>())
            .Select(s => new PasswordReuseSkipped(s.Metadata.RecordId, s.Metadata.Name, s.Reason))
            .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(s => s.RecordId, StringComparer.Ordinal)
            .ToList();

        return new PasswordReuseResult(groups, skippedList, checkedCount);
    }
}
