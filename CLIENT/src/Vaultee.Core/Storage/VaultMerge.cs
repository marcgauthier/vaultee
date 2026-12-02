namespace Vaultee.Core.Storage;

public enum MergeRowStatus
{
    New,
    Conflict,
    Identical
}

public sealed record MergeRow(
    string RecordId,
    bool IsSecureNote,
    string Name,
    string Url,
    string Username,
    ulong IncomingVersion,
    string IncomingChanged,
    ulong? CurrentVersion,
    string? CurrentChanged,
    MergeRowStatus Status,
    bool RevokedSigner);

public enum MergeResolution
{
    Skip,
    Import,
    Replace,
    KeepBoth
}

public sealed record MergeChoice(string RecordId, MergeResolution Action);

// Selective-recovery comparison: matches an incoming archive
// snapshot against the live vault by record id. Identity is byte
// equality via the same pinned-copy hash used for revoked
// records, so any seal, metadata, version, or signature
// difference surfaces as a conflict for review. Incoming records
// signed by a distrusted key are flagged unselectable: the
// destination's revocation list always applies, and same-vault
// incoming revocations are honored too.
public static class VaultMerge
{
    public static IReadOnlyList<MergeRow> Compare(LocalVaultSnapshot current, LocalVaultSnapshot incoming)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(incoming);
        var live = current.Records.ToDictionary(r => r.RecordId, StringComparer.Ordinal);
        bool sameVault = current.Identity.VaultId.Equals(incoming.Identity.VaultId, StringComparison.Ordinal);
        var distrusted = new HashSet<string>(current.RevokedKeys, StringComparer.Ordinal);
        if (sameVault)
            foreach (string key in incoming.RevokedKeys)
                distrusted.Add(key);

        var rows = new List<MergeRow>(incoming.Records.Count);
        foreach (var file in incoming.Records)
        {
            var meta = file.Metadata;
            bool revoked = file.Signature is { } sig && distrusted.Contains(sig.KeyId);
            if (!live.TryGetValue(file.RecordId, out var existing))
            {
                rows.Add(new MergeRow(file.RecordId, meta.RecordType == "secure-note", meta.Name, meta.Url,
                    meta.Username, file.RecordVersion, meta.PasswordChanged, null, null,
                    MergeRowStatus.New, revoked));
                continue;
            }
            bool identical = LocalVaultStore.CopyHash(existing) == LocalVaultStore.CopyHash(file);
            rows.Add(new MergeRow(file.RecordId, meta.RecordType == "secure-note", meta.Name, meta.Url,
                meta.Username, file.RecordVersion, meta.PasswordChanged, existing.RecordVersion,
                existing.Metadata.PasswordChanged, identical ? MergeRowStatus.Identical : MergeRowStatus.Conflict,
                revoked));
        }

        return rows
            .OrderBy(r => r.Status switch
            {
                MergeRowStatus.Conflict => 0,
                MergeRowStatus.New => 1,
                _ => 2,
            })
            .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.RecordId, StringComparer.Ordinal)
            .ToList();
    }

    // Normalizes UI choices into a full plan (unmentioned rows are
    // skipped) and rejects invalid combinations. Revoked-signer
    // and identical rows can only be skipped; new rows can only be
    // imported; conflicts can be replaced, kept twice under a fresh
    // id, or skipped.
    public static IReadOnlyList<MergeChoice> ValidatePlan(
        IReadOnlyList<MergeRow> rows, IEnumerable<MergeChoice> choices)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(choices);
        var byId = new Dictionary<string, MergeResolution>(StringComparer.Ordinal);
        foreach (var choice in choices)
        {
            if (!byId.TryAdd(choice.RecordId, choice.Action))
                throw new ArgumentException($"Duplicate merge choice for record {choice.RecordId}.");
        }
        var plan = new List<MergeChoice>(rows.Count);
        foreach (var row in rows)
        {
            if (!byId.TryGetValue(row.RecordId, out var action))
                action = MergeResolution.Skip;
            else
                byId.Remove(row.RecordId);
            bool valid = row.RevokedSigner || row.Status == MergeRowStatus.Identical
                ? action == MergeResolution.Skip
                : row.Status == MergeRowStatus.New
                    ? action is MergeResolution.Skip or MergeResolution.Import
                    : action is MergeResolution.Skip or MergeResolution.Replace or MergeResolution.KeepBoth;
            if (!valid)
                throw new ArgumentException($"Action {action} is not valid for {row.Status} record {row.RecordId}.");
            plan.Add(new MergeChoice(row.RecordId, action));
        }
        if (byId.Count != 0)
            throw new ArgumentException($"Unknown merge record {byId.Keys.First()}.");
        return plan;
    }
}
