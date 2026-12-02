using System.Globalization;

namespace Vaultee.Core.Storage;

public enum PasswordAgeStatus
{
    Overdue,
    DueSoon
}

public sealed record PasswordAgeEntry(
    string RecordId,
    string Name,
    string Url,
    string Username,
    DateTimeOffset PasswordChangedUtc,
    DateTimeOffset DueUtc,
    int AgeDays,
    int DaysUntilDue,
    PasswordAgeStatus Status,
    int LimitDays);

// Evaluates password rotation status from vault metadata without opening secrets.
public static class PasswordAgeReport
{
    public const int DefaultMaxAgeDays = 30;
    public const int MaxWarningWindowDays = 7;

    public static TimeSpan WarningWindow(int maxAgeDays)
    {
        int effective = Math.Clamp(maxAgeDays, 1, 3650);
        return TimeSpan.FromDays(Math.Min(MaxWarningWindowDays, effective / 4.0));
    }

    public static IReadOnlyList<PasswordAgeEntry> Evaluate(
        IEnumerable<CredentialMetadata> records,
        int maxAgeDays,
        DateTimeOffset? utcNow = null)
    {
        int policyLimit = Math.Clamp(maxAgeDays, 1, 3650);
        DateTimeOffset now = (utcNow ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var entries = new List<PasswordAgeEntry>();

        foreach (var record in records)
        {
            if (string.Equals(record.RecordType, "secure-note", StringComparison.Ordinal))
                continue;
            if (!DateTimeOffset.TryParse(record.PasswordChanged, CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind, out DateTimeOffset changed))
                throw new InvalidDataException("Invalid password change timestamp.");
            // Per-credential override: null inherits the policy, 0
            // exempts the record from age reminders.
            int effectiveLimit = Math.Clamp(record.PasswordMaxAgeDays ?? policyLimit, 0, 3650);
            if (effectiveLimit == 0)
                continue;
            TimeSpan limit = TimeSpan.FromDays(effectiveLimit);
            TimeSpan warning = WarningWindow(effectiveLimit);
            DateTimeOffset changedUtc = changed.ToUniversalTime();
            DateTimeOffset dueUtc = changedUtc + limit;
            TimeSpan remaining = dueUtc - now;
            if (remaining > warning)
                continue;

            int ageDays = Math.Max(0, (int)Math.Floor((now - changedUtc).TotalDays));
            PasswordAgeStatus status = remaining <= TimeSpan.Zero
                ? PasswordAgeStatus.Overdue
                : PasswordAgeStatus.DueSoon;
            int daysUntilDue = status == PasswordAgeStatus.Overdue
                ? -(int)Math.Floor((-remaining).TotalDays)
                : Math.Max(1, (int)Math.Ceiling(remaining.TotalDays));

            entries.Add(new PasswordAgeEntry(
                record.RecordId,
                record.Name,
                record.Url,
                record.Username,
                changedUtc,
                dueUtc,
                ageDays,
                daysUntilDue,
                status,
                effectiveLimit));
        }

        return entries
            .OrderBy(e => e.DueUtc)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
