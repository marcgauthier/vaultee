using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class PasswordAgeReportTests
{
    internal static void Register()
    {
        TestRunner.Add("password-age/settings-default-clamp-and-persist", SettingsDefaultClampAndPersist);
        TestRunner.Add("password-age/evaluate-overdue-due-soon-and-exclusions", EvaluateOverdueDueSoonAndExclusions);
        TestRunner.Add("password-age/evaluate-custom-limits-and-invalid-timestamp", EvaluateCustomLimitsAndInvalidTimestamp);
        TestRunner.Add("password-age/per-record-override-and-exempt", PerRecordOverrideAndExempt);
    }

    private static void SettingsDefaultClampAndPersist()
    {
        var settings = new AppSettings();
        Assert.Equal(30, settings.PasswordMaxAgeDays);
        Assert.Equal(30, settings.EffectivePasswordMaxAgeDays());
        Assert.Equal(15, settings.PasswordRevealSeconds);
        Assert.Equal(15, settings.EffectivePasswordRevealSeconds());
        settings.PasswordMaxAgeDays = 0;
        Assert.Equal(1, settings.EffectivePasswordMaxAgeDays());
        settings.PasswordMaxAgeDays = 9999;
        Assert.Equal(3650, settings.EffectivePasswordMaxAgeDays());
        settings.PasswordRevealSeconds = 0;
        Assert.Equal(1, settings.EffectivePasswordRevealSeconds());
        settings.PasswordRevealSeconds = 9999;
        Assert.Equal(300, settings.EffectivePasswordRevealSeconds());

        var path = Path.Combine(Path.GetTempPath(), "vaultee-age-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{}");
            var loadedDefault = AppSettings.Load(path);
            Assert.Equal(30, loadedDefault.EffectivePasswordMaxAgeDays());
            Assert.Equal(15, loadedDefault.EffectivePasswordRevealSeconds());

            settings.PasswordMaxAgeDays = 45;
            settings.PasswordRevealSeconds = 25;
            settings.Save(path);
            var reloaded = AppSettings.Load(path);
            Assert.Equal(45, reloaded.EffectivePasswordMaxAgeDays());
            Assert.Equal(25, reloaded.EffectivePasswordRevealSeconds());
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static void EvaluateOverdueDueSoonAndExclusions()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var records = new[]
        {
            Make("fresh", "Fresh", now.AddDays(-10)),
            Make("border-ok", "Border OK", now.AddDays(-22)),
            Make("soon-7", "Soon 7d", now.AddDays(-23)),
            Make("soon-1", "Soon 1d", now.AddDays(-29)),
            Make("due-today", "Due Today", now.AddDays(-30)),
            Make("overdue-15", "Overdue 15d", now.AddDays(-45)),
            Make("old-note", "Old Note", now.AddDays(-200), "secure-note")
        };

        var result = PasswordAgeReport.Evaluate(records, 30, now);
        Assert.Equal(4, result.Count);
        Assert.Equal("overdue-15", result[0].RecordId);
        Assert.Equal(PasswordAgeStatus.Overdue, result[0].Status);
        Assert.Equal(45, result[0].AgeDays);
        Assert.Equal(-15, result[0].DaysUntilDue);

        Assert.Equal("due-today", result[1].RecordId);
        Assert.Equal(PasswordAgeStatus.Overdue, result[1].Status);
        Assert.Equal(30, result[1].AgeDays);
        Assert.Equal(0, result[1].DaysUntilDue);

        Assert.Equal("soon-1", result[2].RecordId);
        Assert.Equal(PasswordAgeStatus.DueSoon, result[2].Status);
        Assert.Equal(29, result[2].AgeDays);
        Assert.Equal(1, result[2].DaysUntilDue);

        Assert.Equal("soon-7", result[3].RecordId);
        Assert.Equal(PasswordAgeStatus.DueSoon, result[3].Status);
        Assert.Equal(23, result[3].AgeDays);
        Assert.Equal(7, result[3].DaysUntilDue);
    }

    private static void EvaluateCustomLimitsAndInvalidTimestamp()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var records = new[]
        {
            Make("new-1h", "New 1h", now.AddHours(-1)),
            Make("old-20h", "Old 20h", now.AddHours(-20)),
            Make("old-90d", "Old 90d", now.AddDays(-90))
        };

        // 1-day limit has a 6-hour warning window: 1h old is fine, 20h old is due soon, 90d old is overdue.
        var oneDay = PasswordAgeReport.Evaluate(records, 1, now);
        Assert.Equal(2, oneDay.Count);
        Assert.Equal("old-90d", oneDay[0].RecordId);
        Assert.Equal(PasswordAgeStatus.Overdue, oneDay[0].Status);
        Assert.Equal("old-20h", oneDay[1].RecordId);
        Assert.Equal(PasswordAgeStatus.DueSoon, oneDay[1].Status);

        // 90-day limit with 83+ days old flagged.
        var ninetyDay = PasswordAgeReport.Evaluate(records, 90, now);
        Assert.Equal(1, ninetyDay.Count);
        Assert.Equal("old-90d", ninetyDay[0].RecordId);

        // Malformed timestamp fails closed.
        var bad = new[] { new CredentialMetadata { RecordId = "bad", Name = "Bad", PasswordChanged = "not-a-date" } };
        Assert.Throws<InvalidDataException>(() => PasswordAgeReport.Evaluate(bad, 30, now));
    }

    private static void PerRecordOverrideAndExempt()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var records = new[]
        {
            Make("inherit-overdue", "Inherit Overdue", now.AddDays(-45)),
            Make("override-relaxed", "Override Relaxed", now.AddDays(-45), limitDays: 90),
            Make("override-strict", "Override Strict", now.AddDays(-10), limitDays: 7),
            Make("exempt", "Exempt", now.AddDays(-400), limitDays: 0)
        };

        var result = PasswordAgeReport.Evaluate(records, 30, now);
        Assert.Equal(2, result.Count);
        Assert.Equal("inherit-overdue", result[0].RecordId);
        Assert.Equal(PasswordAgeStatus.Overdue, result[0].Status);
        Assert.Equal(30, result[0].LimitDays);
        Assert.Equal("override-strict", result[1].RecordId);
        Assert.Equal(PasswordAgeStatus.Overdue, result[1].Status);
        Assert.Equal(7, result[1].LimitDays);
    }

    private static CredentialMetadata Make(string id, string name, DateTimeOffset changed, string? type = null, int? limitDays = null) => new()
    {
        RecordId = id,
        Name = name,
        Url = "https://example.test/" + id,
        Username = "user-" + id,
        RecordType = type,
        Created = changed.ToString("O"),
        Modified = changed.ToString("O"),
        PasswordChanged = changed.ToString("O"),
        PasswordMaxAgeDays = limitDays
    };
}
