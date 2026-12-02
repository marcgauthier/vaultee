using System.Security.Cryptography;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class PasswordReuseReportTests
{
    internal static void Register()
    {
        TestRunner.Add("password-reuse/groups-duplicates-and-order", GroupsDuplicatesAndOrder);
        TestRunner.Add("password-reuse/skips-notes-and-unique-passwords", SkipsNotesAndUniquePasswords);
        TestRunner.Add("password-reuse/skipped-passthrough-and-validation", SkippedPassthroughAndValidation);
    }

    private static void GroupsDuplicatesAndOrder()
    {
        byte[] shared = Hash("shared-password");
        byte[] other = Hash("other-shared");
        var result = PasswordReuseReport.Evaluate(new[]
        {
            (Meta("b2", "Zulu"), shared),
            (Meta("a1", "Alpha"), shared),
            (Meta("c3", "Mike"), other),
            (Meta("d4", "Beta"), other),
        });

        Assert.Equal(2, result.Groups.Count);
        Assert.Equal(4, result.CheckedCount);
        Assert.Equal(0, result.Skipped.Count);
        Assert.Equal("Alpha", result.Groups[0].Entries[0].Name);
        Assert.Equal("Zulu", result.Groups[0].Entries[1].Name);
        Assert.Equal("Beta", result.Groups[1].Entries[0].Name);
        Assert.Equal("Mike", result.Groups[1].Entries[1].Name);
        Assert.Equal("https://example.test/a1", result.Groups[0].Entries[0].Url);
    }

    private static void SkipsNotesAndUniquePasswords()
    {
        byte[] shared = Hash("shared-password");
        var result = PasswordReuseReport.Evaluate(new[]
        {
            (Meta("a1", "Alpha"), shared),
            (Meta("b2", "Zulu"), shared),
            (Meta("u3", "Unique"), Hash("unique-password")),
            (Meta("n4", "Secure note", "secure-note"), shared),
        });

        Assert.Equal(1, result.Groups.Count);
        Assert.Equal(3, result.CheckedCount);
        Assert.Equal(2, result.Groups[0].Entries.Count);
        Assert.True(result.Groups[0].Entries.All(e => e.RecordId != "n4"), "Secure notes must not join reuse groups.");
    }

    private static void SkippedPassthroughAndValidation()
    {
        var result = PasswordReuseReport.Evaluate(
            new[] { (Meta("a1", "Alpha"), Hash("shared-password")), (Meta("b2", "Zulu"), Hash("shared-password")) },
            new[] { (Meta("s3", "Skipped"), "Wrong PIN entered.") });

        Assert.Equal(1, result.Groups.Count);
        Assert.Equal(1, result.Skipped.Count);
        Assert.Equal("s3", result.Skipped[0].RecordId);
        Assert.Equal("Wrong PIN entered.", result.Skipped[0].Reason);

        var empty = PasswordReuseReport.Evaluate(Array.Empty<(CredentialMetadata, byte[])>());
        Assert.Equal(0, empty.Groups.Count);
        Assert.Equal(0, empty.CheckedCount);

        Assert.Throws<ArgumentException>(() => PasswordReuseReport.Evaluate(new[] { (Meta("x", "Bad"), new byte[16]) }));
        Assert.Throws<ArgumentNullException>(() => PasswordReuseReport.Evaluate(null!));
    }

    private static CredentialMetadata Meta(string id, string name, string? type = null) => new()
    {
        RecordId = id,
        RecordVersion = 1,
        RecordType = type,
        Name = name,
        Url = "https://example.test/" + id,
        Username = "user-" + id,
    };

    private static byte[] Hash(string password) =>
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(password));
}
