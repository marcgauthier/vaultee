using Vaultee.Core.Crypto;

namespace Vaultee.Core.Tests;

internal static class PasswordHealthTests
{
    internal static void Register()
    {
        TestRunner.Add("password-health/blocklist-hit-and-miss", BlocklistHitAndMiss);
        TestRunner.Add("password-health/length-floors", LengthFloors);
        TestRunner.Add("password-health/context-matches", ContextMatches);
        TestRunner.Add("password-health/predictable-patterns", PredictablePatterns);
        TestRunner.Add("password-health/strong-passwords-and-reasons", StrongPasswordsAndReasons);
    }

    private static void BlocklistHitAndMiss()
    {
        Assert.Equal(PasswordQuality.Bad, PasswordHealth.Evaluate("password").Quality);
        Assert.Equal(PasswordQuality.Bad, PasswordHealth.Evaluate("Password123").Quality);
        Assert.Equal(PasswordQuality.Bad, PasswordHealth.Evaluate("QWERTY").Quality);
        Assert.True(PasswordHealth.Evaluate("password").Reasons.Count > 0, "Blocklisted password must explain why.");

        var miss = PasswordHealth.Evaluate("X7#kQ9!mV2@pL5$tR8&wZ4?");
        Assert.True(miss.Quality >= PasswordQuality.Good, "Unlisted random password must not be Bad.");
    }

    private static void LengthFloors()
    {
        Assert.Equal(PasswordQuality.Bad, PasswordHealth.Evaluate("Ab1!cD2").Quality);
        Assert.Equal(PasswordQuality.Bad, PasswordHealth.Evaluate("").Quality);

        var shortSingle = PasswordHealth.Evaluate("D8#fG2!kL9@mQ4");
        Assert.True(shortSingle.Quality <= PasswordQuality.Weak, "14 chars must not exceed Weak (NIST single-factor floor is 15).");
        Assert.True(HasReason(shortSingle, "15"), "Must explain the 15-character single-factor floor.");

        var floor = PasswordHealth.Evaluate("D8#fG2!kL9@mQ4z");
        Assert.True(floor.Quality >= PasswordQuality.Good, "15 mixed chars must reach Good.");
    }

    private static void ContextMatches()
    {
        var sameAsUser = PasswordHealth.Evaluate("jdoe-1999", username: "jdoe-1999");
        Assert.Equal(PasswordQuality.Bad, sameAsUser.Quality);
        Assert.True(HasReason(sameAsUser, "username"), "Must name the matched field, not the value.");

        var containsService = PasswordHealth.Evaluate("MyCompany2024!", url: "https://mycompany.example.com");
        Assert.True(containsService.Quality <= PasswordQuality.Weak, "Password containing the service name must not exceed Weak.");

        var unrelated = PasswordHealth.Evaluate("X7#kQ9!mV2@pL5$tR8&wZ4?", "Company Email", "https://mail.example.com", "jdoe@example.com");
        Assert.True(unrelated.Quality >= PasswordQuality.Good, "Unrelated context must not weaken a strong password.");
    }

    private static void PredictablePatterns()
    {
        Assert.Equal(PasswordQuality.Bad, PasswordHealth.Evaluate("aaaaaaaaaaaaaaaa").Quality);

        var sequence = PasswordHealth.Evaluate("Abcd1234wxyz!@#");
        Assert.True(sequence.Quality <= PasswordQuality.Weak, "Predictable sequences must not exceed Weak.");
        Assert.True(HasReason(sequence, "sequence"), "Must explain the sequence penalty.");
    }

    private static void StrongPasswordsAndReasons()
    {
        var strong = PasswordHealth.Evaluate("X7#kQ9!mV2@pL5$tR8&wZ4?");
        Assert.Equal(PasswordQuality.Excellent, strong.Quality);
        Assert.Equal(0, strong.Reasons.Count);

        var passphrase = PasswordHealth.Evaluate("correct horse battery staple");
        Assert.True(passphrase.Quality >= PasswordQuality.Good, "Long passphrase must reach Good.");

        foreach (string candidate in new[] { "P@ssw0rd", "jdoe-1999", "MyCompany2024!" })
        {
            var result = PasswordHealth.Evaluate(candidate, "Company Email", "https://mycompany.example.com", "jdoe-1999");
            foreach (string reason in result.Reasons)
                Assert.True(!reason.Contains(candidate, StringComparison.OrdinalIgnoreCase), "Reasons must never echo the password.");
        }

        Assert.Throws<ArgumentNullException>(() => PasswordHealth.Evaluate(null!));
    }

    private static bool HasReason(PasswordHealthResult result, string fragment) =>
        result.Reasons.Any(r => r.Contains(fragment, StringComparison.OrdinalIgnoreCase));
}
