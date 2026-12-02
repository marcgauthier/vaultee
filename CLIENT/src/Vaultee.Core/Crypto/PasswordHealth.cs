// Offline password-strength heuristic for create/edit warnings.
// Basis: NIST SP 800-63B-4 (15-character single-factor floor,
// 8-character absolute floor, no composition rules, whole-password
// blocklist screening including context-specific words) and the
// KeePassXC PasswordHealth shape (quality bands with plain-language
// reasons). This is advisory only: it flags passwords that look
// weak with high confidence and must never be read as certifying
// strength. Reasons name the weakness, never the password value.
namespace Vaultee.Core.Crypto;

public enum PasswordQuality
{
    Bad,
    Poor,
    Weak,
    Good,
    Excellent
}

public sealed record PasswordHealthResult(
    PasswordQuality Quality,
    IReadOnlyList<string> Reasons,
    double EstimatedBits);

public static class PasswordHealth
{
    // NIST SP 800-63B-4 memorized-secret floors: 15 characters when
    // the password is the only factor, 8 when it is part of MFA.
    public const int MinSingleFactorLength = 15;
    public const int MinAnyLength = 8;

    // Quality bands mirror KeePassXC (score <= 0 Bad, < 40 Poor,
    // < 75 Weak, < 100 Good, otherwise Excellent).
    public const double PoorBelowBits = 40;
    public const double WeakBelowBits = 75;
    public const double GoodBelowBits = 100;

    public static PasswordHealthResult Evaluate(
        string password,
        string? name = null,
        string? url = null,
        string? username = null)
    {
        ArgumentNullException.ThrowIfNull(password);
        var reasons = new List<string>();
        if (password.Length == 0)
        {
            reasons.Add("The password is empty.");
            return new PasswordHealthResult(PasswordQuality.Bad, reasons, 0);
        }

        int length = password.EnumerateRunes().Count();
        bool bad = false;
        if (CommonPasswords.Contains(password))
        {
            bad = true;
            reasons.Add("This password is on the list of commonly used passwords. Choose a different one.");
        }
        string? matchedField = MatchingContextField(password, name, url, username);
        if (matchedField is not null)
        {
            bad = true;
            reasons.Add($"This password is the same as the entry's {matchedField}. Choose a different one.");
        }
        if (IsUniform(password))
        {
            bad = true;
            reasons.Add("This password repeats one character.");
        }
        if (length < MinAnyLength)
        {
            bad = true;
            reasons.Add($"This password is shorter than {MinAnyLength} characters.");
        }

        double bits = EstimateBits(password, length, reasons);

        PasswordQuality quality = bits <= 0 ? PasswordQuality.Bad
            : bits < PoorBelowBits ? PasswordQuality.Poor
            : bits < WeakBelowBits ? PasswordQuality.Weak
            : bits < GoodBelowBits ? PasswordQuality.Good
            : PasswordQuality.Excellent;
        if (bad)
            quality = PasswordQuality.Bad;
        if (quality > PasswordQuality.Weak && length < MinSingleFactorLength)
        {
            quality = PasswordQuality.Weak;
            reasons.Add($"This password is shorter than {MinSingleFactorLength} characters, the minimum for a password used on its own (NIST SP 800-63B).");
        }
        if (quality > PasswordQuality.Weak && ContainsContextToken(password, name, url, username))
        {
            quality = PasswordQuality.Weak;
            reasons.Add("This password contains a word from this entry's name, address, or username.");
        }
        return new PasswordHealthResult(quality, reasons, bits);
    }

    private static double EstimateBits(string password, int length, List<string> reasons)
    {
        bool lower = false, upper = false, digit = false, asciiSymbol = false, other = false;
        foreach (var rune in password.EnumerateRunes())
        {
            if (rune.IsAscii && char.IsLower((char)rune.Value)) lower = true;
            else if (rune.IsAscii && char.IsUpper((char)rune.Value)) upper = true;
            else if (rune.IsAscii && char.IsDigit((char)rune.Value)) digit = true;
            else if (rune.IsAscii) asciiSymbol = true;
            else other = true;
        }
        int pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (asciiSymbol ? 33 : 0) + (other ? 1000 : 0);
        double bits = length * Math.Log2(Math.Max(2, pool));
        if (HasSequenceRun(password))
        {
            bits /= 2;
            reasons.Add("This password contains a predictable sequence (such as abcd or 4321).");
        }
        if (HasRepeatedRun(password))
        {
            bits /= 2;
            reasons.Add("This password repeats the same character several times in a row.");
        }
        return bits;
    }

    // Ascending or descending run of 4+ letters or digits, e.g.
    // "abcd", "4321". Case-insensitive; symbols break runs.
    private static bool HasSequenceRun(string password)
    {
        int run = 1, direction = 0, previous = -1;
        foreach (char raw in password)
        {
            char c = char.ToLowerInvariant(raw);
            int value = c is >= 'a' and <= 'z' ? c - 'a'
                : c is >= '0' and <= '9' ? 100 + (c - '0')
                : -1;
            if (value < 0 || previous < 0)
            {
                run = 1;
                direction = 0;
            }
            else
            {
                int step = Math.Sign(value - previous);
                if (Math.Abs(value - previous) == 1 && (direction == 0 || step == direction))
                {
                    run++;
                    direction = step;
                    if (run >= 4)
                        return true;
                }
                else
                {
                    run = Math.Abs(value - previous) == 1 ? 2 : 1;
                    direction = Math.Abs(value - previous) == 1 ? step : 0;
                }
            }
            previous = value;
        }
        return false;
    }

    private static bool HasRepeatedRun(string password)
    {
        int run = 1;
        for (int i = 1; i < password.Length; i++)
        {
            run = password[i] == password[i - 1] ? run + 1 : 1;
            if (run >= 3)
                return true;
        }
        return false;
    }

    private static bool IsUniform(string password)
    {
        for (int i = 1; i < password.Length; i++)
            if (password[i] != password[0])
                return false;
        return true;
    }

    private static string? MatchingContextField(string password, string? name, string? url, string? username)
    {
        if (!string.IsNullOrWhiteSpace(username) && password.Equals(username.Trim(), StringComparison.OrdinalIgnoreCase))
            return "username";
        if (!string.IsNullOrWhiteSpace(url) && password.Equals(url.Trim(), StringComparison.OrdinalIgnoreCase))
            return "address";
        if (!string.IsNullOrWhiteSpace(name) && password.Equals(name.Trim(), StringComparison.OrdinalIgnoreCase))
            return "name";
        return null;
    }

    // True when the password contains a distinctive token (4+
    // alphanumeric chars) from the entry's own metadata, e.g. the
    // service name inside the URL. Advisory only.
    private static bool ContainsContextToken(string password, string? name, string? url, string? username)
    {
        foreach (string token in ContextTokens(name, url, username))
        {
            if (password.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static IEnumerable<string> ContextTokens(params string?[] values)
    {
        foreach (string? value in values)
        {
            if (string.IsNullOrWhiteSpace(value))
                continue;
            int start = -1;
            for (int i = 0; i <= value.Length; i++)
            {
                bool boundary = i == value.Length || !char.IsLetterOrDigit(value[i]);
                if (!boundary && start < 0)
                    start = i;
                if (boundary && start >= 0)
                {
                    if (i - start >= 4)
                        yield return value.Substring(start, i - start);
                    start = -1;
                }
            }
        }
    }

    // Curated offline subset of commonly used passwords for NIST
    // blocklist screening. Exact whole-password match only
    // (case-insensitive). This is not a breach corpus: Vaultee is
    // fully offline, so online breach lookup is out of scope.
    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "123456", "123456789", "12345678", "12345", "1234567", "1234567890", "123123", "123321", "123456a",
        "111111", "000000", "654321", "666666", "121212", "131313", "112233", "789456", "159753", "159357",
        "password", "password1", "password12", "password123", "password1234", "password!", "passw0rd", "p@ssword", "p@ssw0rd",
        "qwerty", "qwerty123", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbnm", "1qaz2wsx", "1q2w3e4r", "zaq12wsx",
        "abc123", "abcd1234", "admin", "admin123", "administrator", "root", "toor", "user", "guest",
        "letmein", "welcome", "welcome1", "welcome123", "changeme", "changeit", "secret", "test", "test123",
        "iloveyou", "princess", "sunshine", "football", "baseball", "basketball", "soccer", "monkey", "dragon",
        "superman", "batman", "starwars", "pokemon", "whatever", "freedom", "hello", "charlie", "aa123456",
        "trustno1", "shadow", "master", "michael", "jennifer", "jordan", "hunter", "buster", "thomas",
        "killer", "silver", "jessica", "pepper", "daniel", "ginger", "summer", "winter", "spring", "autumn",
        "mustang", "access", "flower", "qazwsx", "mypass", "mypass123", "mypassword", "login", "login123",
        "!qaz2wsx", "qwe123", "asd123", "zxc123", "00000000", "88888888", "461462", "q1w2e3r4", "1q2w3e4r5t",
    };
}
