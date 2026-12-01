using System.Security.Cryptography;

namespace Vaultee.Core.Crypto;

// Password generator settings.
public sealed record GeneratorOptions(
    int Length = 24,
    bool Upper = true,
    bool Lower = true,
    bool Digits = true,
    bool Special = true);

// Cryptographically secure password generator. Selection uses
// RandomNumberGenerator.GetInt32, which avoids modulo bias, and every
// enabled class contributes at least one character.
public static class PasswordGenerator
{
    public const string UpperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    public const string LowerChars = "abcdefghijklmnopqrstuvwxyz";
    public const string DigitChars = "0123456789";
    public const string SpecialChars = "!@#$%^&*()-_=+[]{};:,.<>?";

    public static string Generate(GeneratorOptions? options = null)
    {
        GeneratorOptions opt = options ?? new GeneratorOptions();
        var classes = new List<string>();
        if (opt.Upper)
        {
            classes.Add(UpperChars);
        }
        if (opt.Lower)
        {
            classes.Add(LowerChars);
        }
        if (opt.Digits)
        {
            classes.Add(DigitChars);
        }
        if (opt.Special)
        {
            classes.Add(SpecialChars);
        }
        if (classes.Count == 0)
        {
            throw new ArgumentException("At least one character class must be enabled.");
        }
        if (opt.Length < classes.Count)
        {
            throw new ArgumentException("Length must cover every enabled class.");
        }
        if (opt.Length > 1024)
        {
            throw new ArgumentException("Length is too large.");
        }

        string pool = string.Concat(classes);
        char[] chars = new char[opt.Length];

        // Random positions guarantee one character per class.
        int[] positions = new int[opt.Length];
        for (int i = 0; i < positions.Length; i++)
        {
            positions[i] = i;
        }
        for (int i = positions.Length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (positions[i], positions[j]) = (positions[j], positions[i]);
        }
        for (int i = 0; i < classes.Count; i++)
        {
            string alphabet = classes[i];
            chars[positions[i]] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }

        var taken = new HashSet<int>(positions[..classes.Count]);
        for (int i = 0; i < chars.Length; i++)
        {
            if (!taken.Contains(i))
            {
                chars[i] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
            }
        }
        return new string(chars);
    }
}
