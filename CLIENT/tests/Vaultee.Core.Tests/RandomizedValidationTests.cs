using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class RandomizedValidationTests
{
    internal static void Register() => TestRunner.Add("randomized/input-validation-and-csv-roundtrip", Run);

    private static void Run()
    {
        int seed = Environment.GetEnvironmentVariable("VAULTEE_E2E_SEED") is string value
            ? int.Parse(value, CultureInfo.InvariantCulture) : RandomNumberGenerator.GetInt32(int.MaxValue);
        var random = new Random(seed);
        Console.WriteLine($"Randomized validation seed={seed}");
        int iterations = Environment.GetEnvironmentVariable("VAULTEE_E2E_MODE") == "extended" ? 1000 : 100;
        for (int i = 0; i < iterations; i++)
        {
            string token = random.NextInt64().ToString("x", CultureInfo.InvariantCulture);
            string pin = random.Next(1000000).ToString("D6", CultureInfo.InvariantCulture);
            RecordPin.ValidatePin(Encoding.UTF8.GetBytes(pin));
            foreach (string bad in new[] { "", pin[..5], pin + "0", "x" + pin[1..], "１２３４５６", " " + pin })
                Assert.Throws<VaultFormatException>(() => RecordPin.ValidatePin(Encoding.UTF8.GetBytes(bad)));

            string tag = "Group-" + token;
            var normalized = TagNames.Normalize([" " + tag + " ", tag.ToUpperInvariant(), ""]);
            Assert.Equal(1, normalized.Count);
            Assert.True(normalized[0] == tag, "Tag normalization changed content.");
            foreach (string bad in new[] { tag + ",bad", tag + ";bad", tag + "\nbad", new string('é', TagNames.MaxTagChars + 1) })
                Assert.Throws<ArgumentException>(() => TagNames.Normalize([bad]));

            char separator = new[] { ',', ';', '\t' }[i % 3];
            string name = "café 日本語 " + token;
            string password = "Q7!\"comma,semi;tab\t\n" + token;
            string notes = "Line one\nLine two \"quoted\" " + token;
            string Quote(string text) => "\"" + text.Replace("\"", "\"\"") + "\"";
            string csv = "\uFEFFName" + separator + "Password" + separator + "Notes\r\n" +
                Quote(name) + separator + Quote(password) + separator + Quote(notes) + "\r\n";
            var rows = CsvImport.Parse(csv);
            var preview = CsvImport.BuildPreview([], rows, new CsvFieldMap(0, 1, Notes: 2));
            Assert.Equal(1, preview.Entries.Count);
            var entry = preview.Entries[0];
            Assert.True(entry.Name == name && entry.Password == password && entry.Notes == notes,
                "Quoted CSV roundtrip changed field contents.");
            var duplicate = CsvImport.BuildPreview([new CredentialMetadata { Name = name }], rows, new CsvFieldMap(0, 1, Notes: 2));
            Assert.True(duplicate.Entries[0].Duplicate, "Duplicate CSV record was not identified.");
            Assert.Throws<ArgumentException>(() => CsvImport.Parse("Name,Password\n\"" + token));
        }

        // Every enabled-class combination is tested, rather than sampled by chance.
        for (int mask = 1; mask < 16; mask++)
        foreach (int length in new[] { 4, random.Next(5, 64), 64 })
        {
            var options = new GeneratorOptions(length, (mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0, (mask & 8) != 0);
            string generated = PasswordGenerator.Generate(options);
            string[] classes = [PasswordGenerator.UpperChars, PasswordGenerator.LowerChars, PasswordGenerator.DigitChars, PasswordGenerator.SpecialChars];
            string allowed = string.Concat(classes.Where((_, index) => (mask & (1 << index)) != 0));
            Assert.Equal(length, generated.Length);
            Assert.True(generated.All(allowed.Contains), "Generator used a disabled character class.");
            for (int c = 0; c < classes.Length; c++)
                if ((mask & (1 << c)) != 0)
                    Assert.True(generated.Any(classes[c].Contains), "Generator omitted an enabled class.");
        }

        foreach (int offset in new[] { -1, 0, 1 })
        {
            int length = Pwv2Limits.MaxPasswordField + offset;
            string password = new string('é', length / 2) + (length % 2 == 0 ? "" : "a");
            var rows = CsvImport.Parse("Name,Password\nBoundary,\"" + password + "\"\n");
            var preview = CsvImport.BuildPreview([], rows, new CsvFieldMap(0, 1));
            Assert.Equal(offset > 0 ? 0 : 1, preview.Entries.Count);
            Assert.Equal(offset > 0 ? 1 : 0, preview.Skipped.Count);
            Assert.False(preview.Skipped.Any(s => s.Reason.Contains(password, StringComparison.Ordinal)), "Validation echoed input.");
        }
    }
}
