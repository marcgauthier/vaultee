using Vaultee.Core.Crypto;

namespace Vaultee.Core.Tests;

public static class GeneratorTests
{
    public static void Register()
    {
        TestRunner.Add("generator/defaults", Defaults);
        TestRunner.Add("generator/custom-length", CustomLength);
        TestRunner.Add("generator/single-class", SingleClass);
        TestRunner.Add("generator/rejects-bad-options", RejectsBadOptions);
        TestRunner.Add("generator/unique-outputs", UniqueOutputs);
    }

    private static void Defaults()
    {
        for (int i = 0; i < 25; i++)
        {
            string pw = PasswordGenerator.Generate();
            Assert.Equal(24, pw.Length);
            Assert.True(pw.Any(char.IsUpper), "Missing uppercase: " + pw);
            Assert.True(pw.Any(char.IsLower), "Missing lowercase: " + pw);
            Assert.True(pw.Any(char.IsDigit), "Missing digit: " + pw);
            Assert.True(pw.Any(c => PasswordGenerator.SpecialChars.Contains(c)), "Missing special: " + pw);
        }
    }

    private static void CustomLength()
    {
        string pw = PasswordGenerator.Generate(new GeneratorOptions(Length: 40));
        Assert.Equal(40, pw.Length);
    }

    private static void SingleClass()
    {
        var opt = new GeneratorOptions(Length: 16, Upper: false, Lower: false, Digits: true, Special: false);
        string pw = PasswordGenerator.Generate(opt);
        Assert.Equal(16, pw.Length);
        Assert.True(pw.All(char.IsDigit), "Non-digit in digits-only password: " + pw);
    }

    private static void RejectsBadOptions()
    {
        Assert.Throws<ArgumentException>(() => PasswordGenerator.Generate(
            new GeneratorOptions(Length: 8, Upper: false, Lower: false, Digits: false, Special: false)));
        Assert.Throws<ArgumentException>(() => PasswordGenerator.Generate(new GeneratorOptions(Length: 2)));
    }

    private static void UniqueOutputs()
    {
        var seen = new HashSet<string>();
        for (int i = 0; i < 50; i++)
        {
            seen.Add(PasswordGenerator.Generate());
        }
        Assert.Equal(50, seen.Count);
    }
}
