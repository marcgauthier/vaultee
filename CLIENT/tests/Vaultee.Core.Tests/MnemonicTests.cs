using System.Security.Cryptography;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Tests;

public static class MnemonicTests
{
    public static void Register()
    {
        TestRunner.Add("mnemonic/vectors", Vectors);
        TestRunner.Add("mnemonic/roundtrip", RoundTrip);
        TestRunner.Add("mnemonic/entry-validation", EntryValidation);
        TestRunner.Add("mnemonic/wordlist-shape", WordlistShape);
    }

    private static void Vectors()
    {
        // Independent vectors from the Python `mnemonic` oracle
        // (zeros/ones match the published BIP39 test vectors).
        Assert.Equal(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            VaultMnemonic.ToPhrase(new byte[16]));
        Assert.Equal(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            VaultMnemonic.ToPhrase(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }));
        byte[] seq = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            seq[i] = (byte)i;
        }
        Assert.Equal(
            "abandon amount liar amount expire adjust cage candy arch gather drum buyer",
            VaultMnemonic.ToPhrase(seq));
        using SecretBuffer seqBack = VaultMnemonic.ToEntropy(
            "abandon amount liar amount expire adjust cage candy arch gather drum buyer");
        Assert.Equal(
            "000102030405060708090a0b0c0d0e0f",
            Convert.ToHexString(seqBack.Span).ToLowerInvariant());
    }

    private static void RoundTrip()
    {
        byte[] entropy = new byte[16];
        RandomNumberGenerator.Fill(entropy);
        string phrase = VaultMnemonic.ToPhrase(entropy);
        Assert.Equal(12, phrase.Split(' ').Length);
        using SecretBuffer back = VaultMnemonic.ToEntropy(phrase);
        Assert.True(back.Span.SequenceEqual(entropy), "Mnemonic round trip.");
    }

    private static void EntryValidation()
    {
        const string Good = "abandon amount liar amount expire adjust cage candy arch gather drum buyer";
        // Whitespace and case are normalized.
        using (SecretBuffer ok = VaultMnemonic.ToEntropy("  " + Good.Replace(" ", "  ").ToUpperInvariant() + "\n"))
        {
            Assert.Equal(16, ok.Length);
        }
        // Short/long counts rejected.
        Assert.Throws<VaultFormatException>(() => VaultMnemonic.ToEntropy("abandon amount"));
        Assert.Throws<VaultFormatException>(() => VaultMnemonic.ToEntropy(Good + " extra"));
        // Unknown word rejected, naming the position (1-based).
        try
        {
            VaultMnemonic.ToEntropy(Good.Replace("liar", "lying"));
            Assert.True(false, "Unknown word accepted.");
        }
        catch (VaultFormatException ex)
        {
            Assert.True(ex.Message.Contains("3", StringComparison.Ordinal), "Bad position: " + ex.Message);
        }
        // Swapped words fail the checksum.
        Assert.Throws<VaultFormatException>(() => VaultMnemonic.ToEntropy(
            "amount abandon liar amount expire adjust cage candy arch gather drum buyer"));
        // Empty rejected.
        Assert.Throws<VaultFormatException>(() => VaultMnemonic.ToEntropy("   "));
    }

    private static void WordlistShape()
    {
        // Guard the embedded list: 2048 sorted lowercase ASCII words
        // with unique 4-letter prefixes (BIP39 entry properties).
        IReadOnlyList<string> words = VaultMnemonic.Words;
        Assert.Equal(2048, words.Count);
        var prefixes = new HashSet<string>(StringComparer.Ordinal);
        string? previous = null;
        foreach (string word in words)
        {
            Assert.True(word.Length >= 3 && word.Length <= 8, "Bad length: " + word);
            foreach (char c in word)
            {
                Assert.True(c >= 'a' && c <= 'z', "Bad char: " + word);
            }
            if (previous is not null)
            {
                Assert.True(string.CompareOrdinal(previous, word) < 0, "Unsorted: " + word);
            }
            previous = word;
            string prefix = word.Length >= 4 ? word.Substring(0, 4) : word;
            Assert.True(prefixes.Add(prefix), "Prefix clash: " + word);
        }
    }
}
