// 128-bit vault-master recovery phrases: twelve BIP39 English words
// (128 bits of entropy plus a 4-bit checksum). The wordlist is
// embedded (Bip39Wordlist.cs); the checksum catches transcription
// errors at entry. Phrases are secrets: entropy results travel in
// SecretBuffers, and callers must not log them.
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.Core.Crypto;

public static class VaultMnemonic
{
    public const int EntropyBytes = 16;
    public const int WordCount = 12;

    public static IReadOnlyList<string> Words => Bip39Wordlist.Words;

    private static readonly Dictionary<string, int> Index = BuildIndex();

    private static Dictionary<string, int> BuildIndex()
    {
        var index = new Dictionary<string, int>(2048, StringComparer.Ordinal);
        for (int i = 0; i < Bip39Wordlist.Words.Length; i++)
        {
            index[Bip39Wordlist.Words[i]] = i;
        }
        return index;
    }

    public static string ToPhrase(ReadOnlySpan<byte> entropy)
    {
        if (entropy.Length != EntropyBytes)
        {
            throw new ArgumentException("Recovery entropy must be 16 bytes.", nameof(entropy));
        }
        byte[] hash = SHA256.HashData(entropy);
        int[] ids = new int[WordCount];
        for (int word = 0; word < WordCount; word++)
        {
            int id = 0;
            for (int bit = 0; bit < 11; bit++)
            {
                int pos = word * 11 + bit;
                int value = pos < EntropyBytes * 8
                    ? (entropy[pos / 8] >> (7 - pos % 8)) & 1
                    : (hash[0] >> (7 - (pos - EntropyBytes * 8))) & 1;
                id = (id << 1) | value;
            }
            ids[word] = id;
        }
        CryptographicOperations.ZeroMemory(hash);
        var phrase = new StringBuilder();
        for (int i = 0; i < ids.Length; i++)
        {
            if (i > 0)
            {
                phrase.Append(' ');
            }
            phrase.Append(Bip39Wordlist.Words[ids[i]]);
        }
        return phrase.ToString();
    }

    public static SecretBuffer ToEntropy(string phrase)
    {
        ArgumentNullException.ThrowIfNull(phrase);
        string[] words = phrase.Split((char[])null!, StringSplitOptions.RemoveEmptyEntries);
        if (words.Length != WordCount)
        {
            throw new VaultFormatException($"Recovery phrase must be exactly {WordCount} words.");
        }
        byte[] bits = new byte[WordCount * 11 / 8 + 1];
        try
        {
            int pos = 0;
            for (int i = 0; i < words.Length; i++)
            {
                string word = words[i].ToLowerInvariant();
                if (!Index.TryGetValue(word, out int id))
                {
                    throw new VaultFormatException($"Unknown recovery word {i + 1}.");
                }
                for (int bit = 10; bit >= 0; bit--)
                {
                    if (((id >> bit) & 1) == 1)
                    {
                        bits[pos / 8] |= (byte)(1 << (7 - pos % 8));
                    }
                    pos++;
                }
            }
            byte[] entropy = new byte[EntropyBytes];
            Buffer.BlockCopy(bits, 0, entropy, 0, EntropyBytes);
            byte[] hash = SHA256.HashData(entropy);
            try
            {
                int expected = (hash[0] >> 4) & 0x0F;
                int actual = ((bits[16] >> 4) & 0x0F);
                if (expected != actual)
                {
                    throw new VaultFormatException("Recovery phrase checksum mismatch.");
                }
                return SecretBuffer.Copy(entropy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
                CryptographicOperations.ZeroMemory(entropy);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bits);
        }
    }
}
