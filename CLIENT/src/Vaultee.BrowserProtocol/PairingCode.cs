namespace Vaultee.BrowserProtocol;

public static class PairingCode
{
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    public static string Format(ReadOnlySpan<byte> value)
    {
        if (value.Length != 16) throw new ArgumentException("Pairing codes require 16 bytes.", nameof(value));
        Span<char> encoded = stackalloc char[26];
        int buffered = 2;
        int accumulator = 0;
        int position = 0;
        foreach (byte next in value)
        {
            accumulator = (accumulator << 8) | next;
            buffered += 8;
            while (buffered >= 5)
            {
                buffered -= 5;
                encoded[position++] = Alphabet[(accumulator >> buffered) & 31];
            }
        }
        string result = new(encoded);
        encoded.Clear();
        return result;
    }
}
