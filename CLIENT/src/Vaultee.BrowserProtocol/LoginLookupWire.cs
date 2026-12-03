using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.BrowserProtocol;

public sealed record LoginLookupRequest(byte[] Id, int TabId, string DocumentId, string Origin);
public sealed record LoginLookupChoice(string Handle, string Name, string Username);

public static class LoginLookupWire
{
    internal const int MaxRequest = 1 + 16 + 4 + 1 + 64 + 2 + 2048;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static LoginLookupRequest DecodeRequest(ReadOnlySpan<byte> message)
    {
        var fields = new Fields(message);
        if (fields.Take(1)[0] != 2) throw Invalid();
        byte[] id = fields.Take(16).ToArray();
        int tab = BinaryPrimitives.ReadInt32BigEndian(fields.Take(4));
        string document = fields.Text(fields.Take(1)[0], 64);
        string origin = fields.Text(fields.Length(), 2048);
        if (tab < 0 || document.Length == 0 || document.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-') ||
            origin.Length == 0 || BrowserOrigin.FromUrl(origin) != origin || !fields.Empty)
            throw Invalid();
        return new LoginLookupRequest(id, tab, document, origin);
    }

    public static byte[] EncodeResponse(LoginLookupRequest request, IReadOnlyList<LoginLookupChoice> choices)
    {
        if (request.Id.Length != 16 || choices.Count > 20) throw Invalid();
        using var output = new MemoryStream(18 + choices.Count * (16 + 2 + 256 + 2 + 1024));
        try
        {
            output.WriteByte(130);
            output.Write(request.Id);
            output.WriteByte((byte)choices.Count);
            var handles = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in choices)
            {
                if (entry.Handle.Length != 32 || entry.Handle.Any(ch => !(char.IsAsciiDigit(ch) || ch is >= 'a' and <= 'f')) ||
                    !handles.Add(entry.Handle))
                    throw Invalid();
                output.Write(Convert.FromHexString(entry.Handle));
                WriteText(output, entry.Name, 256);
                WriteText(output, entry.Username, 1024);
            }
            return output.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(output.GetBuffer()); }
    }

    private static void WriteText(Stream output, string text, int limit)
    {
        int size = Utf8.GetByteCount(text);
        if (size > limit || text.Any(char.IsControl)) throw Invalid();
        Span<byte> buffer = stackalloc byte[size + 2];
        try
        {
            BinaryPrimitives.WriteUInt16BigEndian(buffer, (ushort)size);
            Utf8.GetBytes(text, buffer[2..]);
            output.Write(buffer);
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private static InvalidDataException Invalid() => new("Invalid browser login lookup message.");

    private ref struct Fields(ReadOnlySpan<byte> message)
    {
        private ReadOnlySpan<byte> remaining = message;
        internal readonly bool Empty => remaining.IsEmpty;
        internal int Length() => BinaryPrimitives.ReadUInt16BigEndian(Take(2));

        internal string Text(int length, int max)
        {
            if (length > max) throw Invalid();
            try { return Utf8.GetString(Take(length)); }
            catch (DecoderFallbackException) { throw Invalid(); }
        }

        internal ReadOnlySpan<byte> Take(int count)
        {
            if (count > remaining.Length) throw Invalid();
            var value = remaining[..count];
            remaining = remaining[count..];
            return value;
        }
    }
}
