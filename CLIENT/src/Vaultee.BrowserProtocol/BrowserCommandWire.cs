using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.BrowserProtocol;

// Versioned Phase 3 command codecs. Each command runs on a fresh
// authenticated connection: browser request at sequence 0, desktop response
// at sequence 0, browser completion acknowledgment (op 04, LoginCompletionWire)
// at sequence 1 carrying the command's request ID. All text lengths are UTF-8
// BYTES, never .NET chars or JS code units. Unknown ops and trailing bytes
// reject. The product responder never opts into these commands until the
// independent protocol and release-path reviews pass; only synthetic tests do.
public sealed record BrowserCommandContext(int TabId, string DocumentId, string Origin)
{
    public void RequireValid()
    {
        if (TabId < 0 || DocumentId is not { Length: > 0 and <= 64 } ||
            DocumentId.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-') ||
            Origin is null || !string.Equals(BrowserOrigin.FromUrl(Origin), Origin, StringComparison.Ordinal))
            throw new InvalidDataException("Invalid browser command context.");
    }
}

public sealed record BrowserGenerateRequest(byte[] Id, BrowserCommandContext Context, int Length, byte ClassMask);
public sealed record BrowserSaveRequest(byte[] Id, BrowserCommandContext Context, string Name, string Username, byte[] Password);
// Update references its record by the opaque single-use lookup handle only;
// the vault/record/version/seal binding stays desktop-side and is consumed
// exactly once when the update authorizes.
public sealed record BrowserUpdateRequest(byte[] Id, BrowserCommandContext Context, string Handle, byte[] NewPassword);

public static class BrowserCommandWire
{
    internal const byte GenerateOperation = 5;
    internal const byte SaveOperation = 6;
    internal const byte UpdateOperation = 7;
    internal const byte GenerateResponseOperation = 0x85;
    internal const byte SaveResponseOperation = 0x86;
    internal const byte UpdateResponseOperation = 0x87;
    internal const int MaxContext = 4 + 1 + 64 + 2 + 2048;
    internal const int MaxRequest = 1 + 16 + MaxContext + 2 + 256 + 2 + 1024 + 2 + 16 * 1024;
    internal const int MaxUpdateRequest = 1 + 16 + MaxContext + 16 + 2 + 16 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static BrowserGenerateRequest DecodeGenerateRequest(ReadOnlySpan<byte> message)
    {
        var fields = new Fields(message);
        if (fields.Take(1)[0] != GenerateOperation) throw Invalid();
        byte[] id = fields.Take(16).ToArray();
        var context = DecodeContext(ref fields);
        byte length = fields.Take(1)[0];
        byte mask = fields.Take(1)[0];
        if (length is < 12 or > 128 || (mask & 0b1111) == 0 || (mask & 0b11110000) != 0 || !fields.Empty)
            throw Invalid();
        return new BrowserGenerateRequest(id, context, length, mask);
    }

    public static BrowserSaveRequest DecodeSaveRequest(ReadOnlySpan<byte> message)
    {
        var fields = new Fields(message);
        if (fields.Take(1)[0] != SaveOperation) throw Invalid();
        byte[] id = fields.Take(16).ToArray();
        var context = DecodeContext(ref fields);
        string name = fields.Text(fields.Length(), 256);
        string username = fields.Text(fields.Length(), 1024);
        byte[] password = fields.Bytes(fields.Length(), 16 * 1024, minLength: 1);
        if (name.Any(char.IsControl) || username.Any(char.IsControl) || !fields.Empty)
        {
            CryptographicOperations.ZeroMemory(password);
            throw Invalid();
        }
        try { Utf8.GetCharCount(password); }
        catch (DecoderFallbackException) { CryptographicOperations.ZeroMemory(password); throw Invalid(); }
        return new BrowserSaveRequest(id, context, name, username, password);
    }

    public static BrowserUpdateRequest DecodeUpdateRequest(ReadOnlySpan<byte> message)
    {
        var fields = new Fields(message);
        if (fields.Take(1)[0] != UpdateOperation) throw Invalid();
        byte[] id = fields.Take(16).ToArray();
        var context = DecodeContext(ref fields);
        string handle = Convert.ToHexString(fields.Take(16)).ToLowerInvariant();
        byte[] password = fields.Bytes(fields.Length(), 16 * 1024, minLength: 1);
        if (!fields.Empty)
        {
            CryptographicOperations.ZeroMemory(password);
            throw Invalid();
        }
        try { Utf8.GetCharCount(password); }
        catch (DecoderFallbackException) { CryptographicOperations.ZeroMemory(password); throw Invalid(); }
        return new BrowserUpdateRequest(id, context, handle, password);
    }

    public static byte[] EncodeGenerateResponse(byte[] id, ReadOnlySpan<byte> password)
    {
        if (id.Length != 16 || password.Length is < 12 or > 128) throw Invalid();
        try { Utf8.GetCharCount(password); }
        catch (DecoderFallbackException) { throw Invalid(); }
        byte[] response = new byte[1 + 16 + 1 + 2 + password.Length];
        response[0] = GenerateResponseOperation;
        id.CopyTo(response.AsSpan(1, 16));
        response[17] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(18, 2), (ushort)password.Length);
        password.CopyTo(response.AsSpan(20));
        return response;
    }

    public static byte[] EncodeSaveResponse(byte[] id, byte status)
    {
        if (id.Length != 16 || status is not (0 or 1)) throw Invalid();
        return [SaveResponseOperation, .. id, status];
    }

    public static byte[] EncodeUpdateResponse(byte[] id, byte status)
    {
        if (id.Length != 16 || status is not (0 or 1 or 2)) throw Invalid();
        return [UpdateResponseOperation, .. id, status];
    }

    // Test-only encoders for building cross-language vectors.
    internal static byte[] EncodeGenerateRequest(BrowserGenerateRequest request)
    {
        if (request.Id.Length != 16) throw Invalid();
        request.Context.RequireValid();
        using var output = new MemoryStream();
        output.WriteByte(GenerateOperation);
        output.Write(request.Id);
        WriteContext(output, request.Context);
        output.WriteByte(checked((byte)request.Length));
        output.WriteByte(request.ClassMask);
        return output.ToArray();
    }

    internal static byte[] EncodeSaveRequest(BrowserSaveRequest request)
    {
        if (request.Id.Length != 16) throw Invalid();
        request.Context.RequireValid();
        using var output = new MemoryStream();
        output.WriteByte(SaveOperation);
        output.Write(request.Id);
        WriteContext(output, request.Context);
        WriteText(output, request.Name);
        WriteText(output, request.Username);
        WriteBytes(output, request.Password);
        byte[] encoded = output.ToArray();
        try { return encoded; }
        finally { CryptographicOperations.ZeroMemory(output.GetBuffer()); }
    }

    internal static byte[] EncodeUpdateRequest(BrowserUpdateRequest request)
    {
        if (request.Id.Length != 16 || request.Handle.Length != 32 ||
            request.Handle.Any(ch => !(char.IsAsciiDigit(ch) || ch is >= 'a' and <= 'f'))) throw Invalid();
        request.Context.RequireValid();
        using var output = new MemoryStream();
        output.WriteByte(UpdateOperation);
        output.Write(request.Id);
        WriteContext(output, request.Context);
        output.Write(Convert.FromHexString(request.Handle));
        WriteBytes(output, request.NewPassword);
        byte[] encoded = output.ToArray();
        try { return encoded; }
        finally { CryptographicOperations.ZeroMemory(output.GetBuffer()); }
    }

    private static void WriteText(Stream output, string text)
    {
        byte[] bytes = Utf8.GetBytes(text);
        try
        {
            Span<byte> length = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)bytes.Length));
            output.Write(length);
            output.Write(bytes);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static void WriteBytes(Stream output, byte[] bytes)
    {
        Span<byte> length = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)bytes.Length));
        output.Write(length);
        output.Write(bytes);
    }

    private static BrowserCommandContext DecodeContext(ref Fields fields)
    {
        int tab = BinaryPrimitives.ReadInt32BigEndian(fields.Take(4));
        string document = fields.Text(fields.Take(1)[0], 64);
        string origin = fields.Text(fields.Length(), 2048);
        var context = new BrowserCommandContext(tab, document, origin);
        try { context.RequireValid(); }
        catch (InvalidDataException) { throw Invalid(); }
        if (document.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-')) throw Invalid();
        return context;
    }

    private static void WriteContext(Stream output, BrowserCommandContext context)
    {
        Span<byte> tab = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(tab, context.TabId);
        output.Write(tab);
        byte[] document = Encoding.ASCII.GetBytes(context.DocumentId);
        output.WriteByte(checked((byte)document.Length));
        output.Write(document);
        byte[] origin = Utf8.GetBytes(context.Origin);
        Span<byte> length = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)origin.Length));
        output.Write(length);
        output.Write(origin);
    }

    private static InvalidDataException Invalid() => new("Invalid browser command message.");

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

        internal byte[] Bytes(int length, int max, int minLength)
        {
            if (length < minLength || length > max) throw Invalid();
            return Take(length).ToArray();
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
