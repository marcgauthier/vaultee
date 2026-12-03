using System.Buffers.Binary;
using System.Buffers.Text;
using System.Text.Json;

namespace Vaultee.BrowserProtocol;

// Transport validation only. Endpoints must authenticate each frame before use.
public static class BrowserFrame
{
    public const int MaxFrameBytes = 128 * 1024;
    public const int MaxPayloadBytes = 64 * 1024;
    public const int MaxHandshakeBytes = 1024;

    public static async ValueTask<byte[]?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        var prefix = new byte[sizeof(uint)];
        if (await stream.ReadAsync(prefix.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) == 0)
            return null;

        await stream.ReadExactlyAsync(prefix.AsMemory(1), cancellationToken).ConfigureAwait(false);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        if (length is 0 or > MaxFrameBytes)
            throw InvalidFrame();

        var frame = new byte[length];
        await stream.ReadExactlyAsync(frame, cancellationToken).ConfigureAwait(false);
        Validate(frame);
        return frame;
    }

    // Each stream must have a single writer. A failed write makes the stream unusable.
    public static async ValueTask WriteAsync(Stream stream, ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
    {
        Validate(frame.Span);
        var prefix = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(prefix, (uint)frame.Length);
        await stream.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static void Validate(ReadOnlySpan<byte> frame)
    {
        if (frame.Length is 0 or > MaxFrameBytes)
            throw InvalidFrame();

        var reader = new Utf8JsonReader(frame, new JsonReaderOptions { MaxDepth = 1 });
        try
        {
            ValidateObject(ref reader);
        }
        catch (JsonException)
        {
            throw InvalidFrame();
        }
    }

    [Flags]
    private enum Field
    {
        Version = 1,
        Kind = 2,
        Body = 4,
        Session = 8,
        Sequence = 16,
        Ciphertext = 32,
        Tag = 64,
    }

    private static void ValidateObject(ref Utf8JsonReader reader)
    {
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            throw InvalidFrame();

        Field seen = 0;
        Field expected = 0;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            if (reader.ValueIsEscaped)
                throw InvalidFrame();

            Field field = ReadFieldName(reader.ValueSpan);
            if ((seen & field) != 0 || !reader.Read())
                throw InvalidFrame();

            seen |= field;
            if (field == Field.Version)
            {
                if (reader.TokenType != JsonTokenType.Number || !reader.ValueSpan.SequenceEqual("1"u8))
                    throw InvalidFrame();
                continue;
            }

            if (reader.TokenType != JsonTokenType.String || reader.ValueIsEscaped)
                throw InvalidFrame();

            ReadOnlySpan<byte> value = reader.ValueSpan;
            if (field == Field.Kind)
            {
                expected = ReadKind(value);
                continue;
            }

            bool valid = field switch
            {
                Field.Body => ValidBase64Url(value, 1, MaxHandshakeBytes),
                Field.Session or Field.Tag => ValidBase64Url(value, 16, 16),
                Field.Sequence => ValidSequence(value),
                Field.Ciphertext => ValidBase64Url(value, 1, MaxPayloadBytes),
                _ => false,
            };
            if (!valid)
                throw InvalidFrame();
        }

        if (reader.TokenType != JsonTokenType.EndObject || expected == 0 || seen != expected || reader.Read())
            throw InvalidFrame();
    }

    private static Field ReadFieldName(ReadOnlySpan<byte> name)
    {
        if (name.SequenceEqual("v"u8)) return Field.Version;
        if (name.SequenceEqual("kind"u8)) return Field.Kind;
        if (name.SequenceEqual("b"u8)) return Field.Body;
        if (name.SequenceEqual("sid"u8)) return Field.Session;
        if (name.SequenceEqual("seq"u8)) return Field.Sequence;
        if (name.SequenceEqual("ct"u8)) return Field.Ciphertext;
        if (name.SequenceEqual("tag"u8)) return Field.Tag;
        throw InvalidFrame();
    }

    private static Field ReadKind(ReadOnlySpan<byte> kind)
    {
        const Field header = Field.Version | Field.Kind;
        if (kind.SequenceEqual("hello"u8) || kind.SequenceEqual("proof"u8))
            return header | Field.Body;
        if (kind.SequenceEqual("finished"u8) || kind.SequenceEqual("data"u8))
            return header | Field.Session | Field.Sequence | Field.Ciphertext | Field.Tag;
        throw InvalidFrame();
    }

    private static bool ValidSequence(ReadOnlySpan<byte> value) =>
        !value.IsEmpty && (value.Length == 1 || value[0] != (byte)'0') &&
        value[0] is >= (byte)'0' and <= (byte)'9' &&
        Utf8Parser.TryParse(value, out ulong _, out int read) && read == value.Length;

    private static bool ValidBase64Url(ReadOnlySpan<byte> value, int minBytes, int maxBytes)
    {
        int remainder = value.Length % 4;
        int decodedLength = value.Length / 4 * 3 + remainder * 3 / 4;
        if (remainder == 1 || decodedLength < minBytes || decodedLength > maxBytes)
            return false;

        int last = 0;
        foreach (byte ch in value)
        {
            last = ch switch
            {
                >= (byte)'A' and <= (byte)'Z' => ch - 'A',
                >= (byte)'a' and <= (byte)'z' => ch - 'a' + 26,
                >= (byte)'0' and <= (byte)'9' => ch - '0' + 52,
                (byte)'-' => 62,
                (byte)'_' => 63,
                _ => -1,
            };
            if (last < 0)
                return false;
        }

        return remainder switch
        {
            2 => (last & 15) == 0,
            3 => (last & 3) == 0,
            _ => true,
        };
    }

    private static InvalidDataException InvalidFrame() => new("Invalid browser transport frame.");
}
