using System.IO.Compression;
namespace Vaultee.Core.Crypto;

internal static class SecretGzip
{
    public static SecretBuffer Compress(SecretBuffer source)
    {
        using var output = new SecretStream(Pwv2Limits.MaxRecordExpanded + 4096);
        using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, true))
            gzip.Write(source.Span);
        return output.CopyWritten();
    }
    public static SecretBuffer Decompress(SecretBuffer source, int limit)
    {
        using var output = new SecretStream(limit);
        using var chunk = new SecretBuffer(8192);
        // SecretStream is deliberately non-seekable; reset via its dedicated reader.
        using var reader = new BufferReader(source);
        using var gzip = new GZipStream(reader, CompressionMode.Decompress);
        try
        {
            int n;
            while ((n = gzip.Read(chunk.Span)) != 0)
                output.Write(chunk.Span[..n]);
            if (output.Length == 0)
                throw new VaultFormatException("Empty gzip member.");
            ReadOnlySpan<byte> member = source.Span;
            if (member.Length < 18 || member[0] != 0x1f || member[1] != 0x8b || member[2] != 8)
                throw new VaultFormatException("Invalid gzip framing.");
            ReadOnlySpan<byte> expanded = output.Buffer.Span[..(int)output.Length];
            uint crc = 0xffffffff;
            foreach (byte value in expanded)
            {
                crc ^= value;
                for (int bit = 0; bit < 8; bit++)
                    crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xedb88320u : 0u);
            }
            if (System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(member[^8..]) != ~crc ||
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(member[^4..]) != (uint)expanded.Length)
                throw new VaultFormatException("Truncated or invalid gzip trailer.");
            return output.CopyWritten();
        }
        catch (InvalidDataException) { throw new VaultFormatException("Invalid compressed record."); }
    }
    private sealed class BufferReader(SecretBuffer buffer) : Stream
    {
        private int _position;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => buffer.Length;
        public override long Position
        {
            get => _position; set => throw new NotSupportedException();
        }
        public override int Read(Span<byte> target)
        {
            int n = Math.Min(target.Length, buffer.Length - _position);
            buffer.Span.Slice(_position, n).CopyTo(target);
            _position += n;
            return n;
        }
        public override int Read(byte[] b, int o, int n) => Read(b.AsSpan(o, n));
        public override void Flush()
        {
        }
        public override void Write(byte[] b, int o, int n) => throw new NotSupportedException();
        public override long Seek(long n, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long n) => throw new NotSupportedException();
    }
}
