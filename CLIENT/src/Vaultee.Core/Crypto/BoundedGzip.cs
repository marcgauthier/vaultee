// Bounded gzip for one component at a time: the index or one selected
// record. Compression finalizes the trailer before encryption;
// decompression counts actual output against a cap and never trusts gzip
// trailers as allocation sizes. Malformed, truncated and
// checksum-failing members are rejected, as are trailing bytes after the
// member (fail-closed: stock GZipStream cannot reliably continue past
// its internal buffering, so concatenated members are not accepted).
using System.IO.Compression;

namespace Vaultee.Core.Crypto;

public static class BoundedGzip
{
    private const int CopyChunk = 8192;

    public static byte[] Compress(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        using var out_ = new MemoryStream();
        using (var gzip = new GZipStream(out_, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            gzip.Write(raw, 0, raw.Length);
        }
        return out_.ToArray();
    }

    public static byte[] Decompress(byte[] member, int maxExpanded)
    {
        ArgumentNullException.ThrowIfNull(member);
        using var input = new MemoryStream(member, writable: false);
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var out_ = new MemoryStream();
        var chunk = new byte[CopyChunk];
        int total = 0;
        try
        {
            while (true)
            {
                int read = gzip.Read(chunk, 0, chunk.Length);
                if (read <= 0)
                {
                    break;
                }
                total += read;
                if (total > maxExpanded)
                {
                    throw new VaultFormatException("Decompressed data exceeds limit.");
                }
                out_.Write(chunk, 0, read);
            }
        }
        catch (InvalidDataException ex)
        {
            throw new VaultFormatException("Bad gzip member: " + ex.Message);
        }
        // Trailing bytes after the member are rejected: silently ignoring
        // them would hide substitution, and continuing into another
        // member is unreliable with buffered readers.
        if (input.Position < input.Length)
        {
            throw new VaultFormatException("Trailing data after gzip member.");
        }
        byte[] result = out_.ToArray();
        if (result.Length == 0)
        {
            throw new VaultFormatException("Empty gzip member.");
        }
        return result;
    }
}
