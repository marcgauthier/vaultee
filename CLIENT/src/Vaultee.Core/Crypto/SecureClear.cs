using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Vaultee.Core.Crypto;

// Best-effort memory clearing for sensitive buffers. Callers clear
// owned key, serialization, compression and decryption buffers on every
// exit path (success, failure, cancellation). Managed strings, UI
// controls and runtime/provider copies may retain copies outside these
// buffers; clearing here must not be advertised as total erasure.
public static class SecureClear
{
    public static void Bytes(SecretBuffer value) => value.Dispose();
    public static void Bytes(byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public static void Chars(char[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buffer.AsSpan()));
        }
    }

    public static void Span(Span<byte> span)
    {
        CryptographicOperations.ZeroMemory(span);
    }

    public static void Segment(ArraySegment<byte> segment)
    {
        if (segment.Array is not null)
        {
            CryptographicOperations.ZeroMemory(segment.AsSpan());
        }
    }

    public static void All(params byte[]?[] buffers)
    {
        foreach (byte[]? buffer in buffers)
        {
            Bytes(buffer);
        }
    }
}
