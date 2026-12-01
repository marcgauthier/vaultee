// Length-prefixed framing primitives for PWV2 canonical bytes.
// See SECURITY.md section 8: U32/U64 big-endian, LP = U32(len) + bytes,
// strings as strict UTF-8 without normalization.
namespace Vaultee.Core.Crypto;

public static class Pwv2Framing
{
    public static void AppendU32(List<byte> out_, uint value)
    {
        out_.Add((byte)(value >> 24));
        out_.Add((byte)(value >> 16));
        out_.Add((byte)(value >> 8));
        out_.Add((byte)value);
    }

    public static void AppendU64(List<byte> out_, ulong value)
    {
        out_.Add((byte)(value >> 56));
        out_.Add((byte)(value >> 48));
        out_.Add((byte)(value >> 40));
        out_.Add((byte)(value >> 32));
        out_.Add((byte)(value >> 24));
        out_.Add((byte)(value >> 16));
        out_.Add((byte)(value >> 8));
        out_.Add((byte)value);
    }

    public static void AppendLP(List<byte> out_, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        AppendU32(out_, checked((uint)data.Length));
        out_.AddRange(data);
    }

    public static void AppendLPS(List<byte> out_, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        AppendLP(out_, System.Text.Encoding.UTF8.GetBytes(value));
    }
}
