using System.Buffers.Binary;
using System.Text;

namespace Vaultee.BrowserProtocol;

// A future reviewed fill response, distinct from metadata/review status. The
// caller supplies and clears the plaintext destination (locked on Desktop).
public static class LoginFillWire
{
    public const int MaxResponse = 22 + 1024 + 16 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static int EncodedLength(string username, ReadOnlySpan<byte> password)
    {
        int userLength = Utf8.GetByteCount(username);
        if (userLength > 1024 || username.Any(char.IsControl) || password.Length is 0 or > 16 * 1024)
            throw new InvalidDataException("The credential exceeds browser fill limits.");
        Utf8.GetCharCount(password);
        return 22 + userLength + password.Length;
    }

    public static void EncodeResponse(LoginSelectionRequest request, string username, ReadOnlySpan<byte> password, Span<byte> destination)
    {
        int size = EncodedLength(username, password);
        if (request.Context.Id.Length != 16 || destination.Length != size)
            throw new InvalidDataException("Invalid browser fill response buffer.");
        int userLength = size - 22 - password.Length;
        destination[0] = 131;
        request.Context.Id.CopyTo(destination[1..17]);
        destination[17] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(destination[18..20], (ushort)userLength);
        Utf8.GetBytes(username, destination.Slice(20, userLength));
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(20 + userLength, 2), (ushort)password.Length);
        password.CopyTo(destination[(22 + userLength)..]);
    }
}
