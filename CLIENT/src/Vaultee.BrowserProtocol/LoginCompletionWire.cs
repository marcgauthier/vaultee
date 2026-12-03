namespace Vaultee.BrowserProtocol;

// Bounded encrypted completion acknowledgment after a selection response.
// Browser (seq 2) -> desktop, confirming whether the selection response was
// applied. Desktop waits ~30s, then closes. No retry; duplicates rejected.
public static class LoginCompletionWire
{
    internal const int MaxRequest = 18;
    internal const byte Operation = 4;
    internal const byte Applied = 0;
    internal const byte NotApplied = 1;

    public static byte[] EncodeAck(LoginSelectionRequest selection, bool applied) =>
        EncodeAck(selection.Context.Id, applied);

    public static byte[] EncodeAck(byte[] requestId, bool applied)
    {
        if (requestId.Length != 16)
            throw new InvalidDataException("Invalid browser completion acknowledgment.");
        return [Operation, .. requestId, applied ? Applied : NotApplied];
    }

    public static bool DecodeAck(ReadOnlySpan<byte> payload, LoginSelectionRequest selection) =>
        DecodeAck(payload, selection.Context.Id);

    public static bool DecodeAck(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> requestId)
    {
        if (payload.Length != MaxRequest || payload[0] != Operation || requestId.Length != 16 ||
            !payload.Slice(1, 16).SequenceEqual(requestId) ||
            payload[17] is not (Applied or NotApplied))
            throw new InvalidDataException("Invalid browser completion acknowledgment.");
        return payload[17] == Applied;
    }
}
