using System.Security.Cryptography;

namespace Vaultee.BrowserProtocol;

public sealed record LoginSelectionRequest(LoginLookupRequest Context, string Handle);

// Credential release has no enabled implementation until the independent review
// gate passes. This authenticated response is deliberately incapable of carrying a secret.
public static class LoginSelectionWire
{
    internal const int MaxRequest = LoginLookupWire.MaxRequest + 16;

    public static LoginSelectionRequest DecodeRequest(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 17 || payload[0] != 3) throw Invalid();
        byte[] context = payload[..^16].ToArray();
        try
        {
            context[0] = 2;
            var request = LoginLookupWire.DecodeRequest(context);
            return new(request, Convert.ToHexString(payload[^16..]).ToLowerInvariant());
        }
        finally { CryptographicOperations.ZeroMemory(context); }
    }

    public static byte[] ReviewRequired(LoginSelectionRequest request)
    {
        if (request.Context.Id.Length != 16) throw Invalid();
        return [131, .. request.Context.Id, 1];
    }

    private static InvalidDataException Invalid() => new("Invalid browser login selection message.");
}
