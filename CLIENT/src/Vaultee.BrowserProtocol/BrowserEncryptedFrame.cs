using System.Security.Cryptography;
using System.Text.Json;

namespace Vaultee.BrowserProtocol;

// Owns one encoded AEAD envelope. Only the protocol assembly can construct it;
// normal construction follows encryption by the authenticated channel. Framing
// validation alone is not proof of authentication. A frame is never retried.
public sealed class BrowserEncryptedFrame : IDisposable
{
    private readonly object gate = new();
    private byte[]? encoded;
    public bool IsApplicationFrame { get; }

    private BrowserEncryptedFrame(byte[] encoded, bool application)
    {
        this.encoded = encoded;
        IsApplicationFrame = application;
    }

    internal static BrowserEncryptedFrame TakeEncoded(byte[] encoded)
    {
        try
        {
            BrowserFrame.Validate(encoded);
            using var document = JsonDocument.Parse(encoded);
            string? kind = document.RootElement.GetProperty("kind").GetString();
            if (kind is not ("data" or "finished"))
                throw new InvalidDataException("An encrypted browser frame is required.");
            return new(encoded, kind == "data");
        }
        catch { CryptographicOperations.ZeroMemory(encoded); throw; }
    }

    public async ValueTask WriteOnceAsync(Stream output, CancellationToken cancellationToken)
    {
        byte[] owned;
        lock (gate)
        {
            owned = encoded ?? throw new InvalidOperationException("The encrypted browser frame was consumed.");
            encoded = null;
        }
        try
        {
            ArgumentNullException.ThrowIfNull(output);
            cancellationToken.ThrowIfCancellationRequested();
            await BrowserFrame.WriteAsync(output, owned, cancellationToken).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(owned); }
    }

    public void Dispose()
    {
        byte[]? owned;
        lock (gate) { owned = encoded; encoded = null; }
        // An in-flight writer owns its buffer until I/O finishes. Do not clear
        // underneath it; its finally block clears it after success or failure.
        if (owned is not null) CryptographicOperations.ZeroMemory(owned);
    }
}
