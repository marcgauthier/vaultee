namespace Vaultee.BrowserProtocol;

internal delegate BrowserEncryptedFrame EncryptBrowserPayload(ReadOnlySpan<byte> plaintext);

// A response capability belongs to one authenticated channel and sequence.
// Only the protocol assembly constructs it. It never exposes traffic keys.
public sealed class BrowserResponseProtector : IDisposable
{
    private readonly object gate = new();
    private EncryptBrowserPayload? encrypt;
    private readonly CancellationToken lifetime;

    internal BrowserResponseProtector(EncryptBrowserPayload encrypt, CancellationToken lifetime)
    {
        this.encrypt = encrypt;
        this.lifetime = lifetime;
    }

    public BrowserEncryptedFrame Protect(ReadOnlySpan<byte> plaintext)
    {
        lock (gate)
        {
            lifetime.ThrowIfCancellationRequested();
            var operation = encrypt ?? throw new InvalidOperationException("The browser response capability was consumed.");
            encrypt = null;
            var frame = operation(plaintext);
            try { lifetime.ThrowIfCancellationRequested(); return frame; }
            catch { frame.Dispose(); throw; }
        }
    }

    public void Dispose() { lock (gate) encrypt = null; }
}
