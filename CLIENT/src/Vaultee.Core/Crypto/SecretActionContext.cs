namespace Vaultee.Core.Crypto;

// Captured cancellation follows async work, so unlocking cannot make an
// operation from an earlier locked session publish its late result.
public sealed class SecretActionContext : IDisposable
{
    private static readonly AsyncLocal<CancellationToken?> Current = new();
    private readonly CancellationToken? _previous;
    public SecretActionContext(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        _previous = Current.Value;
        Current.Value = token;
    }
    public static void Check() => Current.Value?.ThrowIfCancellationRequested();
    public void Dispose() => Current.Value = _previous;
}
