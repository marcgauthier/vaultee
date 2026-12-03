namespace Vaultee.Core.Crypto;

// Captured cancellation follows async work, so unlocking cannot make an
// operation from an earlier locked session publish its late result.
public sealed class SecretActionContext : IDisposable
{
    private static readonly AsyncLocal<SecretActionContext?> Current = new();
    private readonly SecretActionContext? _previous;
    private readonly CancellationToken token;
    private readonly Action<Action>? publish;
    public SecretActionContext(CancellationToken token, Action<Action>? publish = null)
    {
        token.ThrowIfCancellationRequested();
        _previous = Current.Value;
        this.token = token;
        this.publish = publish;
        Current.Value = this;
    }
    public static void Check() => Current.Value?.token.ThrowIfCancellationRequested();
    internal static CancellationToken RequireGuardedSession()
    {
        var context = Current.Value;
        if (context?.publish is null || !context.token.CanBeCanceled)
            throw new InvalidOperationException("An active session publication guard is required.");
        context.token.ThrowIfCancellationRequested();
        return context.token;
    }

    internal static void Commit(Action publication)
    {
        Check();
        if (Current.Value?.publish is { } guarded)
            guarded(publication);
        else
            publication();
    }
    public void Dispose() => Current.Value = _previous;
}
