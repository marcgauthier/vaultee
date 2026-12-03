namespace Vaultee.Services;

// UI-flow-local lifetime. Existing secure PIN controls remain authoritative;
// browser work adds cancellation without replacing or bypassing those controls.
internal sealed class BrowserDialogScope : IDisposable
{
    private static readonly AsyncLocal<CancellationToken?> current = new();
    private readonly CancellationToken? previous;
    internal BrowserDialogScope(CancellationToken token)
    {
        if (!token.CanBeCanceled) throw new ArgumentException("A cancelable browser operation is required.", nameof(token));
        token.ThrowIfCancellationRequested();
        previous = current.Value;
        current.Value = token;
    }
    internal static CancellationToken GetLifetime()
    {
        var session = SessionSecurity.OperationToken;
        return current.Value ?? session;
    }
    public void Dispose() => current.Value = previous;
}
