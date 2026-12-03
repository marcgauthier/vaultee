namespace Vaultee.Services;

// Construct/dispose on the owner UI thread. A running UI action retains its
// operation lease until it actually returns, including non-cancelable provider I/O.
internal sealed class BrowserUiDispatcher : IDisposable
{
    private readonly Form owner;
    private readonly CancellationTokenSource closed = new();
    private readonly CancellationToken closedToken;
    private bool disposed;

    internal BrowserUiDispatcher(Form owner)
    {
        if (!owner.IsHandleCreated || owner.IsDisposed || owner.InvokeRequired)
            throw new InvalidOperationException("The browser UI dispatcher requires its live owner UI thread.");
        this.owner = owner;
        closedToken = closed.Token;
        owner.FormClosed += OwnerClosed;
        owner.Disposed += OwnerClosed;
    }

    private void OwnerClosed(object? sender, EventArgs e)
    {
        try { closed.Cancel(); }
        catch (AggregateException) { }
        catch (ObjectDisposedException) { }
    }

    internal async Task<T> InvokeAsync<T>(Func<CancellationToken, T> action, CancellationToken operation)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(operation, closedToken);
        var token = lifetime.Token;
        token.ThrowIfCancellationRequested();
        var result = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        int state = 0; // queued, running, canceled-before-start, finished
        using var canceled = token.Register(() =>
        {
            if (Interlocked.CompareExchange(ref state, 2, 0) == 0) result.TrySetCanceled(token);
        });
        try
        {
            if (Volatile.Read(ref state) == 0) owner.BeginInvoke(new Action(() =>
            {
                if (Interlocked.CompareExchange(ref state, 1, 0) != 0) return;
                T? value = default;
                bool owned = false;
                Exception? failure = null;
                try
                {
                    token.ThrowIfCancellationRequested();
                    using var scope = new BrowserDialogScope(token);
                    value = action(token);
                    owned = true;
                    token.ThrowIfCancellationRequested();
                }
                catch (Exception error) { failure = error; }
                finally
                {
                    if (failure is not null && owned && value is IDisposable resource)
                    {
                        try { resource.Dispose(); }
                        catch (Exception error) { failure = new AggregateException(failure, error); }
                    }
                    Volatile.Write(ref state, 3);
                }
                // Complete only after cleanup, so the awaiting caller cannot
                // release its process lease while a late result still exists.
                if (failure is OperationCanceledException && token.IsCancellationRequested) result.TrySetCanceled(token);
                else if (failure is not null) result.TrySetException(failure);
                else if (!result.TrySetResult(value!) && owned && value is IDisposable resource) resource.Dispose();
            }));
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException)
        {
            if (Interlocked.CompareExchange(ref state, 3, 0) == 0) result.TrySetException(error);
        }
        return await result.Task.ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (disposed) return;
        if (!owner.IsDisposed && owner.InvokeRequired) throw new InvalidOperationException("Dispose the browser UI dispatcher on its owner thread.");
        disposed = true;
        owner.FormClosed -= OwnerClosed;
        owner.Disposed -= OwnerClosed;
        try { closed.Cancel(); }
        finally { closed.Dispose(); }
    }
}
