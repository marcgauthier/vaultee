using Vaultee.BrowserProtocol;

namespace Vaultee.Services;

// A single-slot, single-use ciphertext handoff for the future reviewed fill
// dispatcher. Preparation/encryption happens before admission. The caller owns
// the stream, must use cancelable I/O, and must close the channel on any failure.
// No browser credential command currently uses this handoff.
internal sealed class BrowserSecretDelivery : IDisposable
{
    private readonly object gate = new();
    private readonly CancellationToken session;
    private readonly CancellationToken connection;
    private readonly CancellationToken authorization;
    private readonly CancellationTokenSource lifetime;
    private readonly CancellationToken token;
    private readonly CancellationTokenRegistration cancellation;
    private readonly TimeProvider clock;
    private readonly TaskCompletionSource<bool> ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private BrowserEncryptedFrame? pending;
    private bool admitted;
    private bool closed;
    private int writerStarted;
    private int disposed;

    internal BrowserSecretDelivery(CancellationToken session, CancellationToken connection, TimeProvider? clock = null,
        CancellationToken authorization = default)
    {
        if (!session.CanBeCanceled) throw new ArgumentException("A guarded desktop session is required.", nameof(session));
        if (!connection.CanBeCanceled) throw new ArgumentException("A cancelable browser connection is required.", nameof(connection));
        session.ThrowIfCancellationRequested();
        connection.ThrowIfCancellationRequested();
        this.session = session;
        this.connection = connection;
        this.authorization = authorization;
        this.clock = clock ?? TimeProvider.System;
        lifetime = CancellationTokenSource.CreateLinkedTokenSource(session, connection, authorization);
        token = lifetime.Token;
        cancellation = token.Register(ClosePending);
    }

    // Takes ownership even on rejection or exception. The predicate must check
    // current peer/policy, vault/record seal and operation context using local,
    // bounded work. It must not acquire storage/trust-store/UI locks or wait on
    // browser I/O. Acquire any verified snapshot scope before calling this method
    // to retain the existing storage-then-session publication lock order.
    internal bool TryAdmit(BrowserEncryptedFrame frame, Action revalidate)
    {
        ArgumentNullException.ThrowIfNull(frame);
        bool transferred = false;
        try
        {
            ArgumentNullException.ThrowIfNull(revalidate);
            if (!frame.IsApplicationFrame) throw new InvalidDataException("An encrypted application frame is required.");
            bool current = SessionSecurity.TryRunWhileCurrent(session, () =>
            {
                lock (gate) { if (closed || admitted || Invalidated) return; }
                revalidate();
                lock (gate)
                {
                    if (closed || admitted || Invalidated) return;
                    // Linearization point: lock/publication cannot win the
                    // desktop session gate between validation and admission.
                    pending = frame;
                    admitted = transferred = true;
                    ready.TrySetResult(true);
                }
            });
            if (!current || Invalidated) Abort();
            return current && transferred;
        }
        catch
        {
            Abort();
            throw;
        }
        finally { if (!transferred) frame.Dispose(); }
    }

    // Run outside the session gate. At most one writer ever claims the frame.
    // OS-buffered bytes cannot be recalled after a completed/partial write.
    internal async Task WriteOnceAsync(Stream output)
    {
        if (Interlocked.CompareExchange(ref writerStarted, 1, 0) != 0)
            throw new InvalidOperationException("The browser delivery writer already ran.");
        BrowserEncryptedFrame? frame = null;
        try
        {
            ArgumentNullException.ThrowIfNull(output);
            await ready.Task.WaitAsync(token).ConfigureAwait(false);
            lock (gate)
            {
                session.ThrowIfCancellationRequested();
                connection.ThrowIfCancellationRequested();
                authorization.ThrowIfCancellationRequested();
                token.ThrowIfCancellationRequested();
                if (closed || pending is null) throw new OperationCanceledException("Browser delivery ended.");
                frame = pending;
                pending = null;
            }
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10), clock);
            using var write = CancellationTokenSource.CreateLinkedTokenSource(token, timeout.Token);
            await frame.WriteOnceAsync(output, write.Token).ConfigureAwait(false);
        }
        finally
        {
            frame?.Dispose();
            ClosePending();
        }
    }

    private void ClosePending()
    {
        BrowserEncryptedFrame? owned;
        lock (gate)
        {
            closed = true;
            owned = pending;
            pending = null;
            ready.TrySetCanceled(token);
        }
        owned?.Dispose();
    }

    private bool Invalidated => token.IsCancellationRequested || session.IsCancellationRequested || connection.IsCancellationRequested || authorization.IsCancellationRequested;

    private void Abort()
    {
        try { lifetime.Cancel(); }
        catch (ObjectDisposedException) { }
        finally { ClosePending(); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        try { lifetime.Cancel(); }
        finally
        {
            cancellation.Dispose();
            ClosePending();
            lifetime.Dispose();
        }
    }
}
