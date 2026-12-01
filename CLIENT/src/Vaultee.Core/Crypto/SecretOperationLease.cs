// Process-wide exclusive secret-operation lease: at most one active
// password-record operation (view/copy/edit/generate/renew/recover).
// Acquire before opening or sealing a selected record; release only
// after cleanup. The lease serializes secret work; it is not a proof
// that only one password value ever exists in the process.
namespace Vaultee.Core.Crypto;

public sealed class SecretOperationLease
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _active;

    // The application-wide lease. Tests may use isolated instances.
    public static SecretOperationLease Process { get; } = new();

    // Currently held leases; never exceeds 1.
    public int ActiveCount => Volatile.Read(ref _active);

    // Blocks until the lease is free or cancellation fires. Not
    // reentrant: a holder must not acquire again on any thread.
    public Lease Acquire(CancellationToken ct = default)
    {
        SecretActionContext.Check();
        _gate.Wait(ct);
        Interlocked.Increment(ref _active);
        return new Lease(this);
    }

    public async Task<Lease> AcquireAsync(CancellationToken ct = default)
    {
        SecretActionContext.Check();
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        Interlocked.Increment(ref _active);
        return new Lease(this);
    }

    // Non-blocking attempt for UI paths that must not wait.
    public bool TryAcquire(out Lease? lease)
    {
        if (_gate.Wait(0))
        {
            Interlocked.Increment(ref _active);
            lease = new Lease(this);
            return true;
        }
        lease = null;
        return false;
    }

    private void Release()
    {
        Interlocked.Decrement(ref _active);
        _gate.Release();
    }

    public sealed class Lease : IDisposable
    {
        private SecretOperationLease? _owner;

        internal Lease(SecretOperationLease owner)
        {
            _owner = owner;
        }

        public void Dispose()
        {
            SecretOperationLease? owner = Interlocked.Exchange(ref _owner, null);
            owner?.Release();
        }
    }
}
