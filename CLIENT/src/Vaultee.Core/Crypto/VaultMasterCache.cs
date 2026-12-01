// Memory-only vault-master holder: at most one 128-bit master in a
// page-locked buffer, dropped on session lock, user request and
// dispose. Never persisted, logged, or synced here; the DPAPI blob on
// disk is managed by VaultMasterStore. All members are thread-safe;
// clones are caller-owned.
namespace Vaultee.Core.Crypto;

public sealed class VaultMasterCache : IDisposable
{
    private readonly object _gate = new();
    private SecretBuffer? _master;
    private bool _disposed;

    public bool HasMaster
    {
        get
        {
            lock (_gate)
            {
                ThrowIfDisposed();
                return _master is not null;
            }
        }
    }

    // Replaces any loaded master with a copy. Rejects wrong sizes so
    // a truncated entry can never silently unbind a seal.
    public void Set(ReadOnlySpan<byte> master)
    {
        if (master.Length != VaultMnemonic.EntropyBytes)
        {
            throw new ArgumentException("Vault master must be 16 bytes.", nameof(master));
        }
        lock (_gate)
        {
            ThrowIfDisposed();
            _master?.Dispose();
            _master = SecretBuffer.Copy(master);
        }
    }

    // Caller-owned clone, null when empty. Dispose it promptly.
    public SecretBuffer? CloneMaster()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return _master?.Clone();
        }
    }

    // Forgets the loaded master. Safe to call after Dispose (no-op)
    // so session-lock teardown never throws.
    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _master?.Dispose();
            _master = null;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _master?.Dispose();
            _master = null;
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
