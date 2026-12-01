// Memory-only record-PIN cache: bounded entries, absolute TTL,
// page-locked buffers, zeroized on eviction, expiry, clear and
// dispose. Never persisted, logged, or synced; the owning
// controller clears it on session lock and at the user's request.
// All members are thread-safe; snapshots are caller-owned clones.
using System.Security.Cryptography;

namespace Vaultee.Core.Crypto;

public sealed class PinCache : IDisposable
{
    public const int MaxEntries = 32;

    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly LinkedList<CachedPin> _pins = new();
    private bool _disposed;

    private sealed class CachedPin
    {
        public string Scope { get; }
        public SecretBuffer Pin
        {
            get;
        }
        public DateTimeOffset Expires
        {
            get;
        }
        public CachedPin(string scope, SecretBuffer pin, DateTimeOffset expires)
        {
            Scope = scope;
            Pin = pin;
            Expires = expires;
        }
    }

    // clock is a test seam; production always uses UTC now.
    public PinCache(Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? DefaultClock;
    }

    private static DateTimeOffset DefaultClock()
    {
        return DateTimeOffset.UtcNow;
    }

    public TimeSpan TimeToLive { get; set; } = TimeSpan.FromMinutes(10);

    public int Count
    {
        get
        {
            lock (_gate)
            {
                ThrowIfDisposed();
                PruneLocked();
                return _pins.Count;
            }
        }
    }

    // Validates and caches a copy; duplicates keep the earlier
    // expiry; past the cap the least-recently-added entry is
    // evicted. A TTL at or below zero disables caching entirely
    // (every open prompts).
    public void Add(SecretBuffer pin, string scope = "")
    {
        ArgumentNullException.ThrowIfNull(pin);
        RecordPin.ValidatePin(pin.Span);
        lock (_gate)
        {
            ThrowIfDisposed();
            if (TimeToLive <= TimeSpan.Zero)
            {
                return;
            }
            PruneLocked();
            foreach (CachedPin existing in _pins)
            {
                if (existing.Scope == scope && CryptographicOperations.FixedTimeEquals(existing.Pin.Span, pin.Span))
                {
                    return;
                }
            }
            while (_pins.Count >= MaxEntries)
            {
                CachedPin last = _pins.Last!.Value;
                _pins.RemoveLast();
                last.Pin.Dispose();
            }
            _pins.AddFirst(new CachedPin(scope, pin.Clone(), _clock() + TimeToLive));
        }
    }

    // Live entries, most-recently-added first. Caller owns the
    // clones and must dispose them promptly.
    public IReadOnlyList<SecretBuffer> Snapshot(string scope = "")
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            PruneLocked();
            var live = new List<SecretBuffer>(_pins.Count);
            try
            {
                foreach (CachedPin entry in _pins)
                    if (entry.Scope == scope)
                        live.Add(entry.Pin.Clone());
                return live;
            }
            catch
            {
                foreach (var pin in live)
                    pin.Dispose();
                throw;
            }
        }
    }

    // Forgets everything. Safe to call after Dispose (no-op) so
    // session-lock teardown never throws.
    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            foreach (CachedPin entry in _pins)
            {
                entry.Pin.Dispose();
            }
            _pins.Clear();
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
            foreach (CachedPin entry in _pins)
            {
                entry.Pin.Dispose();
            }
            _pins.Clear();
        }
    }

    private void PruneLocked()
    {
        DateTimeOffset now = _clock();
        LinkedListNode<CachedPin>? node = _pins.First;
        while (node is not null)
        {
            LinkedListNode<CachedPin>? next = node.Next;
            if (node.Value.Expires <= now)
            {
                _pins.Remove(node);
                node.Value.Pin.Dispose();
            }
            node = next;
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
