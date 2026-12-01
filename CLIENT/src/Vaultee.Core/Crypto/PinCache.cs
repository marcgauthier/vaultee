using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Vaultee.Core.Crypto;

public sealed class PinCache : IDisposable
{
    public const int MaxEntries = 32;
    private const int ProtectedBlockSize = 16;

    private readonly object _gate = new();
    private readonly TimeProvider _clock;
    private readonly ITimer _expiry;
    private readonly Func<SecretBuffer, bool> _protect, _unprotect;
    private readonly LinkedList<CachedPin> _pins = new();
    private TimeSpan _timeToLive = TimeSpan.FromMinutes(10);
    private bool _disposed;

    private sealed record CachedPin(string Scope, SecretBuffer ProtectedPin, long AddedAt);

    public PinCache() : this(TimeProvider.System, Protect, Unprotect) { }

    internal PinCache(TimeProvider clock, Func<SecretBuffer, bool> protect, Func<SecretBuffer, bool> unprotect)
    {
        _clock = clock;
        _protect = protect;
        _unprotect = unprotect;
        _expiry = clock.CreateTimer(_ => Expire(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public TimeSpan TimeToLive
    {
        get { lock (_gate) return _timeToLive; }
        set
        {
            lock (_gate)
            {
                ThrowIfDisposed();
                if (_timeToLive == value)
                    return;
                ClearLocked();
                _timeToLive = value;
                ScheduleLocked();
            }
        }
    }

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

    // Cache only a protected copy. A duplicate retains its original deadline.
    public void Add(SecretBuffer pin, string scope = "")
    {
        ArgumentNullException.ThrowIfNull(pin);
        RecordPin.ValidatePin(pin.Span);
        lock (_gate)
        {
            ThrowIfDisposed();
            if (_timeToLive <= TimeSpan.Zero)
                return;
            PruneLocked();
            if (ContainsLocked(pin, scope))
                return;

            SecretBuffer? block = null;
            try
            {
                block = new SecretBuffer(ProtectedBlockSize);
                pin.Span.CopyTo(block.Span);
                if (!_protect(block))
                    return;

                if (_pins.Count == MaxEntries)
                    RemoveLocked(_pins.Last!);
                _pins.AddFirst(new CachedPin(scope, block, _clock.GetTimestamp()));
                block = null; // Ownership transferred after successful protection.
                ScheduleLocked();
            }
            catch (CryptographicException)
            {
                // Caching is optional. A failed allocation or protection retains no plaintext.
            }
            finally
            {
                block?.Dispose();
            }
        }
    }

    private bool ContainsLocked(SecretBuffer pin, string scope)
    {
        for (var node = _pins.First; node is not null;)
        {
            var next = node.Next;
            if (node.Value.Scope == scope)
            {
                using var existing = ReadLocked(node);
                if (existing is not null && CryptographicOperations.FixedTimeEquals(existing.Span, pin.Span))
                    return true;
            }
            node = next;
        }
        return false;
    }

    // Returns only caller-owned, page-locked plaintext copies, newest first.
    public IReadOnlyList<SecretBuffer> Snapshot(string scope = "")
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            PruneLocked();
            var live = new List<SecretBuffer>(_pins.Count);
            try
            {
                for (var node = _pins.First; node is not null;)
                {
                    var next = node.Next;
                    if (node.Value.Scope == scope && ReadLocked(node) is { } plain)
                        live.Add(plain);
                    node = next;
                }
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

    private SecretBuffer? ReadLocked(LinkedListNode<CachedPin> node)
    {
        SecretBuffer? copy = null;
        try
        {
            copy = node.Value.ProtectedPin.Clone();
            if (_unprotect(copy))
            {
                copy.Resize(RecordPin.Length);
                RecordPin.ValidatePin(copy.Span);
                var result = copy;
                copy = null;
                return result;
            }
        }
        catch (CryptographicException)
        {
            // A cache miss uses the normal PIN verification path.
        }
        catch (VaultFormatException)
        {
            // Reject malformed plaintext and remove the cache entry.
        }
        finally
        {
            copy?.Dispose();
        }
        RemoveLocked(node);
        return null;
    }

    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            ClearLocked();
            ScheduleLocked();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            _expiry.Dispose();
            ClearLocked();
        }
    }

    private void Expire()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            PruneLocked();
            ScheduleLocked();
        }
    }

    // The oldest entry always expires first because duration changes clear the cache.
    private void PruneLocked()
    {
        long now = _clock.GetTimestamp();
        while (_pins.Last is { } oldest && _clock.GetElapsedTime(oldest.Value.AddedAt, now) >= _timeToLive)
            RemoveLocked(oldest);
    }

    private void ScheduleLocked()
    {
        var due = _pins.Last is { } oldest
            ? _timeToLive - _clock.GetElapsedTime(oldest.Value.AddedAt)
            : Timeout.InfiniteTimeSpan;
        if (_pins.Count != 0 && due < TimeSpan.Zero)
            due = TimeSpan.Zero;
        // System timers have a finite maximum interval. Long intervals can rearm early.
        _expiry.Change(due > TimeSpan.FromDays(1) ? TimeSpan.FromDays(1) : due, Timeout.InfiniteTimeSpan);
    }

    private void ClearLocked()
    {
        while (_pins.Last is { } node)
            RemoveLocked(node);
    }

    private void RemoveLocked(LinkedListNode<CachedPin> node)
    {
        _pins.Remove(node);
        node.Value.ProtectedPin.Dispose();
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    private const uint SameProcess = 0;
    private static unsafe bool Protect(SecretBuffer buffer)
    {
        fixed (byte* data = buffer.Span)
            return OperatingSystem.IsWindows() && CryptProtectMemory(data, ProtectedBlockSize, SameProcess);
    }

    private static unsafe bool Unprotect(SecretBuffer buffer)
    {
        fixed (byte* data = buffer.Span)
            return OperatingSystem.IsWindows() && CryptUnprotectMemory(data, ProtectedBlockSize, SameProcess);
    }

    [DllImport("crypt32.dll")]
    private static extern unsafe bool CryptProtectMemory(byte* data, uint size, uint flags);

    [DllImport("crypt32.dll")]
    private static extern unsafe bool CryptUnprotectMemory(byte* data, uint size, uint flags);
}
