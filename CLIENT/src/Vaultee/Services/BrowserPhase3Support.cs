using Vaultee.Core.Crypto;

namespace Vaultee.Services;

// Binds one staged password candidate to its exact approval context. No
// on-disk copy, no browser storage, no clipboard.
internal sealed record BrowserStagingBinding(string VaultId, string Origin, int TabId, string DocumentId,
    string? RecordId, ulong RecordVersion, string? Seal, CancellationToken Session, CancellationToken Authorization);

// Single-slot generated/update password candidate: 120 seconds, bound to
// vault/origin/tab/document and the live session/authorization. Cleared on
// expiry, take, lock, session/peer loss, or dispose. No queue: a second
// stage while occupied fails closed (the global secret lease serializes
// producers, so occupancy is always unexpected).
internal sealed class BrowserPasswordStaging(TimeProvider? clock = null) : IDisposable
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(120);
    private readonly object gate = new();
    private readonly TimeProvider clock = clock ?? TimeProvider.System;
    private SecretBuffer? candidate;
    private BrowserStagingBinding? binding;
    private long stagedAt;
    private bool disposed;

    internal bool TryStage(SecretBuffer password, BrowserStagingBinding proposed)
    {
        ArgumentNullException.ThrowIfNull(password);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            proposed.Session.ThrowIfCancellationRequested();
            proposed.Authorization.ThrowIfCancellationRequested();
            if (candidate is not null) return false;
            candidate = SecretBuffer.Copy(password.Span);
            try
            {
                binding = proposed;
                stagedAt = clock.GetTimestamp();
                return true;
            }
            catch
            {
                candidate.Dispose();
                candidate = null;
                binding = null;
                throw;
            }
        }
    }

    internal bool TryTake(BrowserStagingBinding expected, out SecretBuffer password)
    {
        lock (gate)
        {
            password = null!;
            ObjectDisposedException.ThrowIf(disposed, this);
            if (candidate is null || binding is null) return false;
            bool match = binding.VaultId == expected.VaultId && binding.Origin == expected.Origin &&
                binding.TabId == expected.TabId && binding.DocumentId == expected.DocumentId &&
                binding.RecordId == expected.RecordId && binding.RecordVersion == expected.RecordVersion &&
                binding.Seal == expected.Seal && binding.Session == expected.Session &&
                binding.Authorization == expected.Authorization;
            bool fresh = clock.GetElapsedTime(stagedAt) < Lifetime;
            var owned = candidate;
            candidate = null;
            binding = null;
            if (!match || !fresh)
            {
                owned.Dispose();
                return false;
            }
            try
            {
                expected.Session.ThrowIfCancellationRequested();
                expected.Authorization.ThrowIfCancellationRequested();
                password = owned;
                return true;
            }
            catch
            {
                owned.Dispose();
                throw;
            }
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            candidate?.Dispose();
            candidate = null;
            binding = null;
        }
    }
}

// Bounded same-live-session idempotence for update writes: a retried request
// ID is recognized without a duplicate write. The owner clears it when the
// session ends; a reconnect always requires metadata requery and user review.
internal sealed class BrowserCompletedUpdates
{
    private const int MaxEntries = 64;
    private readonly object gate = new();
    private readonly HashSet<string> completed = new(StringComparer.Ordinal);

    internal bool Contains(string requestIdHex)
    {
        lock (gate) return completed.Contains(requestIdHex);
    }

    // True when this call completes the ID; false when it was already done.
    internal bool TryComplete(string requestIdHex)
    {
        lock (gate)
        {
            if (completed.Contains(requestIdHex)) return false;
            if (completed.Count >= MaxEntries) completed.Clear();
            completed.Add(requestIdHex);
            return true;
        }
    }

    internal void Clear()
    {
        lock (gate) completed.Clear();
    }
}
