namespace Vaultee.Services;

// Bounded sliding-window admission: at most N connections per peer and M
// globally per minute. Only authorized peers reach here (≤32 by the trust
// cap), so the map stays bounded; empty queues are pruned on use.
internal sealed class BrowserRateLimiter(int perPeerPerMinute, int globalPerMinute, TimeProvider? clock = null)
{
    // Interactive secret commands (generate/save/update): 3/minute/peer.
    // Reserved for the reviewed dispatcher; the product routes none yet.
    internal static BrowserRateLimiter SecretCommands(TimeProvider? clock = null) => new(3, 10, clock);

    private readonly object gate = new();
    private readonly TimeProvider clock = clock ?? TimeProvider.System;
    private readonly Dictionary<string, Queue<long>> peers = new(StringComparer.Ordinal);
    private readonly Queue<long> global = new();

    internal bool TryAdmit(string peerKey)
    {
        lock (gate)
        {
            long now = clock.GetTimestamp();
            long window = clock.TimestampFrequency * 60;
            while (global.Count > 0 && now - global.Peek() >= window) global.Dequeue();
            if (!peers.TryGetValue(peerKey, out var queue))
            {
                queue = new Queue<long>();
                peers[peerKey] = queue;
            }
            while (queue.Count > 0 && now - queue.Peek() >= window) queue.Dequeue();
            if (queue.Count >= perPeerPerMinute || global.Count >= globalPerMinute) return false;
            queue.Enqueue(now);
            global.Enqueue(now);
            return true;
        }
    }
}
