namespace Vaultee.Services;

// Absolute session cap from the MaxSessionSeconds administrative policy.
// Unlike InactivityLock, activity never extends the deadline: the vault locks
// maxSeconds after unlock no matter what. A null limit disables the deadline.
internal sealed class SessionDeadline : IDisposable
{
    private readonly object gate = new();
    private readonly Func<int?> maxSeconds;
    private readonly Func<long> clock;
    private readonly System.Threading.Timer? timer;
    private long unlockTick;
    private bool disposed;
    private bool fired;

    internal SessionDeadline(Func<int?> maxSeconds, Func<long>? clock = null, bool startTimer = true)
    {
        this.maxSeconds = maxSeconds;
        this.clock = clock ?? (() => Environment.TickCount64);
        unlockTick = this.clock();
        SessionSecurity.Unlocked += Reset;
        if (startTimer) timer = new(_ => Poll(), null, 500, 500);
    }

    private void Reset(object? sender, EventArgs e)
    {
        lock (gate) if (!disposed) { unlockTick = clock(); fired = false; }
    }

    internal void Poll()
    {
        lock (gate)
        {
            if (disposed || fired) return;
            int? limit;
            try { limit = maxSeconds(); }
            catch { limit = null; }
            if (limit is null or <= 0)
                return;
            try
            {
                if (clock() - unlockTick >= (long)limit * 1000L)
                { fired = true; SessionSecurity.Lock(); }
            }
            catch { fired = true; SessionSecurity.Lock(); }
        }
    }

    public void Dispose()
    {
        lock (gate) disposed = true;
        timer?.Dispose();
        SessionSecurity.Unlocked -= Reset;
    }
}
