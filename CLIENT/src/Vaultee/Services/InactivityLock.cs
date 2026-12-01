using Vaultee.Core.Storage;

namespace Vaultee.Services;

// Background deadline checks continue while the UI is blocked by a provider.
// Only input routed through this application's message loop refreshes the deadline.
internal sealed class InactivityLock : IMessageFilter, IDisposable
{
    private readonly object gate = new();
    private readonly Func<int> minutes;
    private readonly Func<long> clock;
    private readonly System.Threading.Timer? timer;
    private long lastActivity;
    private bool disposed;
    private bool fired;
    internal InactivityLock(Func<int> minutes, Func<long>? clock = null, bool startTimer = true)
    {
        this.minutes = minutes;
        this.clock = clock ?? (() => Environment.TickCount64);
        lastActivity = this.clock();
        SessionSecurity.Unlocked += Reset;
        if (startTimer) timer = new(_ => Poll(), null, 500, 500);
    }
    private void Reset(object? sender, EventArgs e)
    {
        lock (gate) if (!disposed) { lastActivity = clock(); fired = false; }
    }
    internal void Poll()
    {
        lock (gate)
        {
            if (disposed || fired) return;
            try
            {
                if (clock() - lastActivity >= Math.Clamp(minutes(), 1, 120) * 60000L)
                { fired = true; SessionSecurity.Lock(); }
            }
            catch { fired = true; SessionSecurity.Lock(); }
        }
    }
    internal void Activity()
    {
        lock (gate)
        {
            if (disposed) return;
            Poll(); // Expired sessions cannot be revived by a late input message.
            try { SessionSecurity.RequireUnlocked(); }
            catch (InvalidOperationException) { return; }
            lastActivity = clock();
        }
    }
    public bool PreFilterMessage(ref Message message)
    {
        if (message.Msg is 0x100 or 0x104 or 0x200 or 0x201 or 0x204 or 0x207 or 0x20A or 0x20B or 0x20E or 0x246)
            Activity();
        return false;
    }
    public void Dispose()
    {
        lock (gate) disposed = true;
        timer?.Dispose();
        SessionSecurity.Unlocked -= Reset;
    }
}
