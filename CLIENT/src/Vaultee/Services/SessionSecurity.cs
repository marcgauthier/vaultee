using System.Runtime.InteropServices;
using Microsoft.Win32;
namespace Vaultee.Services;

// Session invalidation is independent of the UI message queue. Owner threads
// dispose live buffers cooperatively; never free a buffer underneath crypto.
internal static class SessionSecurity
{
    private static readonly object Gate = new();
    private static bool _locked;
    private static long _generation;
    private static CancellationTokenSource _lifetime = new();
    private static CancellationTokenSource? _unlockAttempt;
    private static Func<bool>? _cardGuard;
    private static Func<bool>? _unlockCardGuard;
    private static SynchronizationContext? _ui;
    public static event EventHandler? Locked;
    // Only synchronous, thread-safe cleanup may subscribe. The session gate is held.
    internal static event Action? ClearingSecrets;
    internal static event EventHandler? Unlocked;
    public static void Initialize()
    {
        _ui = SynchronizationContext.Current;
        SystemEvents.SessionSwitch += OnSwitch;
        SystemEvents.SessionEnding += (_, _) => Lock();
        SystemEvents.PowerModeChanged += (_, e) => { if (e.Mode == PowerModes.Suspend) Lock(); };
        if (!DesktopAvailable())
            Lock();
    }
    private static void OnSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff
            or SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.RemoteDisconnect)
            Lock();
    }
    public static Vaultee.Core.Crypto.SecretActionContext BeginOperation(Action<Action>? authorizePublication = null) =>
        BeginOperation(out _, authorizePublication);

    internal static Vaultee.Core.Crypto.SecretActionContext BeginOperation(out CancellationToken session, Action<Action>? authorizePublication = null)
    {
        var token = OperationToken;
        session = token;
        return new(token, publication =>
        {
            lock (Gate)
            {
                RequireUnlocked();
                token.ThrowIfCancellationRequested();
                if (authorizePublication is null)
                    publication();
                else
                    authorizePublication(publication);
            }
        });
    }

    internal static bool TryRunWhileCurrent(CancellationToken session, Action action)
    {
        lock (Gate)
        {
            if (_locked || session != _lifetime.Token || _cardGuard?.Invoke() == false)
                return false;
            action();
            return true;
        }
    }
    public static CancellationToken OperationToken
    {
        get
        {
            lock (Gate)
            {
                RequireUnlocked();
                return _lifetime.Token;
            }
        }
    }
    internal static bool IsLocked { get { lock (Gate) return _locked; } }

    public static void RequireUnlocked()
    {
        lock (Gate)
        {
            if (_locked)
                throw new InvalidOperationException("Application locked. Choose Unlock before opening secrets.");
            if (_cardGuard?.Invoke() == false)
                throw new SmartCardMonitoringException();
        }
    }

    internal static void RequireCardMonitoring(SmartCardMonitor monitor, CancellationToken? unlockAttempt = null, bool requireUsb = false)
    {
        lock (Gate)
        {
            if (unlockAttempt is { } attempt)
            {
                attempt.ThrowIfCancellationRequested();
                if (_unlockAttempt?.Token != attempt)
                    throw new InvalidOperationException("Unlock attempt is no longer current.");
            }
            else
            {
                RequireUnlocked();
            }

            var snapshot = monitor.Status;
            if (!snapshot.Healthy || !snapshot.CardPresent || (requireUsb && snapshot.SoleUsbReader is null))
                throw new SmartCardMonitoringException();

            bool StillMonitored()
            {
                var current = monitor.Status;
                return current.Healthy && current.CardPresent && current.Generation == snapshot.Generation;
            }

            if (unlockAttempt.HasValue)
                _unlockCardGuard = _unlockCardGuard is null || requireUsb ? StillMonitored : _unlockCardGuard;
            else
                _cardGuard = _cardGuard is null || requireUsb ? StillMonitored : _cardGuard;
        }
    }

    internal static void SmartCardMonitoringInterrupted(bool hadCard) => LockCore(cardEvent: true, hadCard: hadCard);

    public static void Lock() => LockCore(cardEvent: false, hadCard: false);

    private static void LockCore(bool cardEvent, bool hadCard)
    {
        lock (Gate)
        {
            bool lockSession = !cardEvent || hadCard || _cardGuard is not null;
            if (lockSession || _unlockCardGuard is not null)
            {
                _generation++;
                try { _unlockAttempt?.Cancel(); }
                catch (AggregateException) { } // A dialog callback cannot prevent session invalidation.
            }
            if (!lockSession || _locked)
                return;
            _locked = true;
            _cardGuard = null;
            try { ClearingSecrets?.Invoke(); }
            finally
            {
                try { _lifetime.Cancel(); }
                finally { _ui?.Post(_ => Locked?.Invoke(null, EventArgs.Empty), null); }
            }
        }
    }
    public static void Unlock(Action verifyCertificates) => Unlock(_ => verifyCertificates());

    internal static bool TryRunDuringUnlock(CancellationToken attempt, Action action)
    {
        lock (Gate)
        {
            if (_unlockAttempt?.Token != attempt || attempt.IsCancellationRequested)
                return false;
            action();
            return true;
        }
    }

    public static void Unlock(Action<CancellationToken> verifyCertificates)
    {
        long generation;
        bool completed = false;
        using var attempt = new CancellationTokenSource();
        lock (Gate)
        {
            if (_unlockAttempt is not null)
                throw new InvalidOperationException("An unlock is already in progress.");
            generation = _generation;
            _unlockAttempt = attempt;
        }
        try
        {
            if (!DesktopAvailable())
                throw new InvalidOperationException("Windows session is locked or unavailable.");
            verifyCertificates(attempt.Token);
            lock (Gate)
            {
                if (generation != _generation || !DesktopAvailable())
                    throw new InvalidOperationException("Session changed during unlock. Try again.");
                if (_unlockCardGuard?.Invoke() == false)
                    throw new SmartCardMonitoringException();
                if (_locked)
                {
                    _lifetime.Dispose();
                    _lifetime = new();
                    _locked = false;
                }
                _cardGuard ??= _unlockCardGuard;
                completed = true;
            }
        }
        finally
        {
            lock (Gate)
            {
                try
                {
                    if (!completed)
                        attempt.Cancel();
                }
                finally
                {
                    _unlockAttempt = null;
                    _unlockCardGuard = null;
                }
            }
        }
        Unlocked?.Invoke(null, EventArgs.Empty);
    }
    private static bool DesktopAvailable()
    {
        IntPtr desktop = OpenInputDesktop(0, false, 0x0100);
        if (desktop == IntPtr.Zero)
            return false;
        try
        {
            return SwitchDesktop(desktop);
        }
        finally { CloseDesktop(desktop); }
    }
    [DllImport("user32.dll")] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")] private static extern bool SwitchDesktop(IntPtr desktop);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
}
