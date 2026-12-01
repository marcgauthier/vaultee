using System.Runtime.InteropServices;

namespace Vaultee.Services;

internal sealed class SmartCardReaderState
{
    public string ReaderName { get; set; } = "";
    public uint CurrentState { get; set; }
    public uint EventState { get; set; }
}

internal interface ISmartCardBackend : IDisposable
{
    uint EstablishContext(out IntPtr context);
    void ReleaseContext(IntPtr context);
    void Cancel(IntPtr context);
    uint ListReaders(IntPtr context, out string[] readers);
    uint GetStatusChange(IntPtr context, uint timeoutMs, SmartCardReaderState[] states);
}

// Pure presence transition tracker: returns true whenever any previously
// present smart card is removed, its reader disappears, or the smart-card
// service stops while a card was present.
internal sealed class SmartCardPresenceTracker
{
    private readonly Dictionary<string, bool> presentByReader = new(StringComparer.OrdinalIgnoreCase);

    internal bool HasAnyPresentCard => presentByReader.Values.Any(v => v);

    internal bool Update(IReadOnlyDictionary<string, bool> currentPresence)
    {
        bool removed = false;
        foreach (var kv in presentByReader)
        {
            if (kv.Value && (!currentPresence.TryGetValue(kv.Key, out bool nowPresent) || !nowPresent))
            {
                removed = true;
                break;
            }
        }
        presentByReader.Clear();
        foreach (var kv in currentPresence)
        {
            presentByReader[kv.Key] = kv.Value;
        }
        return removed;
    }

    internal bool HandleServiceUnavailable()
    {
        bool hadCard = HasAnyPresentCard;
        presentByReader.Clear();
        return hadCard;
    }
}

// Monitors Windows PC/SC smart-card readers on a background thread and invokes
// the lock callback immediately when a present smart card is removed or its
// reader is disconnected.
internal sealed class SmartCardMonitor : IDisposable
{
    internal const uint SCardSuccess = 0x00000000u;
    internal const uint SCardECancelled = 0x80100002u;
    internal const uint SCardETimeout = 0x8010000Au;
    internal const uint SCardENoService = 0x8010001Du;
    internal const uint SCardEServiceStopped = 0x8010001Eu;
    internal const uint SCardENoReadersAvailable = 0x8010002Eu;

    internal const uint SCardStateUnaware = 0x00000000u;
    internal const uint SCardStateChanged = 0x00000002u;
    internal const uint SCardStateUnknown = 0x00000004u;
    internal const uint SCardStateUnavailable = 0x00000008u;
    internal const uint SCardStateEmpty = 0x00000010u;
    internal const uint SCardStatePresent = 0x00000020u;

    internal const string PnPNotificationReader = @"\\?PnP?\Notification";

    private readonly Action onCardRemoved;
    private readonly ISmartCardBackend backend;
    private readonly int pollTimeoutMs;
    private readonly int retryDelayMs;
    private readonly SmartCardPresenceTracker tracker = new();
    private readonly ManualResetEventSlim stopEvent = new(false);
    private readonly object contextGate = new();
    private readonly Thread worker;

    private IntPtr activeContext = IntPtr.Zero;
    private volatile bool disposed;

    public SmartCardMonitor(Action onCardRemoved)
        : this(onCardRemoved, new WinSCardBackend(), pollTimeoutMs: 5000, retryDelayMs: 2000)
    {
    }

    internal SmartCardMonitor(Action onCardRemoved, ISmartCardBackend backend, int pollTimeoutMs = 5000, int retryDelayMs = 2000)
    {
        this.onCardRemoved = onCardRemoved ?? throw new ArgumentNullException(nameof(onCardRemoved));
        this.backend = backend ?? throw new ArgumentNullException(nameof(backend));
        this.pollTimeoutMs = Math.Max(50, pollTimeoutMs);
        this.retryDelayMs = Math.Max(20, retryDelayMs);
        worker = new Thread(MonitorLoop)
        {
            IsBackground = true,
            Name = "Vaultee.SmartCardMonitor"
        };
        worker.Start();
    }

    private void MonitorLoop()
    {
        try
        {
            while (!disposed)
            {
                IntPtr ctx = EnsureContext();
                if (ctx == IntPtr.Zero)
                {
                    if (tracker.HandleServiceUnavailable())
                        SafeNotifyRemoved();
                    stopEvent.Wait(retryDelayMs);
                    continue;
                }

                uint listRc = backend.ListReaders(ctx, out string[] readers);
                if (disposed)
                    break;

                if (listRc == SCardENoReadersAvailable)
                {
                    if (tracker.Update(new Dictionary<string, bool>()))
                        SafeNotifyRemoved();
                    WaitForReaderArrival(ctx);
                    continue;
                }

                if (listRc != SCardSuccess)
                {
                    ReleaseActiveContext();
                    if (tracker.HandleServiceUnavailable())
                        SafeNotifyRemoved();
                    stopEvent.Wait(retryDelayMs);
                    continue;
                }

                WatchReaders(ctx, readers);
            }
        }
        catch
        {
            // Fail closed if the monitor dies unexpectedly while a card was present.
            if (!disposed && tracker.HandleServiceUnavailable())
                SafeNotifyRemoved();
        }
        finally
        {
            ReleaseActiveContext();
        }
    }

    private IntPtr EnsureContext()
    {
        lock (contextGate)
        {
            if (disposed)
                return IntPtr.Zero;
            if (activeContext != IntPtr.Zero)
                return activeContext;
        }

        uint rc = backend.EstablishContext(out IntPtr ctx);
        if (rc != SCardSuccess || ctx == IntPtr.Zero)
            return IntPtr.Zero;

        lock (contextGate)
        {
            if (disposed)
            {
                backend.ReleaseContext(ctx);
                return IntPtr.Zero;
            }
            activeContext = ctx;
            return activeContext;
        }
    }

    private void ReleaseActiveContext()
    {
        IntPtr ctx;
        lock (contextGate)
        {
            ctx = activeContext;
            activeContext = IntPtr.Zero;
        }
        if (ctx != IntPtr.Zero)
        {
            try { backend.ReleaseContext(ctx); }
            catch { }
        }
    }

    private void WaitForReaderArrival(IntPtr ctx)
    {
        var pnp = new[]
        {
            new SmartCardReaderState { ReaderName = PnPNotificationReader, CurrentState = SCardStateUnaware }
        };
        uint rc = backend.GetStatusChange(ctx, (uint)pollTimeoutMs, pnp);
        if (disposed || rc == SCardECancelled)
            return;
        if (rc == SCardEServiceStopped || rc == SCardENoService)
        {
            ReleaseActiveContext();
            stopEvent.Wait(retryDelayMs);
            return;
        }
        if (rc != SCardSuccess && rc != SCardETimeout)
            stopEvent.Wait(retryDelayMs);
    }

    private void WatchReaders(IntPtr ctx, string[] readers)
    {
        var states = new SmartCardReaderState[readers.Length + 1];
        for (int i = 0; i < readers.Length; i++)
        {
            states[i] = new SmartCardReaderState
            {
                ReaderName = readers[i],
                CurrentState = SCardStateUnaware
            };
        }
        states[readers.Length] = new SmartCardReaderState
        {
            ReaderName = PnPNotificationReader,
            CurrentState = SCardStateUnaware
        };

        // Capture initial presence state immediately without blocking.
        uint initRc = backend.GetStatusChange(ctx, 0, states);
        if (disposed || initRc == SCardECancelled)
            return;
        if (initRc != SCardSuccess)
        {
            if (initRc == SCardEServiceStopped || initRc == SCardENoService)
            {
                ReleaseActiveContext();
                if (tracker.HandleServiceUnavailable())
                    SafeNotifyRemoved();
            }
            stopEvent.Wait(retryDelayMs);
            return;
        }

        if (ProcessStates(states, readers.Length, isInitial: true, out bool needReenumerate))
            SafeNotifyRemoved();
        if (needReenumerate)
            return;

        while (!disposed)
        {
            uint rc = backend.GetStatusChange(ctx, (uint)pollTimeoutMs, states);
            if (disposed || rc == SCardECancelled)
                return;
            if (rc == SCardETimeout)
                continue;
            if (rc != SCardSuccess)
            {
                if (rc == SCardEServiceStopped || rc == SCardENoService)
                {
                    ReleaseActiveContext();
                    if (tracker.HandleServiceUnavailable())
                        SafeNotifyRemoved();
                }
                return;
            }

            if (ProcessStates(states, readers.Length, isInitial: false, out needReenumerate))
                SafeNotifyRemoved();
            if (needReenumerate)
                return;
        }
    }

    private bool ProcessStates(SmartCardReaderState[] states, int readerCount, bool isInitial, out bool needReenumerate)
    {
        needReenumerate = false;
        var presence = new Dictionary<string, bool>(readerCount, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < readerCount; i++)
        {
            uint ev = states[i].EventState;
            states[i].CurrentState = ev & ~SCardStateChanged;
            if ((ev & (SCardStateUnknown | SCardStateUnavailable)) != 0)
            {
                presence[states[i].ReaderName] = false;
                if (!isInitial)
                    needReenumerate = true;
            }
            else
            {
                bool present = (ev & SCardStatePresent) != 0 && (ev & SCardStateEmpty) == 0;
                presence[states[i].ReaderName] = present;
            }
        }

        uint pnpEv = states[readerCount].EventState;
        states[readerCount].CurrentState = pnpEv & ~SCardStateChanged;
        if (!isInitial && (pnpEv & SCardStateChanged) != 0)
            needReenumerate = true;

        return tracker.Update(presence);
    }

    private void SafeNotifyRemoved()
    {
        try { onCardRemoved(); }
        catch { }
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        stopEvent.Set();
        lock (contextGate)
        {
            if (activeContext != IntPtr.Zero)
            {
                try { backend.Cancel(activeContext); }
                catch { }
            }
        }
        try { worker.Join(1500); }
        catch { }
        ReleaseActiveContext();
        stopEvent.Dispose();
        backend.Dispose();
    }

    internal sealed class WinSCardBackend : ISmartCardBackend
    {
        private const uint SCardScopeUser = 0;

        public uint EstablishContext(out IntPtr context)
        {
            try
            {
                return SCardEstablishContext(SCardScopeUser, IntPtr.Zero, IntPtr.Zero, out context);
            }
            catch (DllNotFoundException)
            {
                context = IntPtr.Zero;
                return SCardENoService;
            }
            catch (EntryPointNotFoundException)
            {
                context = IntPtr.Zero;
                return SCardENoService;
            }
        }

        public void ReleaseContext(IntPtr context)
        {
            if (context != IntPtr.Zero)
                _ = SCardReleaseContext(context);
        }

        public void Cancel(IntPtr context)
        {
            if (context != IntPtr.Zero)
                _ = SCardCancel(context);
        }

        public uint ListReaders(IntPtr context, out string[] readers)
        {
            readers = Array.Empty<string>();
            uint chars = 0;
            uint rc = SCardListReadersW(context, null, null, ref chars);
            if (rc != SCardSuccess || chars <= 1)
                return rc == SCardSuccess ? SCardENoReadersAvailable : rc;

            var buffer = new char[chars];
            rc = SCardListReadersW(context, null, buffer, ref chars);
            if (rc != SCardSuccess)
                return rc;

            var result = new List<string>();
            int start = 0;
            int limit = (int)Math.Min(chars, (uint)buffer.Length);
            for (int i = 0; i < limit; i++)
            {
                if (buffer[i] == '\0')
                {
                    if (i > start)
                        result.Add(new string(buffer, start, i - start));
                    else
                        break;
                    start = i + 1;
                }
            }
            if (result.Count == 0)
                return SCardENoReadersAvailable;
            readers = result.ToArray();
            return SCardSuccess;
        }

        public uint GetStatusChange(IntPtr context, uint timeoutMs, SmartCardReaderState[] states)
        {
            var native = new NativeReaderState[states.Length];
            for (int i = 0; i < states.Length; i++)
            {
                native[i] = new NativeReaderState
                {
                    szReader = states[i].ReaderName,
                    pvUserData = IntPtr.Zero,
                    dwCurrentState = states[i].CurrentState,
                    dwEventState = 0,
                    cbAtr = 0,
                    rgbAtr = new byte[36]
                };
            }

            uint rc = SCardGetStatusChangeW(context, timeoutMs, native, (uint)native.Length);
            if (rc == SCardSuccess)
            {
                for (int i = 0; i < states.Length; i++)
                    states[i].EventState = native[i].dwEventState;
            }
            return rc;
        }

        public void Dispose()
        {
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct NativeReaderState
        {
            public string szReader;
            public IntPtr pvUserData;
            public uint dwCurrentState;
            public uint dwEventState;
            public uint cbAtr;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 36)]
            public byte[] rgbAtr;
        }

        [DllImport("winscard.dll")]
        private static extern uint SCardEstablishContext(uint dwScope, IntPtr pvReserved1, IntPtr pvReserved2, out IntPtr phContext);

        [DllImport("winscard.dll")]
        private static extern uint SCardReleaseContext(IntPtr hContext);

        [DllImport("winscard.dll")]
        private static extern uint SCardCancel(IntPtr hContext);

        [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
        private static extern uint SCardListReadersW(IntPtr hContext, string? mszGroups, [Out] char[]? mszReaders, ref uint pcchReaders);

        [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
        private static extern uint SCardGetStatusChangeW(IntPtr hContext, uint dwTimeout, [In, Out] NativeReaderState[] rgReaderStates, uint cReaders);
    }
}
