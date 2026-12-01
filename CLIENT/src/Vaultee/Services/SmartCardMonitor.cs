using System.Runtime.InteropServices;

namespace Vaultee.Services;

internal sealed class SmartCardMonitoringException() : InvalidOperationException(
    "Smart-card monitoring is unavailable or no card is present. Reconnect the reader, confirm the Windows Smart Card service is running, and try again.");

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
    bool IsUsbReader(IntPtr context, string readerName) => false;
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

    internal sealed record Snapshot(bool Healthy, bool CardPresent, long Generation, string? SoleUsbReader = null);

    private readonly Action<bool> onMonitoringInterrupted;
    private readonly ISmartCardBackend backend;
    private readonly int pollTimeoutMs;
    private readonly int retryDelayMs;
    private readonly SmartCardPresenceTracker tracker = new();
    private readonly ManualResetEventSlim stopEvent = new(false);
    private readonly object contextGate = new();
    private readonly Thread worker;

    private IntPtr activeContext = IntPtr.Zero;
    private volatile bool disposed;
    private volatile Snapshot status = new(false, false, 0);
    internal Snapshot Status => disposed ? new(false, false, status.Generation) : status;

    public SmartCardMonitor(Action<bool> onMonitoringInterrupted)
        : this(onMonitoringInterrupted, new WinSCardBackend())
    {
    }

    internal SmartCardMonitor(Action onCardRemoved) : this(onCardRemoved, new WinSCardBackend()) { }

    internal SmartCardMonitor(Action onCardRemoved, ISmartCardBackend backend, int pollTimeoutMs = 5000, int retryDelayMs = 2000)
        : this(hadCard => { if (hadCard) onCardRemoved(); }, backend, pollTimeoutMs, retryDelayMs)
    {
    }

    internal SmartCardMonitor(Action<bool> onMonitoringInterrupted, ISmartCardBackend backend, int pollTimeoutMs = 5000, int retryDelayMs = 2000)
    {
        this.onMonitoringInterrupted = onMonitoringInterrupted ?? throw new ArgumentNullException(nameof(onMonitoringInterrupted));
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
                try
                {
                    IntPtr ctx = EnsureContext();
                    if (ctx == IntPtr.Zero)
                        throw new InvalidOperationException();

                    uint rc = backend.ListReaders(ctx, out string[] readers);
                    if (disposed)
                        break;
                    if (rc == SCardENoReadersAvailable)
                    {
                        PublishPresence(new Dictionary<string, bool>());
                        stopEvent.Wait(Math.Min(pollTimeoutMs, retryDelayMs));
                    }
                    else if (rc == SCardSuccess)
                    {
                        WatchReaders(ctx, readers);
                    }
                    else
                    {
                        throw new InvalidOperationException();
                    }
                }
                catch when (!disposed)
                {
                    bool hadCard = tracker.HandleServiceUnavailable();
                    status = new(false, false, status.Generation + 1);
                    NotifyInterrupted(hadCard);
                    ReleaseActiveContext();
                    stopEvent.Wait(retryDelayMs);
                }
            }
        }
        catch when (disposed)
        {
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

    private void PublishPresence(IReadOnlyDictionary<string, bool> presence, bool observedReplacement = false)
    {
        bool removed = tracker.Update(presence) || observedReplacement;
        if (removed)
        {
            status = new(false, false, status.Generation + 1);
            NotifyInterrupted(true);
        }
        var present = presence.Where(entry => entry.Value).Select(entry => entry.Key).Take(2).ToArray();
        status = new(true, present.Length != 0, status.Generation,
            present.Length == 1 && backend.IsUsbReader(activeContext, present[0]) ? present[0] : null);
    }

    private void NotifyInterrupted(bool hadCard)
    {
        try { onMonitoringInterrupted(hadCard); }
        catch { } // Session invalidation precedes UI notification. Keep the watcher alive if UI cleanup fails.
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
        if (disposed)
            return;
        if (initRc != SCardSuccess)
            throw new InvalidOperationException();

        ProcessStates(states, readers.Length, isInitial: true);

        while (!disposed)
        {
            uint rc = backend.GetStatusChange(ctx, (uint)pollTimeoutMs, states);
            if (disposed)
                return;
            if (rc == SCardETimeout)
                continue;
            if (rc != SCardSuccess)
                throw new InvalidOperationException();

            if (ProcessStates(states, readers.Length, isInitial: false))
                return;
        }
    }

    private bool ProcessStates(SmartCardReaderState[] states, int readerCount, bool isInitial)
    {
        bool needReenumerate = false;
        bool observedReplacement = false;
        var presence = new Dictionary<string, bool>(readerCount, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < readerCount; i++)
        {
            uint ev = states[i].EventState;
            uint previous = states[i].CurrentState;
            states[i].CurrentState = ev & ~SCardStateChanged;
            if ((ev & (SCardStateUnknown | SCardStateUnavailable)) != 0)
                throw new InvalidOperationException("A smart-card reader could not be monitored.");
            bool present = (ev & SCardStatePresent) != 0 && (ev & SCardStateEmpty) == 0;
            presence[states[i].ReaderName] = present;
            // PC/SC includes an insertion/removal counter in the high word.
            if (present && (previous & SCardStatePresent) != 0 && (ev >> 16) != (previous >> 16))
                observedReplacement = true;
        }

        uint pnpEv = states[readerCount].EventState;
        states[readerCount].CurrentState = pnpEv & ~SCardStateChanged;
        if (!isInitial && (pnpEv & SCardStateChanged) != 0)
            needReenumerate = true;

        PublishPresence(presence, observedReplacement);
        return needReenumerate;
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
        public bool IsUsbReader(IntPtr context, string readerName)
        {
            var id = new System.Text.StringBuilder(512);
            uint length = (uint)id.Capacity;
            return SCardGetReaderDeviceInstanceIdW(context, readerName, id, ref length) == SCardSuccess &&
                id.ToString().StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase);
        }

        [DllImport("winscard.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint SCardGetReaderDeviceInstanceIdW(IntPtr context, string readerName,
            System.Text.StringBuilder instanceId, ref uint instanceIdLength);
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
