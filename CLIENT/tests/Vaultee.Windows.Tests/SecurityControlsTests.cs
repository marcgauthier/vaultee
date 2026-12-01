using System.Diagnostics;
using System.Drawing.Printing;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class SecurityControlsTests
{
    public static void Register()
    {
        TestRunner.Add("security/smartcard-presence-tracker-transitions", PresenceTrackerTransitions);
        TestRunner.Add("security/smartcard-monitor-locks-on-removal-and-unplug", MonitorLocksOnRemovalAndUnplug);
        TestRunner.Add("security/smartcard-monitor-failure-requires-explicit-unlock", MonitorFailureRequiresUnlock);
        TestRunner.Add("security/smartcard-monitor-real-winscard-dispose", RealWinSCardDispose);
        TestRunner.Add("security/recovery-sheet-lock-during-print-confirmation", RecoverySheetPrintConfirmation);
        TestRunner.Add("security/recovery-sheet-lock-before-print-start", RecoverySheetPrintStart);
        TestRunner.Add("security/controller-persistent-pin-lockout-and-cache-safety", ControllerPersistentPinLockout);
        TestRunner.Add("security/revoked-cert-blocks-write-allows-read", RevokedCertBlocksWriteAllowsRead);
        TestRunner.Add("security/production-bootstrap-enforces-diagnostics-off", ProductionBootstrapEnforcesDiagnosticsOff);
        TestRunner.Add("security/form-appearance-icon-and-embedded-logo", FormAppearanceIconAndLogo);
    }

    private static void PresenceTrackerTransitions()
    {
        var tracker = new SmartCardPresenceTracker();

        // Initial card present must not trigger a false lock.
        Assert.False(tracker.Update(new Dictionary<string, bool> { ["Reader A"] = true, ["Reader B"] = false }),
            "Initial presence must not report removal.");
        Assert.True(tracker.HasAnyPresentCard, "Tracker should remember present card.");

        // Inserting a second card must not report removal.
        Assert.False(tracker.Update(new Dictionary<string, bool> { ["Reader A"] = true, ["Reader B"] = true }),
            "Inserting a second card must not report removal.");

        // Removing card from Reader B triggers lock.
        Assert.True(tracker.Update(new Dictionary<string, bool> { ["Reader A"] = true, ["Reader B"] = false }),
            "Removing a present card must trigger lock.");

        // Unplugging Reader A while its card is present triggers lock.
        Assert.True(tracker.Update(new Dictionary<string, bool> { ["Reader B"] = false }),
            "Unplugging a reader with a present card must trigger lock.");

        // Service stopping when no card is present must not false-lock.
        Assert.False(tracker.HandleServiceUnavailable(),
            "Service stopping with no card present should not false-lock.");

        // Service stopping while a card IS present must fail closed and lock.
        Assert.False(tracker.Update(new Dictionary<string, bool> { ["Reader C"] = true }),
            "New insertion should not lock.");
        Assert.True(tracker.HandleServiceUnavailable(),
            "Service stopping while a card is present must fail closed.");
    }

    private sealed class FakeSmartCardBackend : ISmartCardBackend
    {
        private readonly object gate = new();
        private readonly Queue<Action<SmartCardReaderState[]>> scriptedEvents = new();
        private readonly ManualResetEventSlim wake = new(false);
        private string[] readers = Array.Empty<string>();
        private bool cancelled;
        internal volatile bool ServiceUnavailable;

        internal void SetReaders(params string[] list)
        {
            lock (gate) readers = list;
        }

        internal void EnqueueEvent(Action<SmartCardReaderState[]> apply)
        {
            lock (gate)
            {
                scriptedEvents.Enqueue(apply);
                wake.Set();
            }
        }

        public uint EstablishContext(out IntPtr context)
        {
            context = new IntPtr(1);
            return SmartCardMonitor.SCardSuccess;
        }

        public void ReleaseContext(IntPtr context)
        {
        }

        public void Cancel(IntPtr context)
        {
            lock (gate)
            {
                cancelled = true;
                wake.Set();
            }
        }

        public uint ListReaders(IntPtr context, out string[] list)
        {
            lock (gate)
            {
                if (ServiceUnavailable)
                {
                    list = [];
                    return SmartCardMonitor.SCardENoService;
                }
                if (readers.Length == 0)
                {
                    list = Array.Empty<string>();
                    return SmartCardMonitor.SCardENoReadersAvailable;
                }
                list = readers.ToArray();
                return SmartCardMonitor.SCardSuccess;
            }
        }

        public uint GetStatusChange(IntPtr context, uint timeoutMs, SmartCardReaderState[] states)
        {
            if (timeoutMs == 0)
            {
                lock (gate)
                {
                    if (cancelled) return SmartCardMonitor.SCardECancelled;
                    if (scriptedEvents.Count > 0)
                    {
                        scriptedEvents.Dequeue()(states);
                        return SmartCardMonitor.SCardSuccess;
                    }
                }
                return SmartCardMonitor.SCardSuccess;
            }

            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (true)
            {
                lock (gate)
                {
                    if (cancelled)
                        return SmartCardMonitor.SCardECancelled;
                    if (scriptedEvents.Count > 0)
                    {
                        scriptedEvents.Dequeue()(states);
                        if (scriptedEvents.Count == 0)
                            wake.Reset();
                        return SmartCardMonitor.SCardSuccess;
                    }
                    wake.Reset();
                }

                int remaining = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (remaining <= 0)
                    return SmartCardMonitor.SCardETimeout;
                wake.Wait(Math.Min(remaining, 100));
            }
        }

        public void Dispose() => wake.Dispose();
    }

    private static void MonitorLocksOnRemovalAndUnplug()
    {
        var backend = new FakeSmartCardBackend();
        backend.SetReaders("USB Reader 0");

        // Initial snapshot: card present.
        backend.EnqueueEvent(states =>
        {
            states[0].EventState = SmartCardMonitor.SCardStatePresent | SmartCardMonitor.SCardStateChanged;
            states[1].EventState = SmartCardMonitor.SCardStateChanged;
        });

        int lockCount = 0;
        using var removedSignal = new ManualResetEventSlim(false);
        using var monitor = new SmartCardMonitor(() =>
        {
            Interlocked.Increment(ref lockCount);
            removedSignal.Set();
        }, backend, pollTimeoutMs: 250, retryDelayMs: 50);

        // Give initial snapshot a moment to settle; must not false-lock.
        Thread.Sleep(120);
        Assert.Equal(0, Volatile.Read(ref lockCount));

        // 1. Remove card from reader -> must lock immediately.
        backend.EnqueueEvent(states =>
        {
            states[0].EventState = SmartCardMonitor.SCardStateEmpty | SmartCardMonitor.SCardStateChanged;
            states[1].EventState = 0;
        });
        Assert.True(removedSignal.Wait(2000), "Monitor did not lock on smart-card removal.");
        Assert.Equal(1, Volatile.Read(ref lockCount));

        // 2. Re-insert card -> must NOT lock; then unplug reader -> must lock.
        removedSignal.Reset();
        backend.EnqueueEvent(states =>
        {
            states[0].EventState = SmartCardMonitor.SCardStatePresent | SmartCardMonitor.SCardStateChanged;
            states[1].EventState = 0;
        });
        Thread.Sleep(120);
        Assert.Equal(1, Volatile.Read(ref lockCount));

        backend.SetReaders(); // Reader physically unplugged
        backend.EnqueueEvent(states =>
        {
            states[0].EventState = SmartCardMonitor.SCardStateUnavailable | SmartCardMonitor.SCardStateChanged;
            states[1].EventState = SmartCardMonitor.SCardStateChanged;
        });
        Assert.True(removedSignal.Wait(2000), "Monitor did not lock when occupied reader was unplugged.");
        Assert.Equal(2, Volatile.Read(ref lockCount));
    }

    private static void RealWinSCardDispose()
    {
        using var monitor = new SmartCardMonitor(() => { });
        Thread.Sleep(50);
    }

    private static void RecoverySheetPrintConfirmation()
    {
        UiWorkflowTests.Interactive();
        Application.DoEvents();
        try
        {
            foreach (bool unlockBeforeConfirming in new[] { false, true })
            {
                using var sheet = new RecoverySheetForm(VaultMnemonic.ToPhrase(new byte[VaultMnemonic.EntropyBytes]));
                int submissions = 0;
                sheet.PrintWithConfirmation(_ =>
                {
                    SessionSecurity.Lock();
                    if (unlockBeforeConfirming)
                        SessionSecurity.Unlock(() => { });
                    return DialogResult.OK;
                }, _ => submissions++);
                Assert.Equal(0, submissions, "The former session submitted a print job.");
                if (SessionSecurity.IsLocked)
                    SessionSecurity.Unlock(() => { });
            }

            using var current = new RecoverySheetForm(VaultMnemonic.ToPhrase(new byte[VaultMnemonic.EntropyBytes]));
            int currentSubmissions = 0;
            current.PrintWithConfirmation(_ => DialogResult.Cancel, _ => currentSubmissions++);
            Assert.Equal(0, currentSubmissions);
            current.PrintWithConfirmation(_ => DialogResult.OK, _ => currentSubmissions++);
            Assert.Equal(1, currentSubmissions);
        }
        finally
        {
            if (SessionSecurity.IsLocked)
                SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private sealed class PrintStartProbe : PrintController
    {
        internal bool Started { get; private set; }

        public override void OnStartPrint(PrintDocument document, PrintEventArgs e)
        {
            Started = true;
            e.Cancel = true;
        }
    }

    private static void RecoverySheetPrintStart()
    {
        UiWorkflowTests.Interactive();
        Application.DoEvents();
        using var sheet = new RecoverySheetForm(VaultMnemonic.ToPhrase(new byte[VaultMnemonic.EntropyBytes]));
        var probe = new PrintStartProbe();
        bool reachedSubmission = false;
        try
        {
            sheet.PrintWithConfirmation(_ => DialogResult.OK, doc =>
            {
                reachedSubmission = true;
                SessionSecurity.Lock();
                SessionSecurity.Unlock(() => { });
                doc.PrintController = probe;
                doc.Print();
                var page = new PrintPageEventArgs(null, Rectangle.Empty, Rectangle.Empty, new PageSettings());
                sheet.PrintRecoveryPage(doc, page);
                Assert.True(page.Cancel, "A stale page callback accepted the recovery phrase.");
            });
            Assert.True(reachedSubmission, "The simulated print attempt never reached the start boundary.");
            Assert.False(probe.Started, "The former session reached the print controller.");
        }
        finally
        {
            if (SessionSecurity.IsLocked)
                SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void MonitorFailureRequiresUnlock()
    {
        UiWorkflowTests.Interactive();
        Application.DoEvents();
        using var fixture = new WorkflowTests.Fixture();
        var backend = new FakeSmartCardBackend { ServiceUnavailable = true };
        backend.SetReaders("Test reader");
        using var interrupted = new AutoResetEvent(false);
        using var monitor = new SmartCardMonitor(hadCard =>
        {
            SessionSecurity.SmartCardMonitoringInterrupted(hadCard);
            interrupted.Set();
        }, backend, pollTimeoutMs: 100, retryDelayMs: 50);
        fixture.Controller.Dispose();
        fixture.Controller = new AppController(fixture.DirectoryPath, fixture.Protector,
            () => new X509Certificate2Collection(fixture.Certificates.Select(c => new X509Certificate2(c)).ToArray()),
            cardMonitor: monitor);
        fixture.Select(fixture.Enc, fixture.Sign);
        int prompts = 0;
        fixture.Controller.Settings.PinCacheMinutes = 10;
        fixture.Controller.PinPrompt = _ =>
        {
            prompts++;
            return SecretBuffer.FromText("123456");
        };

        void Unlock() => SessionSecurity.Unlock(attempt => fixture.Controller.VerifyUnlock(unlockAttempt: attempt));
        void Present(SmartCardReaderState[] states) => states[0].EventState = SmartCardMonitor.SCardStatePresent;
        void WaitForCard() => Assert.True(SpinWait.SpinUntil(() => monitor.Status is { Healthy: true, CardPresent: true }, 3000),
            "A fresh card snapshot did not become available.");

        try
        {
            Assert.True(interrupted.WaitOne(3000), "Initial service outage was not reported.");
            SessionSecurity.Lock();
            fixture.Controller.IsVerifiedNonCardKey = _ => false;
            Assert.Throws<SmartCardMonitoringException>(Unlock);
            Assert.True(SessionSecurity.IsLocked, "Unknown keys must remain locked while monitoring is unavailable.");

            fixture.Controller.IsVerifiedNonCardKey = CertificateSelector.IsVerifiedNonCardKey;
            Unlock(); // The fixture uses verified Microsoft software provider keys.
            SessionSecurity.Lock();
            fixture.Controller.IsVerifiedNonCardKey = _ => false;

            backend.EnqueueEvent(Present);
            backend.ServiceUnavailable = false;
            WaitForCard();
            Unlock();
            Application.DoEvents();
            string id = fixture.Add();
            Assert.Equal("synthetic-password", fixture.Password(id));
            Assert.Equal(0, prompts);
            using var clipboard = new ClipboardService();
            using var dialog = new SecretForm();
            dialog.Show();
            clipboard.Copy("synthetic card-removal clipboard marker");
            var session = SessionSecurity.OperationToken;

            backend.ServiceUnavailable = true;
            backend.EnqueueEvent(_ => throw new IOException("Synthetic PC/SC backend failure."));
            Assert.True(SpinWait.SpinUntil(() => SessionSecurity.IsLocked && session.IsCancellationRequested, 3000),
                "Monitor failure did not invalidate the session without a UI message pump.");
            using (var lease = fixture.Controller.Lease.Acquire())
                Assert.Throws<InvalidOperationException>(() => fixture.Controller.OpenRecord(id, lease));
            Assert.Throws<SmartCardMonitoringException>(Unlock);
            Application.DoEvents();
            Assert.False(dialog.Visible, "Secret dialog remained visible after lock cleanup.");
            Assert.False(Clipboard.ContainsText(), "Vaultee clipboard contents survived the lock.");

            backend.EnqueueEvent(Present);
            backend.ServiceUnavailable = false;
            WaitForCard();
            Assert.True(SessionSecurity.IsLocked, "Monitor recovery reopened the vault automatically.");
            Assert.Throws<InvalidOperationException>(() => SessionSecurity.Unlock(attempt =>
            {
                fixture.Controller.VerifyUnlock(unlockAttempt: attempt);
                backend.EnqueueEvent(states => states[0].EventState = SmartCardMonitor.SCardStateEmpty);
                backend.EnqueueEvent(Present);
                Assert.True(attempt.WaitHandle.WaitOne(3000), "Card removal did not cancel in-progress verification.");
                WaitForCard();
            }));
            Assert.True(SessionSecurity.IsLocked, "Reinsertion revived the interrupted unlock.");

            Unlock();
            Assert.Equal("synthetic-password", fixture.Password(id));
            Assert.Equal(1, prompts);

            // Only the historical record recipient requires a reader now.
            SessionSecurity.Lock();
            var replacement = fixture.Certificate("replacement");
            fixture.Select(replacement, fixture.Sign);
            fixture.Controller.IsVerifiedNonCardKey = cert => cert.Thumbprint != fixture.Enc.Thumbprint;
            backend.EnqueueEvent(states => states[0].EventState = SmartCardMonitor.SCardStateEmpty);
            Assert.True(SpinWait.SpinUntil(() => !monitor.Status.CardPresent, 3000), "The card stayed present in the snapshot.");
            Assert.True(SpinWait.SpinUntil(() => monitor.Status.Healthy, 3000), "The reader snapshot did not recover.");
            Unlock();
            Assert.Throws<SmartCardMonitoringException>(() => fixture.Password(id));
            Assert.False(SessionSecurity.IsLocked, "A blocked historical key operation should leave the software session usable.");
            backend.EnqueueEvent(Present);
            WaitForCard();
            Assert.Equal("synthetic-password", fixture.Password(id));
            var promotedSession = SessionSecurity.OperationToken;
            backend.EnqueueEvent(states => states[0].EventState = SmartCardMonitor.SCardStateEmpty);
            Assert.True(SpinWait.SpinUntil(() => promotedSession.IsCancellationRequested, 3000),
                "Removing the historical key's card did not cancel the session.");
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void ControllerPersistentPinLockout()
    {
        using var fixture = new WorkflowTests.Fixture();
        DateTimeOffset now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

        AppController CreateController()
        {
            var c = new AppController(
                fixture.DirectoryPath,
                fixture.Protector,
                () => new X509Certificate2Collection(fixture.Certificates.Select(cert => new X509Certificate2(cert)).ToArray()),
                () => now);
            c.Settings.EncThumbprint = fixture.Enc.Thumbprint;
            c.Settings.SignThumbprint = fixture.Sign.Thumbprint;
            c.ReloadCertificates();
            return c;
        }

        string recA = Guid.NewGuid().ToString("N");
        string recB = Guid.NewGuid().ToString("N");
        var inA = WorkflowTests.Fixture.Input(recA, "Account A");
        inA.PinUtf8 = SecretBuffer.FromText("111111");
        fixture.Controller.StageSave(inA);

        var inB = WorkflowTests.Fixture.Input(recB, "Account B");
        inB.PinUtf8 = SecretBuffer.FromText("222222");
        fixture.Controller.StageSave(inB);

        string vaultId = fixture.Controller.Store.Load().Identity.VaultId;

        using (var c1 = CreateController())
        {
            c1.Settings.PinCacheMinutes = 10;
            // Open A -> caches 111111.
            c1.PinPrompt = _ => SecretBuffer.FromText("111111");
            using (var lease = c1.Lease.Acquire())
            using (var openedA = c1.OpenRecord(recA, lease))
                Assert.Equal("synthetic-password", openedA.PasswordString());

            // Open B -> cached 111111 misses automatically, then user provides 222222.
            // Automatic cache miss MUST NOT increment B's failure counter.
            c1.PinPrompt = _ => SecretBuffer.FromText("222222");
            using (var lease = c1.Lease.Acquire())
            using (var openedB = c1.OpenRecord(recB, lease))
                Assert.Equal("synthetic-password", openedB.PasswordString());
            Assert.Equal(0, c1.PinLockout.GetFailedAttempts(vaultId, recB));
        }

        // Fresh controller with empty cache: 4 wrong user PIN attempts on B persist.
        using (var c2 = CreateController())
        {
            c2.Settings.PinCacheMinutes = 0;
            c2.PinPrompt = _ => SecretBuffer.FromText("999999");
            for (int i = 1; i <= 4; i++)
            {
                using var lease = c2.Lease.Acquire();
                Assert.Throws<VaultPinException>(() => c2.OpenRecord(recB, lease));
                Assert.Equal(i, c2.PinLockout.GetFailedAttempts(vaultId, recB));
            }
        }

        // Restarted controller remembers the 4 prior failures: 5th failure locks B out!
        using (var c3 = CreateController())
        {
            c3.Settings.PinCacheMinutes = 0;
            int promptCalls = 0;
            c3.PinPrompt = _ =>
            {
                promptCalls++;
                return SecretBuffer.FromText("999999");
            };
            using (var lease = c3.Lease.Acquire())
            {
                var ex = Assert.Throws<VaultPinLockoutException>(() => c3.OpenRecord(recB, lease));
                Assert.Equal(5, ex.FailedAttempts);
            }
            Assert.Equal(1, promptCalls);

            // Subsequent attempt during lockout fails immediately WITHOUT prompting for PIN.
            using (var lease = c3.Lease.Acquire())
            {
                Assert.Throws<VaultPinLockoutException>(() => c3.OpenRecord(recB, lease));
            }
            Assert.Equal(1, promptCalls);

            // Account A is unaffected while Account B is locked out.
            c3.PinPrompt = _ => SecretBuffer.FromText("111111");
            using (var lease = c3.Lease.Acquire())
            using (var openedA = c3.OpenRecord(recA, lease))
                Assert.Equal("synthetic-password", openedA.PasswordString());

            // Advance clock past the 1-minute lockout: correct PIN opens B and resets counter.
            now = now.AddSeconds(61);
            c3.PinPrompt = _ => SecretBuffer.FromText("222222");
            using (var lease = c3.Lease.Acquire())
            using (var openedB = c3.OpenRecord(recB, lease))
                Assert.Equal("synthetic-password", openedB.PasswordString());
            Assert.Equal(0, c3.PinLockout.GetFailedAttempts(vaultId, recB));

            // Deleting a record clears any persisted failure count for that record.
            c3.PinPrompt = _ => SecretBuffer.FromText("999999");
            using (var lease = c3.Lease.Acquire())
                Assert.Throws<VaultPinException>(() => c3.OpenRecord(recB, lease));
            Assert.Equal(1, c3.PinLockout.GetFailedAttempts(vaultId, recB));
            c3.Delete(recB);
            Assert.Equal(0, c3.PinLockout.GetFailedAttempts(vaultId, recB));
        }
    }

    private static void RevokedCertBlocksWriteAllowsRead()
    {
        using var fixture = new WorkflowTests.Fixture();
        string existingId = fixture.Add("Existing Account");
        byte[] snapshotBefore = fixture.Disk();

        // Simulate issuing CA confirming EncCert is revoked on a background thread during unlock/reload.
        int callerThreadId = Environment.CurrentManagedThreadId;
        int checkerThreadId = 0;
        fixture.Controller.RevocationChecker = cert =>
        {
            checkerThreadId = Environment.CurrentManagedThreadId;
            return cert.Thumbprint == fixture.Enc.Thumbprint
                ? CertificateSelector.RevocationStatus.Revoked
                : CertificateSelector.RevocationStatus.Good;
        };
        fixture.Controller.ReloadCertificates();
        Assert.True(fixture.Controller.ActiveRevocationCheckTask.Wait(5000), "Background revocation check timed out.");
        Assert.True(checkerThreadId != 0 && checkerThreadId != callerThreadId, "Revocation check must run on a background thread.");

        // Adding/editing must be blocked with VaultCertificateRevokedException and vault unchanged.
        var revokedEx = Assert.Throws<VaultCertificateRevokedException>(() =>
            fixture.Controller.StageSave(WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "Blocked New")));
        Assert.Contains(string.Join(",", revokedEx.RevokedRoles), "Encryption");
        fixture.Unchanged(snapshotBefore);

        // Reading password list and decrypting existing password must still work.
        Assert.Equal(1, fixture.Controller.ListRecords().Count);
        Assert.Equal("synthetic-password", fixture.Password(existingId));

        // Migrating to a non-revoked replacement encryption cert must succeed while still reading with old key.
        var replacementEnc = fixture.Certificate("replacement-enc");
        fixture.Select(replacementEnc, fixture.Sign);
        Assert.True(fixture.Controller.ActiveRevocationCheckTask.Wait(5000), "Replacement revocation check timed out.");
        fixture.Controller.ResealAll(rotateMaster: false);
        Assert.Equal("synthetic-password", fixture.Password(existingId));

        // Unable to confirm (Unavailable or exception) must assume certificate is still valid.
        fixture.Controller.RevocationChecker = _ => throw new InvalidOperationException("Simulated network outage.");
        fixture.Controller.ReloadCertificates();
        Assert.True(fixture.Controller.ActiveRevocationCheckTask.Wait(5000), "Offline revocation check timed out.");
        fixture.Add("Offline Allowed");
        Assert.Equal(2, fixture.Controller.ListRecords().Count);
    }

    private static void ProductionBootstrapEnforcesDiagnosticsOff()
    {
        // 1. Diagnostics enabled -> relaunches with DOTNET_EnableDiagnostics=0 and strips DOTNET_DiagnosticPorts.
        ProcessStartInfo? launched = null;
        var env1 = new Dictionary<string, string?>
        {
            ["DOTNET_EnableDiagnostics"] = null,
            ["DOTNET_DiagnosticPorts"] = "tcp://127.0.0.1:9000",
            ["VAULTEE_DIAGNOSTICS_CHILD"] = null
        };
        bool cont1 = ProductionBootstrap.Start(
            k => env1.TryGetValue(k, out var v) ? v : null,
            @"C:\Apps\Vaultee.exe",
            new[] { @"C:\Apps\Vaultee.exe", "--tray" },
            info => launched = info,
            enforce: true);
        Assert.False(cont1, "Must relaunch when DOTNET_EnableDiagnostics != 0.");
        Assert.NotNull(launched);
        Assert.Equal(@"C:\Apps\Vaultee.exe", launched!.FileName);
        Assert.Equal(1, launched.ArgumentList.Count);
        Assert.Equal("--tray", launched.ArgumentList[0]);
        Assert.Equal("0", launched.Environment["DOTNET_EnableDiagnostics"]);
        Assert.Equal("1", launched.Environment["VAULTEE_DIAGNOSTICS_CHILD"]);
        Assert.False(launched.Environment.ContainsKey("DOTNET_DiagnosticPorts"), "DOTNET_DiagnosticPorts must be removed.");

        // 2. DOTNET_DiagnosticPorts set even when DOTNET_EnableDiagnostics=0 -> still relaunches and strips it.
        launched = null;
        var env2 = new Dictionary<string, string?>
        {
            ["DOTNET_EnableDiagnostics"] = "0",
            ["DOTNET_DiagnosticPorts"] = "pipe://attacker"
        };
        bool cont2 = ProductionBootstrap.Start(
            k => env2.TryGetValue(k, out var v) ? v : null,
            @"C:\Program Files\dotnet\dotnet.exe",
            new[] { @"C:\Apps\Vaultee.dll", "/install" },
            info => launched = info,
            enforce: true);
        Assert.False(cont2, "Must relaunch when DOTNET_DiagnosticPorts is set.");
        Assert.NotNull(launched);
        Assert.Equal(2, launched!.ArgumentList.Count);
        Assert.Equal(@"C:\Apps\Vaultee.dll", launched.ArgumentList[0]);
        Assert.Equal("/install", launched.ArgumentList[1]);
        Assert.False(launched.Environment.ContainsKey("DOTNET_DiagnosticPorts"), "DOTNET_DiagnosticPorts must be stripped.");

        // 3. Guard against relaunch loop: child already flagged -> fails closed (false) without spawning again.
        launched = null;
        var env3 = new Dictionary<string, string?>
        {
            ["DOTNET_EnableDiagnostics"] = "1",
            ["VAULTEE_DIAGNOSTICS_CHILD"] = "1"
        };
        bool cont3 = ProductionBootstrap.Start(
            k => env3.TryGetValue(k, out var v) ? v : null,
            @"C:\Apps\Vaultee.exe",
            new[] { @"C:\Apps\Vaultee.exe" },
            info => launched = info,
            enforce: true);
        Assert.False(cont3, "Child with diagnostics still enabled must fail closed.");
        Assert.Null(launched);

        // 4. Clean environment -> continues in-process without relaunch.
        launched = null;
        var env4 = new Dictionary<string, string?>
        {
            ["DOTNET_EnableDiagnostics"] = "0",
            ["DOTNET_DiagnosticPorts"] = null
        };
        bool cont4 = ProductionBootstrap.Start(
            k => env4.TryGetValue(k, out var v) ? v : null,
            @"C:\Apps\Vaultee.exe",
            new[] { @"C:\Apps\Vaultee.exe" },
            info => launched = info,
            enforce: true);
        Assert.True(cont4, "Clean protected environment must continue in-process.");
        Assert.Null(launched);
    }

    private static void FormAppearanceIconAndLogo()
    {
        using var icon = FormAppearance.CreateAppIcon();
        Assert.NotNull(icon);
        Assert.Equal(32, icon.Width);
        Assert.Equal(32, icon.Height);

        // The Windows shell needs icon resources before WinForms creates a window.
        using var embedded = Icon.ExtractAssociatedIcon(typeof(FormAppearance).Assembly.Location)
            ?? throw new TestFailureException("The Windows shell could not extract the Vaultee icon.");
        using var pixels = embedded.ToBitmap();
        int blue = Color.FromArgb(24, 152, 255).ToArgb();
        int white = Color.FromArgb(240, 245, 252).ToArgb();
        bool foundBlue = false, foundWhite = false;
        for (int y = 0; y < pixels.Height; y++)
        {
            for (int x = 0; x < pixels.Width; x++)
            {
                int pixel = pixels.GetPixel(x, y).ToArgb();
                foundBlue |= pixel == blue;
                foundWhite |= pixel == white;
            }
        }
        Assert.True(foundBlue && foundWhite, "The embedded Windows icon must display the blue-and-white Vaultee V.");

        using var logo = FormAppearance.LoadLogo();
        Assert.NotNull(logo);
        Assert.True(logo.Width > 100 && logo.Height > 50, "Embedded Vaultee logo bitmap must load with expected dimensions.");
    }
}
