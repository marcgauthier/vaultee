using System.Security.Cryptography;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

// Central owner of the normal opt-in browser integration lifecycle: channel
// identity, pairing trust, the bounded accept loop, per-peer/global rate
// limits, and the UI dispatcher for future reviewed fill work. Construct on
// the UI thread; Start/Refresh/Stop/Dispose run there. One sequential
// connection at a time; no unbounded task creation.
//
// Disabled by default; restrictive machine policy always wins. Locked,
// disabled, or closed state reveals no vault metadata to unauthenticated
// clients. Lock (including Windows lock/disconnect/logoff/suspend and card
// loss, which all funnel through SessionSecurity) suspends accepts; manual
// unlock plus Refresh resumes. Browser activity never touches the
// inactivity lock; desktop prompt interaction follows existing policy.
// Credential release stays gated (SECURITY_REVIEW_REQUIRED) until the
// independent protocol and release-path reviews pass.
internal sealed class BrowserIntegrationService : IDisposable
{
    private readonly AppController controller;
    private readonly object gate = new();
    private readonly BrowserRateLimiter limiter = new(perPeerPerMinute: 10, globalPerMinute: 30);
    private CancellationTokenSource? lifetime;
    private Task? loop;
    private BrowserDesktopIdentity? identity;
    private BrowserPairingStore? trust;
    private BrowserUiDispatcher? ui;
    private Form? owner;
    private string? vaultId;
    private bool disposed;

    internal BrowserIntegrationService(AppController controller)
    {
        this.controller = controller;
        SessionSecurity.Locked += OnLocked;
    }

    internal string StatusText { get; private set; } = "Browser integration is disabled.";
    internal bool IsRunning { get; private set; }
    internal event EventHandler? StatusChanged;

    // Reconcile desired state (settings + policy + lock) with actual state.
    // Safe to call on lock/unlock, settings save, form shown, and app exit.
    internal void Refresh(Form? uiOwner = null)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (uiOwner is not null) owner = uiOwner;
            if (!controller.Settings.BrowserIntegrationEnabled || BrowserIntegrationPolicy.IsDisabledByMachinePolicy)
            {
                StopLocked(controller.Settings.BrowserIntegrationEnabled
                    ? "Browser integration is disabled by machine policy."
                    : "Browser integration is disabled.");
                return;
            }
            if (SessionSecurity.IsLocked)
            {
                SuspendLocked("Browser integration is suspended while locked. Unlock to resume.");
                return;
            }
            if (IsRunning) return;
            StartLocked();
        }
    }

    internal void Stop()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            StopLocked("Browser integration is disabled.");
        }
    }

    // Runs only while Running; pairing callers must Stop first so the pipe,
    // identity, and trust handles are never shared with an overlapping accept.
    internal (BrowserDesktopIdentity Identity, BrowserPairingStore Trust) OwnedHandles()
    {
        lock (gate)
        {
            if (!IsRunning || identity is null || trust is null)
                throw new InvalidOperationException("Browser integration is not running.");
            return (identity, trust);
        }
    }

    internal BrowserUiDispatcher? UiDispatcher
    {
        get { lock (gate) return ui; }
    }

    private void OnLocked(object? sender, EventArgs e)
    {
        // SessionSecurity may raise this off the UI thread in tests; only
        // touch thread-safe state here. The dispatcher has no session
        // binding and survives lock; handles are reopened on Refresh.
        lock (gate)
        {
            if (disposed || !IsRunning) return;
            SuspendLocked("Browser integration is suspended while locked. Unlock to resume.");
        }
    }

    private void StartLocked()
    {
        try
        {
            BrowserIntegrationPolicy.RequireEnabled(controller.Settings.BrowserIntegrationEnabled);
            var allowed = BrowserIntegrationPolicy.ProductionIds;
            if (allowed.Count == 0)
            {
                StopLocked("Browser integration is enabled, but no store extension ID is authorized in this build (Phase 4).");
                return;
            }
            using var operation = SessionSecurity.BeginOperation();
            string current = controller.Store.Load().Identity.VaultId;
            string directory = Path.Combine(controller.AppDirectory, "browser-integration");
            bool softwarePermitted = !BrowserIntegrationPolicy.IsHardwareIdentityRequired;
            var opened = BrowserDesktopIdentity.Open(directory, softwarePermitted);
            BrowserPairingStore? store = null;
            try
            {
                store = opened.OpenTrust(current);
            }
            catch
            {
                opened.Dispose();
                throw;
            }
            identity = opened;
            trust = store;
            vaultId = current;
            if (owner is not null && !owner.IsDisposed && owner.IsHandleCreated && !owner.InvokeRequired && ui is null)
                ui = new BrowserUiDispatcher(owner);
            var running = new CancellationTokenSource();
            lifetime = running;
            IsRunning = true;
            loop = Task.Run(() => AcceptLoop(allowed, opened, store, current, running.Token));
            SetStatus($"Browser integration is listening ({opened.Protection}, {store.GetPeers().Count(peer => peer.Status == BrowserPeerStatus.Authorized)} paired).");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or CryptographicException or
            UnauthorizedAccessException or InvalidOperationException)
        {
            SuspendLocked("Browser integration needs attention: " + ShortMessage(error));
        }
    }

    private async Task AcceptLoop(IReadOnlySet<string> allowed, BrowserDesktopIdentity runningIdentity,
        BrowserPairingStore runningTrust, string runningVault, CancellationToken token)
    {
        int failures = 0;
        while (!token.IsCancellationRequested)
        {
            try
            {
                BrowserIntegrationPolicy.RequireEnabled(controller.Settings.BrowserIntegrationEnabled);
                if (controller.Store.Load().Identity.VaultId != runningVault)
                    throw new InvalidOperationException("The vault changed. Re-pair the browser.");
                await BrowserPairingSession.ServeStatusAsync(runningIdentity, runningTrust, allowed,
                    development: false, token, BrowserIntegrationPolicy.RequireAllowed,
                    controller, runningVault, tryAdmitPeer: limiter.TryAdmit).ConfigureAwait(false);
                failures = 0;
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (Exception error) when (error is IOException or InvalidDataException or CryptographicException or
                UnauthorizedAccessException or InvalidOperationException or ObjectDisposedException)
            {
                // Lock, disable, vault replacement, or torn-down handles end
                // the loop; transient failures back off without hot-spinning.
                if (token.IsCancellationRequested || SessionSecurity.IsLocked ||
                    !controller.Settings.BrowserIntegrationEnabled || BrowserIntegrationPolicy.IsDisabledByMachinePolicy)
                    break;
                failures++;
                try { await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(5000, 250 * failures)), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        lock (gate)
        {
            if (!disposed && IsRunning)
                SuspendLocked(SessionSecurity.IsLocked
                    ? "Browser integration is suspended while locked. Unlock to resume."
                    : "Browser integration stopped.");
        }
    }

    private void SuspendLocked(string status)
    {
        lifetime?.Cancel();
        lifetime?.Dispose();
        lifetime = null;
        loop = null;
        IsRunning = false;
        trust?.Dispose();
        trust = null;
        identity?.Dispose();
        identity = null;
        vaultId = null;
        SetStatus(status);
    }

    private void StopLocked(string status)
    {
        SuspendLocked(status);
        ui?.Dispose();
        ui = null;
    }

    private void SetStatus(string status)
    {
        StatusText = status;
        // Raised under the service gate; subscribers must not call back in.
        StatusChanged?.Invoke(this, EventArgs.Empty);
    }

    private static string ShortMessage(Exception error) => error switch
    {
        FileNotFoundException or DirectoryNotFoundException => "pair a browser first.",
        InvalidOperationException => error.Message,
        _ => "check the desktop identity and browser registration.",
    };

    public void Dispose()
    {
        SessionSecurity.Locked -= OnLocked;
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            StopLocked("Browser integration is disabled.");
        }
    }

}
