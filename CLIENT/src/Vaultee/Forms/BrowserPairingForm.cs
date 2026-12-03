using System.Reflection;
using System.Security.Cryptography;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Storage;
using Vaultee.Services;

namespace Vaultee.Forms;

internal sealed class BrowserPairingForm : SecretForm
{
    internal static readonly IReadOnlySet<string> DevelopmentIds = typeof(BrowserPairingForm).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Where(item => item.Key is "BrowserDevelopmentChromeId" or "BrowserDevelopmentEdgeId")
        .Select(item => item.Value)
        .OfType<string>()
        .Where(value => value.Length == 32 && value.All(ch => ch is >= 'a' and <= 'p'))
        .ToHashSet(StringComparer.Ordinal);

    private readonly AppController controller;
    private readonly IReadOnlySet<string> allowedIds;
    private readonly bool development;
    private readonly bool managementOnly;
    private readonly Label status = new() { AutoSize = true, MaximumSize = new Size(608, 0) };
    private readonly Label serviceStatus = new() { AutoSize = true, MaximumSize = new Size(608, 0) };
    private readonly Label hostStatus = new() { AutoSize = true, MaximumSize = new Size(608, 0) };
    private readonly Label code = new() { AutoSize = true, AccessibleName = "One-time browser pairing code" };
    private readonly Label fingerprint = new() { AutoSize = true, MaximumSize = new Size(608, 0) };
    private readonly Label peerDetails = new() { AutoSize = true, MaximumSize = new Size(608, 0) };
    private readonly TextBox peerLabel = new() { MaxLength = 32, Width = 320, AccessibleName = "Browser profile label" };
    private readonly Button approve = new() { Text = "Approve browser" };
    private readonly Button decline = new() { Text = "Decline" };
    private readonly Button start = new() { Text = "Create pairing code" };
    private readonly Button listen = new() { Text = "Listen for browser" };
    private readonly Button revoke = new() { Text = "Revoke selected browser" };
    private readonly Button revokeAll = new() { Text = "Revoke all browsers" };
    private readonly Button reset = new() { Text = "Reset browser trust" };
    private readonly Button stop = new() { Text = "Cancel browser operation", Enabled = false };
    private readonly Button installHost = new() { Text = "Install browser component" };
    private readonly Button repairHost = new() { Text = "Repair registration" };
    private readonly Button removeHost = new() { Text = "Remove browser component" };
    private readonly ListBox browsers = new() { Width = 600, Height = 90, AccessibleName = "Browser profiles" };
    private CancellationTokenSource? active;
    private TaskCompletionSource<string?>? decision;

    internal BrowserPairingForm(AppController controller)
    {
        this.controller = controller;
        if (BrowserIntegrationPolicy.ProductionIds.Count > 0)
        {
            allowedIds = BrowserIntegrationPolicy.ProductionIds;
            development = false;
        }
        else
        {
            allowedIds = DevelopmentIds;
            development = true;
        }
        managementOnly = allowedIds.Count == 0;
        FormAppearance.Initialize(this);
        Text = development ? "Vaultee browser integration development" : "Vaultee browser integration";
        ClientSize = new Size(656, 520);
        var body = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false,
            AutoScroll = true, Padding = new Padding(20),
        };
        var commands = FormAppearance.Actions();
        commands.Controls.AddRange([start, listen, stop]);
        var trustCommands = FormAppearance.Actions();
        trustCommands.Controls.AddRange([revoke, revokeAll, reset, new Button { Text = "Close", DialogResult = DialogResult.Cancel }]);
        var installCommands = FormAppearance.Actions();
        installCommands.Controls.AddRange([installHost, repairHost, removeHost]);
        var approvals = FormAppearance.Actions();
        approvals.Controls.AddRange([approve, decline]);
        body.Controls.AddRange([status, serviceStatus, hostStatus, fingerprint, code, peerDetails, peerLabel, approvals, browsers, commands, trustCommands, installCommands]);
        Controls.Add(body);
        FormAppearance.Heading(this, "Browser integration", development
            ? "Development pairing and encrypted status. Uses a TPM browser identity."
            : "Pair browsers and review encrypted requests. Credential release stays disabled pending independent security review.");
        status.Text = managementOnly
            ? "No store extension ID is authorized in this build (Phase 4). Pairing and listening are unavailable; trust management below still works."
            : "Choose Create pairing code. Then enter the code in the Vaultee extension.";
        start.Enabled = listen.Enabled = !managementOnly;
        SetApprovalVisible(false);
        Shown += (_, _) => { LoadPeers(); RefreshIntegrationStatus(); };
        start.Click += async (_, _) => await RunAsync(pair: true);
        listen.Click += async (_, _) => await RunAsync(pair: false);
        reset.Click += (_, _) => ChangeTrust(resetAll: true);
        revoke.Click += (_, _) => ChangeTrust(resetAll: false);
        revokeAll.Click += (_, _) => ChangeTrust(revokeAll: true);
        installHost.Click += (_, _) => ChangeInstall(mode: 0);
        repairHost.Click += (_, _) => ChangeInstall(mode: 1);
        removeHost.Click += (_, _) => ChangeInstall(mode: 2);
        stop.Click += (_, _) => active?.Cancel();
        approve.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(peerLabel.Text))
                decision?.TrySetResult(peerLabel.Text);
        };
        decline.Click += (_, _) => decision?.TrySetResult(null);
    }

    private bool SoftwarePermitted => !development && !BrowserIntegrationPolicy.IsHardwareIdentityRequired;

    private void RefreshIntegrationStatus()
    {
        if (IsDisposed) return;
        serviceStatus.Text = "Integration service: " + controller.BrowserService.StatusText;
        var (registered, manifest) = BrowserIntegrationPolicy.HostRegistration(development);
        hostStatus.Text = registered
            ? $"Native host ({(development ? "development" : "production")}): registered at {manifest}. Registration alone neither installs the extension nor enables integration."
            : $"Native host ({(development ? "development" : "production")}): not registered for this user. Pairing and requests need the registered host plus the installed extension.";
    }

    private async Task RunAsync(bool pair)
    {
        if (active is not null || allowedIds.Count == 0) return;
        using var lifetime = new CancellationTokenSource();
        active = lifetime;
        SetCommandState(false);
        controller.BrowserService.Stop();
        try
        {
            BrowserIntegrationPolicy.RequireAllowed();
            using var operation = SessionSecurity.BeginOperation();
            string vaultId = controller.Store.Load().Identity.VaultId;
            string directory = Path.Combine(controller.AppDirectory, "browser-integration");
            using var identity = pair && !File.Exists(Path.Combine(directory, "identity.dat"))
                ? EnrollIdentity(directory)
                : BrowserDesktopIdentity.Open(directory, softwarePermitted: SoftwarePermitted);
            using var trust = identity.OpenTrust(vaultId);
            fingerprint.Text = $"Desktop fingerprint {identity.Fingerprint.ToUpperInvariant()} ({identity.Protection})";
            if (pair)
            {
                await BrowserPairingSession.RunAsync(identity, trust, allowedIds, development,
                    value => code.Text = value, ApproveAsync, lifetime.Token, BrowserIntegrationPolicy.RequireAllowed);
                if (!IsDisposed) status.Text = "Browser pairing committed.";
            }
            else
            {
                status.Text = "Choose Check status or a login lookup in your paired browser.";
                await BrowserPairingSession.ServeStatusAsync(identity, trust, allowedIds, development, lifetime.Token,
                    BrowserIntegrationPolicy.RequireAllowed, controller, vaultId);
                if (!IsDisposed) status.Text = "Authenticated browser request completed.";
            }
            if (!IsDisposed) DisplayPeers(trust.GetPeers());
        }
        catch (Exception error) when (IsBrowserFailure(error))
        {
            if (!IsDisposed) status.Text = "Browser operation did not complete. Check the desktop identity and browser registration.";
        }
        finally
        {
            active = null;
            controller.BrowserService.Refresh();
            if (!IsDisposed)
            {
                ClearSecretControls();
                SetCommandState(true);
                RefreshIntegrationStatus();
            }
        }
    }

    private static BrowserDesktopIdentity EnrollIdentity(string directory) =>
        BrowserIntegrationPolicy.IsHardwareIdentityRequired
            ? BrowserDesktopIdentity.CreateTpm(directory)
            : BrowserDesktopIdentity.CreateSoftware(directory, softwarePermitted: true);

    private async ValueTask<string?> ApproveAsync(BrowserHello hello, CancellationToken token)
    {
        var completion = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        BeginInvoke(() =>
        {
            if (token.IsCancellationRequested || IsDisposed) return;
            decision = completion;
            code.Text = "";
            peerDetails.Text = $"Extension {hello.ExtensionId}\r\nBrowser fingerprint {Convert.ToHexString(SHA256.HashData(hello.PublicPoint))}";
            peerLabel.Text = "";
            SetApprovalVisible(true);
            peerLabel.Focus();
        });
        return await completion.Task.WaitAsync(token).ConfigureAwait(false);
    }

    private void LoadPeers()
    {
        try
        {
            using var scope = SessionSecurity.BeginOperation();
            string directory = Path.Combine(controller.AppDirectory, "browser-integration");
            if (!File.Exists(Path.Combine(directory, "identity.dat"))) return;
            using var identity = BrowserDesktopIdentity.Open(directory, softwarePermitted: SoftwarePermitted);
            using var trust = identity.OpenTrust(controller.Store.Load().Identity.VaultId);
            fingerprint.Text = $"Desktop fingerprint {identity.Fingerprint.ToUpperInvariant()} ({identity.Protection})";
            DisplayPeers(trust.GetPeers());
        }
        catch (Exception error) when (IsBrowserFailure(error))
        {
            status.Text = "Browser trust is unavailable. An explicit reset may be required.";
        }
    }

    private void ChangeTrust(bool resetAll = false, bool revokeAll = false)
    {
        if (active is not null || (!resetAll && !revokeAll && browsers.SelectedItem is not PeerRow)) return;
        string prompt = resetAll ? "Clear all paired browser trust?" : revokeAll ? "Revoke all paired browsers?" : "Revoke the selected browser?";
        if (MessageBox.Show(this, prompt, Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
            return;
        controller.BrowserService.Stop();
        try
        {
            using var scope = SessionSecurity.BeginOperation();
            string directory = Path.Combine(controller.AppDirectory, "browser-integration");
            string vaultId = controller.Store.Load().Identity.VaultId;
            using var identity = BrowserDesktopIdentity.Open(directory, softwarePermitted: SoftwarePermitted);
            if (resetAll)
                BrowserPairingStore.Reset(directory, vaultId, identity.Fingerprint);
            else
            {
                using var trust = identity.OpenTrust(vaultId);
                if (revokeAll)
                    trust.RevokeAll();
                else
                    trust.Revoke(((PeerRow)browsers.SelectedItem!).Peer.ProfileId);
            }
            LoadPeers();
            status.Text = resetAll ? "Browser trust cleared." : revokeAll ? "All browsers revoked." : "Browser revoked.";
        }
        catch (Exception error) when (IsBrowserFailure(error))
        {
            status.Text = "Browser trust could not be updated.";
        }
        finally
        {
            controller.BrowserService.Refresh();
            RefreshIntegrationStatus();
        }
    }

    private static bool IsBrowserFailure(Exception error) => error is IOException or InvalidDataException or
        CryptographicException or UnauthorizedAccessException or OperationCanceledException or InvalidOperationException or
        System.ComponentModel.Win32Exception or ArgumentException;

    private void DisplayPeers(IEnumerable<BrowserPeer> peers)
    {
        browsers.Items.Clear();
        foreach (var peer in peers) browsers.Items.Add(new PeerRow(peer));
    }

    private void ChangeInstall(int mode)
    {
        if (active is not null) return;
        string prompt = mode == 0 ? "Install the per-user browser relay and register it for this user?"
            : mode == 1 ? "Repair the browser registration, replacing any conflicting values?"
            : "Remove the per-user browser relay and its registrations? Pairings stay until revoked.";
        if (MessageBox.Show(this, prompt, Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK)
            return;
        controller.BrowserService.Stop();
        try
        {
            string? chromeId = development ? BrowserIntegrationPolicy.DevelopmentChromeId : BrowserIntegrationPolicy.ProductionChromeId;
            string? edgeId = development ? BrowserIntegrationPolicy.DevelopmentEdgeId : BrowserIntegrationPolicy.ProductionEdgeId;
            if (mode == 2)
            {
                BrowserHostInstaller.Uninstall(development);
                status.Text = "Browser component removed.";
            }
            else
            {
                if (chromeId is null || edgeId is null)
                    throw new InvalidOperationException("No authorized extension IDs exist in this build.");
                string? baseDirectory = Path.GetDirectoryName(Environment.ProcessPath);
                string source = baseDirectory is null ? "" : Path.Combine(baseDirectory, "Vaultee.BrowserHost.exe");
                if (mode == 0)
                {
                    BrowserHostInstaller.Install(source, chromeId, edgeId, development);
                    status.Text = "Browser component installed. Enable integration in Settings to use it.";
                }
                else
                {
                    BrowserHostInstaller.Repair(source, chromeId, edgeId, development);
                    status.Text = "Browser registration repaired.";
                }
            }
        }
        catch (Exception error) when (IsBrowserFailure(error) || error is FileNotFoundException)
        {
            status.Text = mode == 2 ? "Browser component could not be removed." : "Browser component could not be installed.";
        }
        finally
        {
            controller.BrowserService.Refresh();
            RefreshIntegrationStatus();
        }
    }

    private void SetCommandState(bool enabled)
    {
        start.Enabled = listen.Enabled = enabled && !managementOnly;
        revoke.Enabled = revokeAll.Enabled = reset.Enabled = enabled;
        installHost.Enabled = repairHost.Enabled = removeHost.Enabled = enabled;
        stop.Enabled = !enabled;
    }

    private void SetApprovalVisible(bool visible) => peerDetails.Visible = peerLabel.Visible = approve.Visible = decline.Visible = visible;

    protected override void ClearSecretControls()
    {
        code.Text = peerLabel.Text = peerDetails.Text = "";
        decision = null;
        SetApprovalVisible(false);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        active?.Cancel();
        ClearSecretControls();
        base.OnFormClosed(e);
    }

    private sealed record PeerRow(BrowserPeer Peer)
    {
        public override string ToString() => $"{Peer.Label} ({Peer.Status}) · {Peer.ExtensionId} · {Peer.ProfileId[^8..]}";
    }
}
