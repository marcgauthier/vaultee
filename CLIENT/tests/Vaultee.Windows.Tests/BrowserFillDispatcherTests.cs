using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserFillDispatcherTests
{
    private const string Extension = "abcdefghijklmnopabcdefghijklmnop";
    private const string Profile = "1234567890abcdef1234567890abcdef";

    internal static void Register()
    {
        TestRunner.Add("browser-dispatch/encrypted-fill-after-trusted-approval", () => Run("success"));
        TestRunner.Add("browser-dispatch/decline-never-opens-record", () => Run("decline"));
        TestRunner.Add("browser-dispatch/revoke-during-approval", () => Run("revoke"));
        TestRunner.Add("browser-dispatch/wrong-pin-never-sends-fill", () => Run("wrong-pin"));
        TestRunner.Add("browser-dispatch/policy-change-after-encryption", () => Run("policy"));
        TestRunner.Add("browser-dispatch/connection-cancel-closes-record-pin-dialog", () => Run("pin-cancel"));
    }

    private static IEnumerable<Control> Descendants(Control parent) => parent.Controls.Cast<Control>()
        .SelectMany(child => new[] { child }.Concat(Descendants(child)));

    private static void Run(string mode)
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("The fill dispatcher requires an interactive Windows test desktop.");
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        fixture.Controller.Settings.PinCacheMinutes = 0;
        fixture.Add("Demo");
        byte[] before = fixture.Disk();
        using var owner = new Form { Text = "Vaultee synthetic dispatcher owner", ClientSize = new Size(300, 200) };
        owner.Show();
        owner.Activate();
        Application.DoEvents();
        using var ui = new BrowserUiDispatcher(owner);
        using var operation = SessionSecurity.BeginOperation();
        string vault = fixture.Controller.Store.Load().Identity.VaultId;
        using var identity = BrowserDesktopIdentity.CreateSoftware(Path.Combine(fixture.DirectoryPath, "browser-integration"), true);
        using var trust = identity.OpenTrust(vault);
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] serverPoint = StatusChannel.EncodePoint(serverKey.ExportParameters(false));
        byte[] clientPoint = StatusChannel.EncodePoint(clientKey.ExportParameters(false));
        trust.BeginPairing(Extension, Profile, Convert.ToHexString(clientPoint).ToLowerInvariant(), "Synthetic Chrome");
        trust.CommitPairing(Profile);
        using var authorization = trust.AcquireAuthorization(Extension, Profile, Convert.ToHexString(clientPoint).ToLowerInvariant());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var connection = new CancellationTokenSource();
        using var combined = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, connection.Token);
        var selection = AppController.CreateBrowserSelection(vault, combined.Token);
        string name = "Vaultee.Dispatch.Test." + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var recording = new RecordingStream(server);
        bool policy = true;
        bool approvalReached = false;
        int prompts = 0;
        fixture.Controller.PinPrompt = _ =>
        {
            prompts++;
            if (mode is "pin-cancel" or "success")
            {
                using var pin = new PinDialog(PinDialogMode.Access, "Demo");
                pin.Shown += (_, _) =>
                {
                    if (mode == "pin-cancel") connection.Cancel();
                    else UiWorkflowTests.TypePin(Descendants(pin).OfType<SecurePinField>().Single(), "123456");
                };
                Assert.Equal(mode == "pin-cancel" ? DialogResult.Cancel : DialogResult.OK, pin.ShowDialog(owner));
                return pin.TakeResult();
            }
            return SecretBuffer.FromText(mode == "wrong-pin" ? "654321" : "123456");
        };
        bool Confirm(BrowserLoginApproval approval, CancellationToken token)
        {
            approvalReached = true;
            Assert.False(owner.InvokeRequired, "Authorization ran outside the owner UI thread.");
            if (mode == "decline") return false;
            if (mode == "revoke") { trust.Revoke(Profile); return true; }
            if (mode != "success") return true;
            using var timer = new System.Windows.Forms.Timer { Interval = 20 };
            timer.Tick += (_, _) =>
            {
                var dialog = owner.OwnedForms.OfType<BrowserFillApprovalForm>().SingleOrDefault();
                if (dialog is null || !dialog.Visible) return;
                timer.Stop();
                Descendants(dialog).OfType<Button>().Single(button => button.Name == "AllowFill").PerformClick();
            };
            timer.Start();
            return BrowserFillApprovalForm.Confirm(owner, approval, authorization.Peer.Label, Extension, token);
        }

        byte[] lookup = [2, .. new byte[16], 0, 0, 0, 7, 3, .. "abc"u8, 0, 20, .. "https://example.test"u8];
        byte[] selected = [.. lookup, .. new byte[16]];
        selected[0] = 3;
        selected[1] = 1;
        var selectedRequest = LoginSelectionWire.DecodeRequest(selected);
        byte[] expected = new byte[LoginFillWire.EncodedLength("synthetic-user", "synthetic-password"u8)];
        LoginFillWire.EncodeResponse(selectedRequest, "synthetic-user", "synthetic-password"u8, expected);
        Task accepted = server.WaitForConnectionAsync(combined.Token);
        Task serve = Task.Run(async () =>
        {
            await accepted;
            await StatusChannel.RunAsync(recording, recording, true, serverKey,
                new StatusPeer(Extension, Convert.FromHexString(Profile), clientPoint), combined.Token,
                admit: _ => new BrowserAdmission(clientPoint, null, LookupLogins: (request, _) =>
                {
                    var matches = fixture.Controller.FindBrowserLogins(selection, new(request.TabId, 0, request.DocumentId, request.Origin));
                    return ValueTask.FromResult<IReadOnlyList<LoginLookupChoice>>(matches.Select(match => new LoginLookupChoice(match.Handle, match.Name, match.Username)).ToArray());
                }, SelectLogin: (_, _) => ValueTask.CompletedTask, AuthorizationLifetime: authorization.Token),
                testSelectedResponse: async (request, protector, token) =>
                {
                    using var wrapper = new BrowserResponseProtector(plain =>
                    {
                        var frame = protector.Protect(plain);
                        if (mode == "policy") policy = false;
                        return frame;
                    }, token);
                    await BrowserFillDispatcher.RunAsync(fixture.Controller, trust, authorization, selection, request,
                        wrapper, ui, Confirm, () => { if (!policy) throw new InvalidOperationException("Synthetic machine policy denied."); },
                        recording, combined.Token);
                });
        });
        // The selection ID (bytes 1..16) is stable; the lookup callback below
        // only fills in the trailing handle bytes.
        byte[] completionAck = [4, .. selected.AsSpan(1, 16), 0];
        Task receive = Task.Run(async () =>
        {
            await client.ConnectAsync(combined.Token);
            await StatusChannel.RunAsync(client, client, false, clientKey,
                new StatusPeer(Extension, Convert.FromHexString(Profile), serverPoint), combined.Token,
                testExchange: (lookup, []), testResponse: response =>
                {
                    Assert.Equal(1, (int)response[17]);
                    response.AsSpan(18, 16).CopyTo(selected.AsSpan(selected.Length - 16));
                }, testSelection: (selected, expected, 1), testCompletionAck: completionAck);
        });
        Task all = Task.WhenAll(serve, receive);
        var elapsed = Stopwatch.StartNew();
        try
        {
            while (!all.IsCompleted && elapsed.Elapsed < TimeSpan.FromSeconds(35)) { Application.DoEvents(); Thread.Sleep(1); }
            Assert.True(all.IsCompleted, "The dispatcher did not finish within its test deadline.");
            if (mode == "success") all.GetAwaiter().GetResult();
            else
            {
                Assert.True(serve.IsFaulted || serve.IsCanceled, "The invalidated fill was accepted by the server.");
                Assert.True(receive.IsFaulted || receive.IsCanceled, "The browser received a fill after authorization failed.");
                try { all.GetAwaiter().GetResult(); }
                catch (Exception error) when (error is OperationCanceledException or IOException or InvalidDataException or InvalidOperationException or VaultPinException) { }
            }
            Assert.True(approvalReached, "The dispatcher test did not reach trusted approval.");
            Assert.Equal(mode is "decline" or "revoke" ? 0 : 1, prompts);
            Assert.Equal(0, fixture.Controller.Lease.ActiveCount);
            Assert.True(recording.Bytes.AsSpan().IndexOf("synthetic-password"u8) < 0, "A plaintext password entered the native transport.");
            fixture.Unchanged(before);
        }
        finally
        {
            connection.Cancel();
            deadline.Cancel();
            CryptographicOperations.ZeroMemory(expected);
            selection.Invalidate();
        }
    }

    private sealed class RecordingStream(Stream inner) : Stream
    {
        private readonly MemoryStream captured = new();
        internal byte[] Bytes => captured.ToArray();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) { captured.Write(buffer, offset, count); inner.Write(buffer, offset, count); }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) { captured.Write(buffer.Span); return inner.WriteAsync(buffer, cancellationToken); }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
    }
}
