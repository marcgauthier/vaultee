using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Vaultee.BrowserProtocol;

internal enum StatusFault
{
    None,
    DesktopPin,
    BrowserPin,
    Profile,
    Hello,
    InvalidPoint,
    ReflectedProof,
    Finished,
    Sequence,
    Replay,
    Pairing,
    WrongPairingSecret,
    PairingProof,
    PairingCommit,
    PairingRejected,
    PairingBadAck,
    PairingPublicationFailed,
    PairingDisconnect,
    EarlyData,
    CancelBeforeStatus,
}

internal static class StatusChannelTests
{
    internal static async Task RunAsync(StatusFault fault = StatusFault.None)
    {
        using var desktop = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var browser = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await RunAsync(fault, new Capture(), desktop, browser, RandomNumberGenerator.GetBytes(16));
    }

    internal static Task RejectExistingEndpointAsync()
    {
        if (!OperatingSystem.IsWindows())
            return Task.CompletedTask;

        string pipeName = "Vaultee.Browser.Test." + Guid.NewGuid().ToString("N");
        using var existing = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 2);
        try { using var unexpected = WindowsStatusPipe.Create(pipeName); }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 5) { return Task.CompletedTask; }
        throw new InvalidOperationException("A pre-existing pipe endpoint was accepted.");
    }

    internal static async Task ReplayAsync()
    {
        using var desktop = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var browser = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var capture = new Capture();
        byte[] profile = RandomNumberGenerator.GetBytes(16);
        await RunAsync(StatusFault.None, capture, desktop, browser, profile);
        await RunAsync(StatusFault.Replay, capture, desktop, browser, profile);
    }

    private static async Task RunAsync(StatusFault fault, Capture capture, ECDsa desktopIdentity, ECDsa independentBrowserIdentity,
        byte[] profile)
    {
        const string extensionId = "abcdefghijklmnopabcdefghijklmnop";
        string pipeName = "Vaultee.Browser.Test." + Guid.NewGuid().ToString("N");
        const PipeOptions options = PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly;
        using var server = OperatingSystem.IsWindows()
            ? WindowsStatusPipe.Create(pipeName)
            : new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, options);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, options);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var serverLifetime = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        using var clientLifetime = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        await Task.WhenAll(server.WaitForConnectionAsync(deadline.Token), client.ConnectAsync(deadline.Token));
        if (OperatingSystem.IsWindows())
            WindowsStatusPipe.RequireClientSession(server);

        ECDsa browserIdentity = fault == StatusFault.ReflectedProof ? desktopIdentity : independentBrowserIdentity;
        using var otherIdentity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        bool testCommit = fault is StatusFault.PairingCommit or StatusFault.PairingRejected or StatusFault.PairingBadAck or
            StatusFault.PairingPublicationFailed or StatusFault.PairingDisconnect;
        bool pairing = testCommit || fault is StatusFault.Pairing or StatusFault.WrongPairingSecret or StatusFault.PairingProof;
        var clientPeer = new StatusPeer(extensionId, profile,
            pairing ? [] : StatusChannel.EncodePoint((fault == StatusFault.DesktopPin ? otherIdentity : desktopIdentity).ExportParameters(false)));
        var serverPeer = new StatusPeer(extensionId, fault == StatusFault.Profile ? RandomNumberGenerator.GetBytes(16) : profile,
            pairing ? [] : StatusChannel.EncodePoint((fault == StatusFault.BrowserPin ? otherIdentity : browserIdentity).ExportParameters(false)));

        byte[]? serverSecret = pairing ? RandomNumberGenerator.GetBytes(16) : null;
        byte[]? clientSecret = fault == StatusFault.WrongPairingSecret ? RandomNumberGenerator.GetBytes(16) : serverSecret?.ToArray();
        try
        {
            int serverDataFrames = 0;
            int clientDataFrames = 0;
            bool approved = false;
            bool committed = false;
            bool promptCanceled = false;
            BrowserAdmission? Admit(BrowserHello hello)
            {
                if (!hello.IsPairing || hello.ExtensionId != extensionId || !hello.ProfileId.AsSpan().SequenceEqual(profile))
                    return null;
                return new BrowserAdmission(null, serverSecret,
                    async (authenticated, token) =>
                    {
                        token.ThrowIfCancellationRequested();
                        byte[] browserPoint = StatusChannel.EncodePoint(browserIdentity.ExportParameters(false));
                        if (!authenticated.PublicPoint.AsSpan().SequenceEqual(browserPoint))
                            throw new InvalidOperationException("Approval received an unexpected authenticated point.");
                        approved = true;
                        if (fault == StatusFault.PairingDisconnect)
                        {
                            clientLifetime.Cancel();
                            try { await Task.Delay(Timeout.InfiniteTimeSpan, token); }
                            finally { promptCanceled = token.IsCancellationRequested; }
                        }
                        return fault != StatusFault.PairingRejected;
                    },
                    (_, token) =>
                    {
                        token.ThrowIfCancellationRequested();
                        if (!approved) throw new InvalidOperationException("Commit ran before approval.");
                        if (fault == StatusFault.PairingPublicationFailed) throw new IOException("Synthetic publication failure.");
                        committed = true;
                    });
            }

            Task<bool> serverTask = RunPeer(server, desktopIdentity, serverPeer, true,
                new TestOutput(server, frame =>
                {
                    if (frame["kind"]?.GetValue<string>() == "data") serverDataFrames++;
                    ModifyServer(frame, capture);
                }), serverLifetime.Token, serverSecret, testCommit ? Admit : null);
            Task<bool> clientTask = RunPeer(client, browserIdentity, clientPeer, false,
                new TestOutput(client, frame =>
                {
                    if (frame["kind"]?.GetValue<string>() == "data")
                    {
                        clientDataFrames++;
                        if (fault == StatusFault.CancelBeforeStatus) serverLifetime.Cancel();
                    }
                    ModifyClient(frame, fault, capture);
                }), clientLifetime.Token, clientSecret, completeTestPairing: testCommit);

            bool[] outcomes = await Task.WhenAll(serverTask, clientTask);
            bool expectedSuccess = fault is StatusFault.None or StatusFault.Pairing or StatusFault.PairingCommit;
            if (outcomes.Any(success => success != expectedSuccess))
                throw new InvalidOperationException($"Unexpected status exchange result for {fault}.");
            if (testCommit)
            {
                int expectedFrames = fault switch
                {
                    StatusFault.PairingCommit => 2,
                    StatusFault.PairingRejected or StatusFault.PairingDisconnect => 0,
                    _ => 1,
                };
                if (!approved || committed != expectedSuccess || serverDataFrames != expectedFrames ||
                    serverSecret!.Any(value => value != 0) ||
                    (fault == StatusFault.PairingDisconnect && (!promptCanceled || deadline.IsCancellationRequested)))
                    throw new InvalidOperationException($"Unexpected pairing publication result for {fault}.");
            }
            else if (serverDataFrames != (fault == StatusFault.None ? 1 : 0) || (pairing && clientDataFrames != 0))
                throw new InvalidOperationException($"Unexpected application output for {fault}.");
        }
        finally
        {
            if (serverSecret is not null) CryptographicOperations.ZeroMemory(serverSecret);
            if (clientSecret is not null) CryptographicOperations.ZeroMemory(clientSecret);
        }
    }

    private static async Task<bool> RunPeer(Stream pipe, ECDsa identity, StatusPeer profile, bool server,
        Stream output, CancellationToken cancellationToken, byte[]? pairingSecret,
        Func<BrowserHello, BrowserAdmission?>? admit = null, bool completeTestPairing = false)
    {
        try
        {
            await StatusChannel.RunAsync(pipe, output, server, identity, profile, cancellationToken, pairingSecret,
                admit, completeTestPairing);
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or CryptographicException)
        {
            return false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        finally
        {
            await pipe.DisposeAsync();
        }
    }

    private static void ModifyServer(JsonObject frame, Capture capture)
    {
        if (frame["kind"]?.GetValue<string>() == "proof")
            capture.ResponderProof = frame["b"]!.GetValue<string>();
    }

    private static void ModifyClient(JsonObject frame, StatusFault fault, Capture capture)
    {
        switch (frame["kind"]?.GetValue<string>(), fault)
        {
            case ("hello", StatusFault.Hello):
                using (var replacement = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
                    ReplaceEphemeral(frame, StatusChannel.EncodePoint(replacement.ExportParameters(false)));
                break;
            case ("hello", StatusFault.InvalidPoint):
                var point = new byte[65];
                point[0] = 4;
                ReplaceEphemeral(frame, point);
                break;
            case ("hello", StatusFault.EarlyData):
                frame.Remove("b");
                frame["kind"] = "data";
                frame["sid"] = "AAAAAAAAAAAAAAAAAAAAAA";
                frame["seq"] = "0";
                frame["ct"] = "AA";
                frame["tag"] = "AAAAAAAAAAAAAAAAAAAAAA";
                break;
            case ("proof", StatusFault.ReflectedProof):
                frame["b"] = capture.ResponderProof ?? throw new InvalidOperationException("Missing responder proof.");
                break;
            case ("proof", StatusFault.PairingProof):
                frame["b"] = ChangeCharacter(frame["b"]!.GetValue<string>(), 100);
                break;
            case ("finished", StatusFault.Finished):
                frame["tag"] = ChangeCharacter(frame["tag"]!.GetValue<string>(), 0);
                break;
            case ("data", StatusFault.Sequence):
                frame["seq"] = "1";
                break;
            case ("data", StatusFault.PairingBadAck) when frame["seq"]!.GetValue<string>() == "1":
                frame["tag"] = ChangeCharacter(frame["tag"]!.GetValue<string>(), 0);
                break;
            case ("data", StatusFault.Replay):
                JsonObject prior = capture.Request ?? throw new InvalidOperationException("Missing previous request.");
                // Retarget the previous ciphertext to the current sid. Its traffic key and AAD no longer match.
                frame["ct"] = prior["ct"]!.DeepClone();
                frame["tag"] = prior["tag"]!.DeepClone();
                break;
            case ("data", StatusFault.None):
                capture.Request = (JsonObject)frame.DeepClone();
                break;
        }
    }

    private static string ChangeCharacter(string text, int offset) =>
        text[..offset] + (text[offset] == 'A' ? 'B' : 'A') + text[(offset + 1)..];

    private static void ReplaceEphemeral(JsonObject frame, byte[] replacement)
    {
        byte[] hello = StatusChannel.Decode(frame["b"]!.GetValue<string>(), 211);
        replacement.CopyTo(hello, 114);
        frame["b"] = StatusChannel.Encode(hello);
    }

    private sealed class Capture
    {
        internal string? ResponderProof { get; set; }
        internal JsonObject? Request { get; set; }
    }

    private sealed class TestOutput(Stream destination, Action<JsonObject> change) : Stream
    {
        // BrowserFrame writes the prefix and JSON body separately. Reframe the changed body.
        private bool _body;

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _body = !_body;
            if (_body)
                return;

            var frame = JsonNode.Parse(buffer.Span)!.AsObject();
            change(frame);
            await Vaultee.BrowserProtocol.BrowserFrame.WriteAsync(destination,
                System.Text.Encoding.UTF8.GetBytes(frame.ToJsonString()), cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => destination.FlushAsync(cancellationToken);
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
