using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

[assembly: InternalsVisibleTo("Vaultee.BrowserProtocol.Tests")]
[assembly: InternalsVisibleTo("Vaultee.Windows.Tests")]

namespace Vaultee.BrowserProtocol;

// Bounded authenticated status or lookup/selection exchange. No vault dependency.
public static class StatusChannel
{
    internal const int PointLength = 65;
    private const byte Initiator = 1;
    private const byte Responder = 2;
    private const byte Normal = 1;
    private const byte Pairing = 2;
    private const int ProfileOffset = 33;
    private const int ClientIdentityOffset = 49;
    private const int ServerIdentityOffset = 17;
    private const int NonceLength = 32;
    private static readonly byte[] StatusRequest = [1];
    private static readonly byte[] StatusResponse = [129];
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public static Task RespondAsync(Stream transport, byte[] identityPoint, Func<byte[], byte[]> signResponderProof,
        Func<BrowserHello, BrowserAdmission?> admit, CancellationToken cancellationToken) =>
        RunCoreAsync(transport, transport, true, identityPoint, signResponderProof, null, cancellationToken, null, admit);

    internal static Task RunAsync(Stream input, Stream output, bool server, ECDsa identity,
        StatusPeer peer, CancellationToken cancellationToken, byte[]? pairingSecret = null,
        Func<BrowserHello, BrowserAdmission?>? admit = null, bool completeTestPairing = false,
        (byte[] Request, byte[] Response)? testExchange = null, Action<byte[]>? testResponse = null,
        (byte[] Request, byte[] Response, ulong Sequence)? testSelection = null,
        Func<LoginSelectionRequest, BrowserResponseProtector, CancellationToken, Task>? testSelectedResponse = null,
        byte[]? testCompletionAck = null, TimeSpan? testAckTimeout = null,
        byte[]? testExchangeAck = null, ulong testCompletionSequence = 2) =>
        RunCoreAsync(input, output, server, EncodePoint(identity.ExportParameters(false)),
            transcript => SignProof(identity, server ? Responder : Initiator, transcript), peer, cancellationToken,
            pairingSecret, admit, completeTestPairing, testExchange, testResponse, testSelection, testSelectedResponse,
            testCompletionAck, testAckTimeout, testExchangeAck, testCompletionSequence);

    private static async Task RunCoreAsync(Stream input, Stream output, bool server, byte[] ownIdentity,
        Func<byte[], byte[]> signProof, StatusPeer? peer, CancellationToken cancellationToken, byte[]? pairingSecret,
        Func<BrowserHello, BrowserAdmission?>? admit, bool completeTestPairing = false,
        (byte[] Request, byte[] Response)? testExchange = null, Action<byte[]>? testResponse = null,
        (byte[] Request, byte[] Response, ulong Sequence)? testSelection = null,
        Func<LoginSelectionRequest, BrowserResponseProtector, CancellationToken, Task>? testSelectedResponse = null,
        byte[]? testCompletionAck = null, TimeSpan? testAckTimeout = null,
        byte[]? testExchangeAck = null, ulong testCompletionSequence = 2)
    {
        if (ownIdentity.Length != PointLength || ownIdentity[0] != 4) throw Rejected();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lifetime.CancelAfter(TimeSpan.FromSeconds(10));
        CancellationToken token = lifetime.Token;
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] ownEphemeral = EncodePoint(ephemeral.ExportParameters(false));
        byte[] ownNonce = RandomNumberGenerator.GetBytes(NonceLength);
        byte[] clientHello;
        byte[] serverHello;
        BrowserHello? hello = null;
        BrowserAdmission? admission = null;
        bool pairing;

        using var secretOwner = new PairingSecretOwner();
        using var authorization = new AuthorizationCancellation();
        if (server)
        {
            clientHello = await ReadHandshake(input, "hello", ClientIdentityOffset + 2 * PointLength + NonceLength, token);
            byte mode = clientHello[0];
            if (mode is not (Pairing or Normal)) throw Rejected();
            pairing = mode == Pairing;
            string extensionId = Encoding.ASCII.GetString(clientHello, 1, 32);
            if (!extensionId.All(ch => ch is >= 'a' and <= 'p')) throw Rejected();
            hello = new BrowserHello(extensionId, clientHello[ProfileOffset..ClientIdentityOffset],
                clientHello[ClientIdentityOffset..(ClientIdentityOffset + PointLength)], pairing);
            if (admit is not null)
            {
                token.ThrowIfCancellationRequested();
                admission = admit(hello) ?? throw Rejected();
                authorization.Link(admission.AuthorizationLifetime, lifetime);
                token.ThrowIfCancellationRequested();
                pairingSecret = secretOwner.Bytes = admission.PairingSecret;
                if (pairing
                    ? pairingSecret is not { Length: 16 } || admission.PinnedPoint is not null ||
                        admission.ApproveAsync is null || admission.Commit is null
                    : pairingSecret is not null || admission.PinnedPoint is not { Length: PointLength } ||
                        !hello.PublicPoint.AsSpan().SequenceEqual(admission.PinnedPoint))
                    throw Rejected();
            }
            else if (peer is null || extensionId != peer.ExtensionId || !hello.ProfileId.AsSpan().SequenceEqual(peer.ProfileId) ||
                (pairing ? pairingSecret is not { Length: 16 } : pairingSecret is not null ||
                    !hello.PublicPoint.AsSpan().SequenceEqual(peer.PinnedIdentity)))
                throw Rejected();

            serverHello = [mode, .. RandomNumberGenerator.GetBytes(16), .. ownIdentity, .. ownEphemeral, .. ownNonce];
            await WriteHandshake(output, "hello", serverHello, token);
        }
        else
        {
            if (peer is null) throw Rejected();
            pairing = pairingSecret is not null;
            if (pairing ? pairingSecret!.Length != 16 || peer.PinnedIdentity.Length != 0 : peer.PinnedIdentity.Length != PointLength)
                throw Rejected();
            byte mode = pairing ? Pairing : Normal;
            clientHello = [mode, .. Encoding.ASCII.GetBytes(peer.ExtensionId), .. peer.ProfileId, .. ownIdentity, .. ownEphemeral, .. ownNonce];
            await WriteHandshake(output, "hello", clientHello, token);
            serverHello = await ReadHandshake(input, "hello", ServerIdentityOffset + 2 * PointLength + NonceLength, token);
            if (serverHello[0] != mode ||
                (!pairing && !serverHello.AsSpan(ServerIdentityOffset, PointLength).SequenceEqual(peer.PinnedIdentity)))
                throw Rejected();
        }

        byte[] sid = serverHello[1..ServerIdentityOffset];
        byte[] transcript = SHA256.HashData([.. Domain("hello"), .. clientHello, .. serverHello]);
        using var remoteEphemeral = ImportAgreementPoint(server
            ? DecodePoint(clientHello.AsSpan(ClientIdentityOffset + PointLength, PointLength))
            : DecodePoint(serverHello.AsSpan(ServerIdentityOffset + PointLength, PointLength)));
        using var remotePublic = remoteEphemeral.PublicKey;
        using var verifier = ImportSigningPoint(DecodePoint(server
            ? clientHello.AsSpan(ClientIdentityOffset, PointLength)
            : serverHello.AsSpan(ServerIdentityOffset, PointLength)));
        int proofLength = pairing ? 96 : 64;
        byte[] responderProof;
        byte[] initiatorProof;
        if (server)
        {
            responderProof = MakeProof(signProof(transcript), Responder, transcript, pairingSecret);
            await WriteHandshake(output, "proof", responderProof, token);
            initiatorProof = await ReadHandshake(input, "proof", proofLength, token);
            VerifyProof(verifier, Initiator, transcript, initiatorProof, pairingSecret);
        }
        else
        {
            responderProof = await ReadHandshake(input, "proof", proofLength, token);
            VerifyProof(verifier, Responder, transcript, responderProof, pairingSecret);
            initiatorProof = MakeProof(signProof(transcript), Initiator, transcript, pairingSecret);
            await WriteHandshake(output, "proof", initiatorProof, token);
        }

        byte[] transcriptHash = SHA256.HashData([.. Domain("transcript"), .. transcript, .. responderProof, .. initiatorProof]);
        byte[] prk = new byte[32];
        try
        {
            byte[] rawSecret = ephemeral.DeriveRawSecretAgreement(remotePublic);
            try
            {
                if (rawSecret.Length != 32)
                    throw Rejected();
                ExtractSessionKey(rawSecret, transcriptHash, pairingSecret, prk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawSecret);
            }

            using var client = new DirectionKeys(prk, Initiator);
            using var desktop = new DirectionKeys(prk, Responder);
            CryptographicOperations.ZeroMemory(prk);

            await Confirm(input, output, server, sid, transcriptHash, client, desktop, token);
            if (pairing)
            {
                secretOwner.Clear();
                admission?.PairingConfirmed?.Invoke();
                if (admission is not null || completeTestPairing)
                    await ExchangePairing(input, output, server, sid, client, desktop, hello, admission, cancellationToken);
            }
            else if (server)
            {
                if (admission is null || !admission.HasApplicationCommands)
                {
                    await client.Expect(input, sid, confirmation: false, StatusRequest, token);
                    await desktop.Send(output, sid, confirmation: false, StatusResponse, token);
                }
                else
                {
                    byte[] payload = await client.Receive(input, sid, confirmation: false, BrowserCommandWire.MaxRequest, token);
                    try
                    {
                        if (payload.AsSpan().SequenceEqual(StatusRequest))
                            await desktop.Send(output, sid, confirmation: false, StatusResponse, token);
                        else if (payload is [2, ..] && admission.LookupLogins is { } lookup)
                        {
                            var request = LoginLookupWire.DecodeRequest(payload);
                            token.ThrowIfCancellationRequested();
                            var choices = await lookup(request, token);
                            byte[] response = LoginLookupWire.EncodeResponse(request, choices);
                            try
                            {
                                token.ThrowIfCancellationRequested();
                                await desktop.Send(output, sid, confirmation: false, response, token);
                            }
                            finally { CryptographicOperations.ZeroMemory(response); }
                            if (choices.Count > 0 && (admission.SelectLogin is not null || admission.UpdateLogin is not null))
                            {
                                // The handshake deadline ends here. The second frame is
                                // bounded by both the desktop connection lifetime and the
                                // one-use handle: op 3 selects for fill/review, op 7
                                // selects with a new password for update.
                                lifetime.CancelAfter(TimeSpan.FromSeconds(60));
                                byte[] second = await client.Receive(input, sid, false,
                                    BrowserCommandWire.MaxUpdateRequest, token, sequence: 1);
                                try
                                {
                                    if (second is [3, ..] && admission.SelectLogin is { } select)
                                    {
                                        var selection = LoginSelectionWire.DecodeRequest(second);
                                        if (selection.Context.Id.AsSpan().SequenceEqual(request.Id) ||
                                            selection.Context.TabId != request.TabId ||
                                            selection.Context.DocumentId != request.DocumentId ||
                                            selection.Context.Origin != request.Origin)
                                            throw Rejected();
                                        token.ThrowIfCancellationRequested();
                                        await select(selection, token);
                                        token.ThrowIfCancellationRequested();
                                        if (testSelectedResponse is null)
                                            await desktop.Send(output, sid, false,
                                                LoginSelectionWire.ReviewRequired(selection), token, sequence: 1);
                                        else
                                        {
                                            // Internal synthetic-client test hook. The public
                                            // responder never accepts or supplies this callback.
                                            using var protector = new BrowserResponseProtector(
                                                plain => desktop.Prepare(sid, false, plain, 1), token);
                                            await testSelectedResponse(selection, protector, token);
                                        }
                                        token.ThrowIfCancellationRequested();
                                        await ExpectCompletionAck(input, client, sid, selection.Context.Id, token,
                                            testAckTimeout ?? TimeSpan.FromSeconds(30), sequence: 2);
                                    }
                                    else if (second is [7, ..] && admission.UpdateLogin is { } update)
                                    {
                                        var updateRequest = BrowserCommandWire.DecodeUpdateRequest(second);
                                        if (updateRequest.Id.AsSpan().SequenceEqual(request.Id) ||
                                            updateRequest.Context.TabId != request.TabId ||
                                            updateRequest.Context.DocumentId != request.DocumentId ||
                                            updateRequest.Context.Origin != request.Origin)
                                            throw Rejected();
                                        token.ThrowIfCancellationRequested();
                                        byte status;
                                        try
                                        {
                                            status = await update(updateRequest, token);
                                        }
                                        finally { CryptographicOperations.ZeroMemory(updateRequest.NewPassword); }
                                        token.ThrowIfCancellationRequested();
                                        await desktop.Send(output, sid, false,
                                            BrowserCommandWire.EncodeUpdateResponse(updateRequest.Id, status), token, sequence: 1);
                                        token.ThrowIfCancellationRequested();
                                        await ExpectCompletionAck(input, client, sid, updateRequest.Id, token,
                                            testAckTimeout ?? TimeSpan.FromSeconds(30), sequence: 2);
                                    }
                                    else throw Rejected();
                                }
                                finally { CryptographicOperations.ZeroMemory(second); }
                            }
                        }
                        else if (payload is [5, ..] && admission.GeneratePassword is { } generate)
                        {
                            var request = BrowserCommandWire.DecodeGenerateRequest(payload);
                            token.ThrowIfCancellationRequested();
                            byte[] password = await generate(request, token);
                            try
                            {
                                byte[] response = BrowserCommandWire.EncodeGenerateResponse(request.Id, password);
                                try
                                {
                                    token.ThrowIfCancellationRequested();
                                    await desktop.Send(output, sid, confirmation: false, response, token);
                                }
                                finally { CryptographicOperations.ZeroMemory(response); }
                            }
                            finally { CryptographicOperations.ZeroMemory(password); }
                            token.ThrowIfCancellationRequested();
                            await ExpectCompletionAck(input, client, sid, request.Id, token,
                                testAckTimeout ?? TimeSpan.FromSeconds(30), sequence: 1);
                        }
                        else if (payload is [6, ..] && admission.SaveLogin is { } save)
                        {
                            var request = BrowserCommandWire.DecodeSaveRequest(payload);
                            try
                            {
                                token.ThrowIfCancellationRequested();
                                byte status = await save(request, token);
                                token.ThrowIfCancellationRequested();
                                await desktop.Send(output, sid, confirmation: false,
                                    BrowserCommandWire.EncodeSaveResponse(request.Id, status), token);
                            }
                            finally { CryptographicOperations.ZeroMemory(request.Password); }
                            token.ThrowIfCancellationRequested();
                            await ExpectCompletionAck(input, client, sid, request.Id, token,
                                testAckTimeout ?? TimeSpan.FromSeconds(30), sequence: 1);
                        }
                        // Op 7 never stands alone: updates select on a lookup
                        // connection at sequence 1 (see above).
                        else throw Rejected();
                    }
                    finally { CryptographicOperations.ZeroMemory(payload); }
                }
            }
            else
            {
                await client.Send(output, sid, confirmation: false, testExchange?.Request ?? StatusRequest, token);
                if (testResponse is null)
                    await desktop.Expect(input, sid, confirmation: false, testExchange?.Response ?? StatusResponse, token);
                else
                {
                    byte[] response = await desktop.Receive(input, sid, false, BrowserFrame.MaxPayloadBytes, token);
                    try { testResponse(response); }
                    finally { CryptographicOperations.ZeroMemory(response); }
                }
                if (testSelection is { } next)
                {
                    await client.Send(output, sid, false, next.Request, token, next.Sequence);
                    await desktop.Expect(input, sid, false, next.Response, token, sequence: 1);
                    if (testCompletionAck is not null)
                        await client.Send(output, sid, false, testCompletionAck, token, testCompletionSequence);
                }
                else if (testExchangeAck is not null)
                {
                    await client.Send(output, sid, false, testExchangeAck, token, testCompletionSequence);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    // Bounded post-response wait: after a selection response (desktop seq 1),
    // the browser acknowledges at seq 2 with its selection request ID and an
    // applied/not-applied result. Desktop waits ~30s, then closes. Missing,
    // invalid, replayed, or out-of-order acks close and discard; an already
    // delivered frame cannot be recalled.
    private static async Task ExpectCompletionAck(Stream input, DirectionKeys client, byte[] sid,
        byte[] requestId, CancellationToken token, TimeSpan timeout, ulong sequence)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(token);
        wait.CancelAfter(timeout);
        byte[] ack;
        try
        {
            ack = await client.Receive(input, sid, false, LoginCompletionWire.MaxRequest, wait.Token, sequence);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw Rejected();
        }
        try { LoginCompletionWire.DecodeAck(ack, requestId); }
        finally { CryptographicOperations.ZeroMemory(ack); }
    }

    private static async Task Confirm(Stream input, Stream output, bool server, byte[] sid,
        byte[] transcriptHash, DirectionKeys client, DirectionKeys desktop, CancellationToken token)
    {
        byte[] clientFinished = [.. transcriptHash, Initiator];
        byte[] serverFinished = [.. transcriptHash, Responder];
        if (server)
        {
            await client.Expect(input, sid, confirmation: true, clientFinished, token);
            await desktop.Send(output, sid, confirmation: true, serverFinished, token);
        }
        else
        {
            await client.Send(output, sid, confirmation: true, clientFinished, token);
            await desktop.Expect(input, sid, confirmation: true, serverFinished, token);
        }
    }

    private static async Task ExchangePairing(Stream input, Stream output, bool server, byte[] sid,
        DirectionKeys client, DirectionKeys desktop, BrowserHello? hello, BrowserAdmission? admission, CancellationToken cancellationToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lifetime.CancelAfter(TimeSpan.FromMinutes(2));
        var token = lifetime.Token;
        if (server)
        {
            await client.Expect(input, sid, false, [1], token);
            if (admission is null || !await ApproveWhileConnected(input, admission, hello!, token)) throw Rejected();
            token.ThrowIfCancellationRequested();
            await desktop.Send(output, sid, false, [2], token);
            await client.Expect(input, sid, false, [3], token, sequence: 1);
            token.ThrowIfCancellationRequested();
            admission.Commit!(hello!, token);
            token.ThrowIfCancellationRequested();
            await desktop.Send(output, sid, false, [4], token, sequence: 1);
        }
        else
        {
            await client.Send(output, sid, false, [1], token);
            await desktop.Expect(input, sid, false, [2], token);
            await client.Send(output, sid, false, [3], token, sequence: 1);
            await desktop.Expect(input, sid, false, [4], token, sequence: 1);
        }
    }

    private static async Task<bool> ApproveWhileConnected(Stream input, BrowserAdmission admission, BrowserHello hello,
        CancellationToken token)
    {
        using var approvalLifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var readLifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        var approval = admission.ApproveAsync!(hello, approvalLifetime.Token).AsTask();
        if (approval.IsCompleted) return await approval;

        // No traffic is expected until desktop approval has been sent. Any byte
        // or EOF at this step ends the exchange and cancels the pending prompt.
        Task<int> read = input.ReadAsync(new byte[1].AsMemory(), readLifetime.Token).AsTask();
        if (await Task.WhenAny(approval, read) == read)
        {
            approvalLifetime.Cancel();
            try { await approval; }
            catch (OperationCanceledException) when (approvalLifetime.IsCancellationRequested) { }
            await read;
            throw Rejected();
        }

        readLifetime.Cancel();
        try { await read; }
        catch (OperationCanceledException) when (readLifetime.IsCancellationRequested)
        {
            token.ThrowIfCancellationRequested();
            return await approval;
        }
        await approval;
        throw Rejected();
    }

    internal static byte[] EncodePoint(ECParameters point) => [4, .. point.Q.X!, .. point.Q.Y!];

    private static ECParameters DecodePoint(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length != PointLength || encoded[0] != 4)
            throw Rejected();
        return new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = encoded[1..33].ToArray(), Y = encoded[33..65].ToArray() },
        };
    }

    private static ECDiffieHellman ImportAgreementPoint(ECParameters point)
    {
        try { return ECDiffieHellman.Create(point); }
        catch (Exception error) when (error is CryptographicException or PlatformNotSupportedException) { throw Rejected(); }
    }

    private static ECDsa ImportSigningPoint(ECParameters point)
    {
        try { return ECDsa.Create(point); }
        catch (Exception error) when (error is CryptographicException or PlatformNotSupportedException) { throw Rejected(); }
    }

    private static byte[] Domain(string label) => Encoding.ASCII.GetBytes("Vaultee Browser v1/" + label + "\0");
    private static byte[] SignProof(ECDsa identity, byte role, byte[] transcript) =>
        identity.SignData([.. Domain("identity proof"), role, .. transcript], HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    private static byte[] MakeProof(byte[] signature, byte role, byte[] transcript, byte[]? pairingSecret)
    {
        if (signature.Length != 64) throw Rejected();
        if (pairingSecret is null)
            return signature;
        return [.. signature, .. PairingMac(pairingSecret, role, transcript, signature)];
    }

    private static void VerifyProof(ECDsa identity, byte role, byte[] transcript, byte[] proof, byte[]? pairingSecret)
    {
        ReadOnlySpan<byte> signature = proof.AsSpan(0, 64);
        if (pairingSecret is not null &&
            !CryptographicOperations.FixedTimeEquals(proof.AsSpan(64), PairingMac(pairingSecret, role, transcript, signature)))
            throw Rejected();

        byte[] signed = [.. Domain("identity proof"), role, .. transcript];
        if (!identity.VerifyData(signed, signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw Rejected();
    }

    private static byte[] PairingMac(byte[] secret, byte role, byte[] transcript, ReadOnlySpan<byte> signature)
    {
        Span<byte> key = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, key, transcript, [.. Domain("pairing proof key"), role]);
            return HMACSHA256.HashData(key, [.. Domain("pairing proof"), role, .. transcript, .. signature]);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static void ExtractSessionKey(byte[] rawSecret, byte[] transcriptHash, byte[]? pairingSecret, byte[] prk)
    {
        if (pairingSecret is null)
        {
            HKDF.Extract(HashAlgorithmName.SHA256, rawSecret, transcriptHash, prk);
            return;
        }

        Span<byte> salt = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, pairingSecret, salt, transcriptHash, Domain("pairing salt"));
            HKDF.Extract(HashAlgorithmName.SHA256, rawSecret, salt, prk);
        }
        finally { CryptographicOperations.ZeroMemory(salt); }
    }

    internal static string Encode(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] Decode(string? text, int length)
    {
        if (text is null || text.Length != (length * 4 + 2) / 3)
            throw Rejected();
        byte[] decoded = Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/')
            .PadRight((text.Length + 3) / 4 * 4, '='));
        if (decoded.Length != length || Encode(decoded) != text)
            throw Rejected();
        return decoded;
    }

    private static InvalidDataException Rejected() => new("Browser channel rejected the connection.");

    private static async Task<JsonDocument> Read(Stream input, string kind, CancellationToken token)
    {
        byte[] bytes = await BrowserFrame.ReadAsync(input, token) ?? throw Rejected();
        var json = JsonDocument.Parse(bytes);
        if (json.RootElement.GetProperty("kind").GetString() == kind)
            return json;
        json.Dispose();
        throw Rejected();
    }

    private static async Task<byte[]> ReadHandshake(Stream input, string kind, int size, CancellationToken token)
    {
        using var json = await Read(input, kind, token);
        return Decode(json.RootElement.GetProperty("b").GetString(), size);
    }

    private static ValueTask WriteHandshake(Stream output, string kind, byte[] body, CancellationToken token) =>
        Write(output, new { v = 1, kind, b = Encode(body) }, token);

    private static ValueTask Write<T>(Stream output, T value, CancellationToken token) =>
        BrowserFrame.WriteAsync(output, JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions), token);

    private sealed class DirectionKeys : IDisposable
    {
        private readonly byte _role;
        private readonly byte[] _confirmationKey = new byte[32];
        private readonly byte[] _confirmationNonce = new byte[12];
        private readonly byte[] _trafficKey = new byte[32];
        private readonly byte[] _trafficNonce = new byte[12];

        internal DirectionKeys(byte[] prk, byte role)
        {
            _role = role;
            try
            {
                Expand(prk, "confirmation key", _confirmationKey);
                Expand(prk, "confirmation nonce", _confirmationNonce);
                Expand(prk, "traffic key", _trafficKey);
                Expand(prk, "traffic nonce", _trafficNonce);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        private void Expand(byte[] prk, string label, byte[] output) =>
            HKDF.Expand(HashAlgorithmName.SHA256, prk, output, [.. Domain(label), _role]);

        private (byte[] Nonce, byte[] AssociatedData) FrameParameters(byte[] sid, bool confirmation, ulong sequence)
        {
            byte[] counter = new byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64BigEndian(counter, sequence);
            byte[] nonce = [.. confirmation ? _confirmationNonce : _trafficNonce];
            for (int i = 0; i < counter.Length; i++) nonce[i + 4] ^= counter[i];
            return (nonce, [.. Domain("frame"), _role, confirmation ? (byte)1 : (byte)2, .. sid, .. counter]);
        }

        internal async ValueTask Send(Stream output, byte[] sid, bool confirmation, byte[] plain, CancellationToken token, ulong sequence = 0)
        {
            using var frame = Prepare(sid, confirmation, plain, sequence);
            await frame.WriteOnceAsync(output, token).ConfigureAwait(false);
        }

        internal BrowserEncryptedFrame Prepare(byte[] sid, bool confirmation, ReadOnlySpan<byte> plain, ulong sequence)
        {
            if (sid.Length != 16 || plain.Length is 0 or > BrowserFrame.MaxPayloadBytes) throw Rejected();
            byte[] ciphertext = new byte[plain.Length];
            byte[] tag = new byte[16];
            try
            {
                using var aes = new AesGcm(confirmation ? _confirmationKey : _trafficKey, tag.Length);
                var (nonce, additionalData) = FrameParameters(sid, confirmation, sequence);
                aes.Encrypt(nonce, plain, ciphertext, tag, additionalData);
                return BrowserEncryptedFrame.TakeEncoded(JsonSerializer.SerializeToUtf8Bytes(new
                {
                    v = 1, kind = confirmation ? "finished" : "data", sid = Encode(sid),
                    seq = sequence.ToString(CultureInfo.InvariantCulture), ct = Encode(ciphertext), tag = Encode(tag),
                }, JsonOptions));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ciphertext);
                CryptographicOperations.ZeroMemory(tag);
            }
        }

        internal async Task Expect(Stream input, byte[] sid, bool confirmation, byte[] expected, CancellationToken token, ulong sequence = 0)
        {
            byte[] plaintext = await Receive(input, sid, confirmation, expected.Length, token, sequence);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(expected, plaintext)) throw Rejected();
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }

        internal async Task<byte[]> Receive(Stream input, byte[] sid, bool confirmation, int maxPayload, CancellationToken token, ulong sequence = 0)
        {
            using var json = await Read(input, confirmation ? "finished" : "data", token);
            var frame = json.RootElement;
            if (frame.GetProperty("sid").GetString() != Encode(sid) ||
                frame.GetProperty("seq").GetString() != sequence.ToString(CultureInfo.InvariantCulture))
                throw Rejected();
            string encoded = frame.GetProperty("ct").GetString()!;
            int size = encoded.Length * 3 / 4;
            if (size is <= 0 || size > maxPayload) throw Rejected();
            byte[] ciphertext = Decode(encoded, size);
            byte[] tag = Decode(frame.GetProperty("tag").GetString(), 16);
            byte[] plaintext = new byte[size];
            try
            {
                using var aes = new AesGcm(confirmation ? _confirmationKey : _trafficKey, tag.Length);
                var (nonce, additionalData) = FrameParameters(sid, confirmation, sequence);
                aes.Decrypt(nonce, ciphertext, tag, plaintext, additionalData);
                return plaintext;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw;
            }
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_confirmationKey);
            CryptographicOperations.ZeroMemory(_confirmationNonce);
            CryptographicOperations.ZeroMemory(_trafficKey);
            CryptographicOperations.ZeroMemory(_trafficNonce);
        }
    }

    private sealed class PairingSecretOwner : IDisposable
    {
        internal byte[]? Bytes { get; set; }

        internal void Clear()
        {
            if (Bytes is { } secret) CryptographicOperations.ZeroMemory(secret);
            Bytes = null;
        }

        public void Dispose() => Clear();
    }

    private sealed class AuthorizationCancellation : IDisposable
    {
        private CancellationTokenRegistration registration;
        internal void Link(CancellationToken token, CancellationTokenSource target) =>
            registration = token.Register(() => target.Cancel());
        public void Dispose() => registration.Dispose();
    }
}

/// <summary>Untrusted hello fields. Admission uses these only to select candidate trust.</summary>
public sealed record BrowserHello(string ExtensionId, byte[] ProfileId, byte[] PublicPoint, bool IsPairing);

/// <summary>Supply a pinned point for a normal connection or an owned secret and pairing publication callbacks.</summary>
/// <remarks>Approval must durably stage pending trust. Commit runs only after the verified peer acknowledges its durable pin.
/// The channel takes ownership of the secret array and clears it on exit.</remarks>
public sealed record BrowserAdmission(byte[]? PinnedPoint, byte[]? PairingSecret,
    Func<BrowserHello, CancellationToken, ValueTask<bool>>? ApproveAsync = null,
    Action<BrowserHello, CancellationToken>? Commit = null, Action? PairingConfirmed = null,
    Func<LoginLookupRequest, CancellationToken, ValueTask<IReadOnlyList<LoginLookupChoice>>>? LookupLogins = null,
    Func<LoginSelectionRequest, CancellationToken, ValueTask>? SelectLogin = null,
    CancellationToken AuthorizationLifetime = default,
    // Phase 3 command handlers. Each takes ownership discipline from the
    // channel: generate's returned password is cleared after encoding, and
    // save/update request passwords are cleared after the handler returns.
    // The product responder supplies none of these until the independent
    // protocol and release-path reviews pass; only synthetic tests opt in.
    Func<BrowserGenerateRequest, CancellationToken, ValueTask<byte[]>>? GeneratePassword = null,
    Func<BrowserSaveRequest, CancellationToken, ValueTask<byte>>? SaveLogin = null,
    Func<BrowserUpdateRequest, CancellationToken, ValueTask<byte>>? UpdateLogin = null)
{
    internal bool HasApplicationCommands =>
        LookupLogins is not null || GeneratePassword is not null || SaveLogin is not null || UpdateLogin is not null;
}

internal sealed class StatusPeer(string extensionId, byte[] profileId, byte[] pinnedIdentity)
{
    internal string ExtensionId { get; } = extensionId.Length == 32 && extensionId.All(ch => ch is >= 'a' and <= 'p')
        ? extensionId : throw new ArgumentException("Invalid Chromium extension ID.", nameof(extensionId));
    internal byte[] ProfileId { get; } = profileId.Length == 16 ? (byte[])profileId.Clone() : throw new ArgumentException("Invalid profile ID length.", nameof(profileId));
    internal byte[] PinnedIdentity { get; } = pinnedIdentity.Length is 0 or StatusChannel.PointLength
        ? (byte[])pinnedIdentity.Clone() : throw new ArgumentException("Invalid pinned identity length.", nameof(pinnedIdentity));
}
