using System.IO.Pipes;
using System.Security.Cryptography;
using Vaultee.BrowserProtocol;

internal static class LoginLookupWireTests
{
    private static readonly byte[] Request = [2, .. new byte[16], 0, 0, 0, 7, 3, .. "abc"u8, 0, 20, .. "https://example.test"u8];
    private static readonly byte[] Response = [130, .. new byte[16], 1, .. new byte[16], 0, 4, .. "Demo"u8, 0, 4, .. "user"u8];

    internal static Task ValidateCodecAsync()
    {
        var request = LoginLookupWire.DecodeRequest(Request);
        if (request.TabId != 7 || request.DocumentId != "abc" || request.Origin != "https://example.test" ||
            !LoginLookupWire.EncodeResponse(request, [new LoginLookupChoice(new string('0', 32), "Demo", "user")]).SequenceEqual(Response))
            throw new InvalidOperationException("Unexpected lookup encoding.");
        for (int length = 0; length < Request.Length; length++) Reject(Request.AsSpan(0, length));
        Reject([.. Request, 0]);
        byte[] malformed = (byte[])Request.Clone();
        malformed[22] = 0xff;
        Reject(malformed);
        malformed = (byte[])Request.Clone();
        malformed[17] = 0x80;
        Reject(malformed);
        byte[] selected = [.. Request, .. new byte[16]];
        selected[0] = 3;
        var selection = LoginSelectionWire.DecodeRequest(selected);
        if (selection.Handle != new string('0', 32) || selection.Context.DocumentId != "abc")
            throw new InvalidOperationException("Unexpected selection decoding.");
        for (int length = 0; length < selected.Length; length++)
        {
            try { LoginSelectionWire.DecodeRequest(selected.AsSpan(0, length)); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("Truncated selection accepted.");
        }
        var ackSelection = LoginSelectionWire.DecodeRequest(selected);
        byte[] ack = LoginCompletionWire.EncodeAck(ackSelection, applied: true);
        if (ack.Length != 18 || ack[0] != 4 || !LoginCompletionWire.DecodeAck(ack, ackSelection))
            throw new InvalidOperationException("Unexpected completion acknowledgment encoding.");
        if (LoginCompletionWire.DecodeAck(LoginCompletionWire.EncodeAck(ackSelection, applied: false), ackSelection))
            throw new InvalidOperationException("A not-applied acknowledgment decoded as applied.");
        foreach (byte[] bad in new[] { ack[..17], [.. ack, 0], [3, .. ack.AsSpan(1)], [4, .. new byte[16], 2] })
        {
            try { LoginCompletionWire.DecodeAck(bad, ackSelection); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("An invalid completion acknowledgment was accepted.");
        }
        return Task.CompletedTask;
    }

    private static void Reject(ReadOnlySpan<byte> request)
    {
        try { LoginLookupWire.DecodeRequest(request); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("An invalid lookup request was accepted.");
    }

    // Deterministic bounded-parser sweep: every truncation and every wrong
    // opcode byte must reject for each login codec. Opaque ID/handle bytes
    // are intentionally not mutated (any value there stays well-formed).
    internal static Task NegativeSweepAsync()
    {
        byte[] selected = [.. Request, .. new byte[16]];
        selected[0] = 3;
        var selection = LoginSelectionWire.DecodeRequest(selected);
        byte[] ack = LoginCompletionWire.EncodeAck(selection, applied: true);
        Sweep(Request, codec: 0, selection, validOpcode: 2);
        Sweep(selected, codec: 1, selection, validOpcode: 3);
        Sweep(ack, codec: 2, selection, validOpcode: 4);
        // Trailing bytes must also reject.
        RejectDecode([.. Request, 0], codec: 0, selection);
        RejectDecode([.. selected, 0], codec: 1, selection);
        RejectDecode([.. ack, 0], codec: 2, selection);
        return Task.CompletedTask;
    }

    private static void Sweep(byte[] valid, int codec, LoginSelectionRequest selection, byte validOpcode)
    {
        for (int length = 0; length < valid.Length; length++)
            RejectDecode(valid.AsSpan(0, length), codec, selection);
        for (int opcode = 0; opcode < 256; opcode++)
        {
            if (opcode == validOpcode) continue;
            byte[] mutated = (byte[])valid.Clone();
            mutated[0] = (byte)opcode;
            RejectDecode(mutated, codec, selection);
        }
    }

    private static void RejectDecode(ReadOnlySpan<byte> payload, int codec, LoginSelectionRequest selection)
    {
        try
        {
            if (codec == 0) LoginLookupWire.DecodeRequest(payload);
            else if (codec == 1) LoginSelectionWire.DecodeRequest(payload);
            else LoginCompletionWire.DecodeAck(payload, selection);
        }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("An invalid login codec message was accepted.");
    }

    internal static async Task ExchangeAsync(bool invalid = false, string? selectionFault = null)
    {
        const string extension = "abcdefghijklmnopabcdefghijklmnop";
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] clientPoint = StatusChannel.EncodePoint(clientKey.ExportParameters(false));
        byte[] serverPoint = StatusChannel.EncodePoint(serverKey.ExportParameters(false));
        byte[] profile = RandomNumberGenerator.GetBytes(16);
        string pipeName = "Vaultee.Lookup.Test." + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        await Task.WhenAll(server.WaitForConnectionAsync(token), client.ConnectAsync(token));

        int calls = 0;
        int selections = 0;
        bool select = selectionFault is not null;
        bool empty = selectionFault == "empty";
        // Server runs through the same authenticated path as RespondAsync; the
        // test-only ack timeout keeps the missing-ack case fast.
        var serve = StatusChannel.RunAsync(server, server, server: true, serverKey,
            new StatusPeer(extension, profile, clientPoint), token,
            admit: hello =>
            {
                if (hello.ExtensionId != extension || !hello.ProfileId.SequenceEqual(profile) || hello.IsPairing) return null;
                return new BrowserAdmission(clientPoint, null, LookupLogins: (request, _) =>
                {
                    if (request.TabId != 7 || request.DocumentId != "abc" || request.Origin != "https://example.test")
                        throw new InvalidOperationException("Unexpected authenticated lookup.");
                    calls++;
                    return ValueTask.FromResult<IReadOnlyList<LoginLookupChoice>>(
                        empty ? [] : [new LoginLookupChoice(new string('0', 32), "Demo", "user")]);
                }, SelectLogin: !select ? null : (request, _) =>
                {
                    if (request.Handle != new string('0', 32)) throw new InvalidDataException("Wrong handle.");
                    selections++;
                    return ValueTask.CompletedTask;
                });
            },
            testAckTimeout: selectionFault == "ack-missing" ? TimeSpan.FromMilliseconds(200) : null);
        byte[] next = [.. Request, .. new byte[16]];
        next[0] = 3;
        next[1] = 1;
        if (selectionFault == "request-id") next[1] = 0;
        if (selectionFault == "tab") next[20] = 8;
        if (selectionFault == "document") next[22] = (byte)'d';
        if (selectionFault == "origin") next[^17] = (byte)'z';
        if (selectionFault == "handle") next[^1] = 1;
        byte[] ack = [4, .. next.AsSpan(1, 16), 1];
        if (selectionFault == "ack-id") ack[1] ^= 1;
        if (selectionFault == "ack-result") ack[17] = 2;
        if (selectionFault == "ack-truncated") ack = ack[..17];
        var request = StatusChannel.RunAsync(client, client, server: false, clientKey,
            new StatusPeer(extension, profile, serverPoint), token,
            testExchange: (invalid ? [.. Request, 0] : Request, empty ? [130, .. new byte[16], 0] : Response),
            testSelection: !select || empty ? null : (next, [131, .. next.AsSpan(1, 16), 1], selectionFault == "replay" ? 0UL : 1UL),
            testCompletionAck: !select || empty || selectionFault is "replay" or "request-id" or "tab" or "document" or "origin" or "handle" || selectionFault == "ack-missing" ? null : ack);
        bool valid = !invalid && selectionFault is null or "valid" or "empty";
        if (valid)
        {
            await Task.WhenAll(serve, request);
            if (calls != 1) throw new InvalidOperationException("The lookup did not run once.");
            if (selections != (select && !empty ? 1 : 0)) throw new InvalidOperationException("Unexpected selection dispatch.");
            return;
        }

        try
        {
            await serve;
            throw new InvalidOperationException("The malformed authenticated request was accepted.");
        }
        catch (InvalidDataException) { }
        finally { server.Dispose(); }
        try { await request; }
        catch (Exception error) when (error is IOException or InvalidDataException)
        {
            if (calls == (select ? 1 : 0) && selections == 0) return;
        }
        // Completion-ack faults arrive after selection ran; the server must
        // reject while the client already holds its selection response.
        if (selectionFault is "ack-id" or "ack-result" or "ack-truncated" or "ack-missing" && calls == 1 && selections == 1)
            return;
        throw new InvalidOperationException("A malformed authenticated request reached the lookup handler.");
    }
}
