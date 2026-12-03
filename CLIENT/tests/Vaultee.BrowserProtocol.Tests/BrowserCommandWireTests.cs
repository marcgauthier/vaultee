using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Vaultee.BrowserProtocol;

internal static class BrowserCommandWireTests
{
    private static readonly byte[] Id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    private static readonly BrowserCommandContext Context = new(7, "abc", "https://example.test");
    private static readonly byte[] Password = "pAssword1234"u8.ToArray();

    internal static Task CodecAsync()
    {
        byte[] context = [0, 0, 0, 7, 3, .. "abc"u8, 0, 20, .. "https://example.test"u8];
        // Fixed cross-language vectors (mirrored in status-webcrypto.js).
        byte[] generateRequest = [5, .. Id, .. context, 24, 0x0F];
        var generate = BrowserCommandWire.DecodeGenerateRequest(generateRequest);
        if (generate.Length != 24 || generate.ClassMask != 0x0F || generate.Context != Context ||
            !BrowserCommandWire.EncodeGenerateRequest(generate).SequenceEqual(generateRequest))
            throw new InvalidOperationException("Unexpected generate encoding.");
        byte[] generateReply = [0x85, .. Id, 0, 0, 12, .. Password];
        if (!BrowserCommandWire.EncodeGenerateResponse(Id, Password).SequenceEqual(generateReply))
            throw new InvalidOperationException("Unexpected generate response encoding.");

        byte[] saveRequest = [6, .. Id, .. context, 0, 4, .. "Demo"u8, 0, 4, .. "user"u8, 0, 12, .. Password];
        var save = BrowserCommandWire.DecodeSaveRequest(saveRequest);
        byte[] saveEncoded = BrowserCommandWire.EncodeSaveRequest(save);
        try
        {
            if (save.Name != "Demo" || save.Username != "user" || !save.Password.SequenceEqual(Password) ||
                !saveEncoded.SequenceEqual(saveRequest))
                throw new InvalidOperationException("Unexpected save encoding.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(save.Password);
            CryptographicOperations.ZeroMemory(saveEncoded);
        }
        if (!BrowserCommandWire.EncodeSaveResponse(Id, 0).SequenceEqual([(byte)0x86, .. Id, (byte)0]) ||
            !BrowserCommandWire.EncodeSaveResponse(Id, 1).SequenceEqual([(byte)0x86, .. Id, (byte)1]))
            throw new InvalidOperationException("Unexpected save response encoding.");

        byte[] updateRequest = [7, .. Id, .. context, .. Enumerable.Repeat((byte)'H', 16), 0, 12, .. Password];
        var update = BrowserCommandWire.DecodeUpdateRequest(updateRequest);
        byte[] updateEncoded = BrowserCommandWire.EncodeUpdateRequest(update);
        try
        {
            if (update.Handle != "48484848484848484848484848484848" || !update.NewPassword.SequenceEqual(Password) ||
                !updateEncoded.SequenceEqual(updateRequest))
                throw new InvalidOperationException("Unexpected update encoding.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(update.NewPassword);
            CryptographicOperations.ZeroMemory(updateEncoded);
        }
        if (!BrowserCommandWire.EncodeUpdateResponse(Id, 2).SequenceEqual([(byte)0x87, .. Id, (byte)2]))
            throw new InvalidOperationException("Unexpected update response encoding.");
        return Task.CompletedTask;
    }

    internal static Task NegativeSweepAsync()
    {
        var generate = new BrowserGenerateRequest(Id, Context, 24, 0x0F);
        byte[] gen = BrowserCommandWire.EncodeGenerateRequest(generate);
        var save = new BrowserSaveRequest(Id, Context, "Demo", "user", Password);
        byte[] sav = BrowserCommandWire.EncodeSaveRequest(save);
        var update = new BrowserUpdateRequest(Id, Context, new string('0', 32), Password);
        byte[] upd = BrowserCommandWire.EncodeUpdateRequest(update);
        try
        {
            Sweep(gen, 0, [5]);
            Sweep(sav, 1, [6]);
            Sweep(upd, 2, [7]);
            // Bad policy bytes, control characters, non-hex bindings reject.
            byte[] policy = (byte[])gen.Clone();
            foreach (byte mask in new byte[] { 0, 0x10, 0xFF })
            {
                policy[^1] = mask;
                RejectDecode(policy, 0);
            }
            policy[^1] = 0x0F;
            foreach (byte length in new byte[] { 0, 11, 129 })
            {
                policy[^2] = length;
                RejectDecode(policy, 0);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sav);
            CryptographicOperations.ZeroMemory(upd);
        }
        return Task.CompletedTask;
    }

    private static void Sweep(byte[] valid, int codec, byte[] validOpcodes)
    {
        for (int length = 0; length < valid.Length; length++)
            RejectDecode(valid.AsSpan(0, length).ToArray(), codec);
        for (int opcode = 0; opcode < 256; opcode++)
        {
            if (validOpcodes.Contains((byte)opcode)) continue;
            byte[] mutated = (byte[])valid.Clone();
            mutated[0] = (byte)opcode;
            RejectDecode(mutated, codec);
        }
        RejectDecode([.. valid, 0], codec);
    }

    private static void RejectDecode(byte[] payload, int codec)
    {
        try
        {
            if (codec == 0) BrowserCommandWire.DecodeGenerateRequest(payload);
            else if (codec == 1)
            {
                var save = BrowserCommandWire.DecodeSaveRequest(payload);
                CryptographicOperations.ZeroMemory(save.Password);
            }
            else
            {
                var update = BrowserCommandWire.DecodeUpdateRequest(payload);
                CryptographicOperations.ZeroMemory(update.NewPassword);
            }
        }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("An invalid Phase 3 command message was accepted.");
    }

    internal static async Task ExchangeAsync(string command, string? fault = null)
    {
        const string extension = "abcdefghijklmnopabcdefghijklmnop";
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] clientPoint = StatusChannel.EncodePoint(clientKey.ExportParameters(false));
        byte[] serverPoint = StatusChannel.EncodePoint(serverKey.ExportParameters(false));
        byte[] profile = RandomNumberGenerator.GetBytes(16);
        byte[] id = RandomNumberGenerator.GetBytes(16);
        var context = new BrowserCommandContext(7, "abc", "https://example.test");
        byte[] request = command == "generate"
            ? BrowserCommandWire.EncodeGenerateRequest(new BrowserGenerateRequest(id, context, 24, 0x0F))
            : BrowserCommandWire.EncodeSaveRequest(new BrowserSaveRequest(id, context, "Demo", "user", "pAssword1234"u8.ToArray()));
        byte[] expected = command == "generate"
            ? BrowserCommandWire.EncodeGenerateResponse(id, "synthetic-gen-00"u8)
            : BrowserCommandWire.EncodeSaveResponse(id, 0);
        if (fault == "truncated") request = request[..^1];
        if (fault == "opcode") request[0] = 9;
        string pipeName = "Vaultee.Command.Test." + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        await Task.WhenAll(server.WaitForConnectionAsync(token), client.ConnectAsync(token));

        int calls = 0;
        var serve = StatusChannel.RunAsync(server, server, server: true, serverKey,
            new StatusPeer(extension, profile, clientPoint), token,
            admit: hello =>
            {
                if (hello.ExtensionId != extension || !hello.ProfileId.SequenceEqual(profile) || hello.IsPairing) return null;
                if (fault == "not-enabled")
                    return new BrowserAdmission(clientPoint, null, LookupLogins: (_, _) =>
                        ValueTask.FromResult<IReadOnlyList<LoginLookupChoice>>([]));
                return new BrowserAdmission(clientPoint, null,
                    LookupLogins: (_, _) => ValueTask.FromResult<IReadOnlyList<LoginLookupChoice>>([]),
                    GeneratePassword: (generateRequest, _) =>
                    {
                        calls++;
                        if (generateRequest.Length != 24 || generateRequest.ClassMask != 0x0F) throw new InvalidDataException("Wrong policy.");
                        return ValueTask.FromResult("synthetic-gen-00"u8.ToArray());
                    },
                    SaveLogin: (saveRequest, _) =>
                    {
                        calls++;
                        if (saveRequest.Name != "Demo" || saveRequest.Username != "user") throw new InvalidDataException("Wrong proposal.");
                        return ValueTask.FromResult((byte)0);
                    });
            },
            testAckTimeout: fault == "ack-missing" ? TimeSpan.FromMilliseconds(200) : null);
        byte[] ack = LoginCompletionWire.EncodeAck(id, applied: true);
        var run = StatusChannel.RunAsync(client, client, server: false, clientKey,
            new StatusPeer(extension, profile, serverPoint), token,
            testExchange: (request, expected),
            testExchangeAck: fault is "truncated" or "opcode" or "not-enabled" or "ack-missing" ? null : ack,
            testCompletionSequence: 1);
        bool valid = fault is null;
        if (valid)
        {
            await Task.WhenAll(serve, run);
            if (calls != 1) throw new InvalidOperationException("The command did not run once.");
            return;
        }

        try
        {
            await serve;
            throw new InvalidOperationException("The malformed command was accepted.");
        }
        catch (InvalidDataException) { }
        finally { server.Dispose(); }
        try { await run; }
        catch (Exception error) when (error is IOException or InvalidDataException) { return; }
        // The ack-missing client already holds its response when the server times out.
        if (fault == "ack-missing" && calls == 1) return;
        throw new InvalidOperationException("A malformed command reached its handler.");
    }

    internal static async Task ExchangeUpdateAsync(string? fault = null)
    {
        const string extension = "abcdefghijklmnopabcdefghijklmnop";
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] clientPoint = StatusChannel.EncodePoint(clientKey.ExportParameters(false));
        byte[] serverPoint = StatusChannel.EncodePoint(serverKey.ExportParameters(false));
        byte[] profile = RandomNumberGenerator.GetBytes(16);
        byte[] lookupId = RandomNumberGenerator.GetBytes(16);
        byte[] updateId = RandomNumberGenerator.GetBytes(16);
        if (fault == "request-id") updateId = (byte[])lookupId.Clone();
        var lookupContext = new LoginLookupRequest(lookupId, 7, "abc", "https://example.test");
        byte[] lookup = [2, .. lookupId, 0, 0, 0, 7, 3, .. "abc"u8, 0, 20, .. "https://example.test"u8];
        byte[] lookupResponse = [130, .. lookupId, 1, .. new byte[16], 0, 4, .. "Demo"u8, 0, 4, .. "user"u8];
        var updateContext = new BrowserCommandContext(7, "abc", "https://example.test");
        if (fault == "changed-origin") updateContext = updateContext with { Origin = "https://other.test" };
        byte[] update = BrowserCommandWire.EncodeUpdateRequest(new BrowserUpdateRequest(updateId, updateContext,
            new string('0', 32), "pAssword1234"u8.ToArray()));
        byte[] updateResponse = BrowserCommandWire.EncodeUpdateResponse(updateId, 0);
        string pipeName = "Vaultee.Update.Test." + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        await Task.WhenAll(server.WaitForConnectionAsync(token), client.ConnectAsync(token));

        int calls = 0;
        var serve = StatusChannel.RunAsync(server, server, server: true, serverKey,
            new StatusPeer(extension, profile, clientPoint), token,
            admit: hello =>
            {
                if (hello.ExtensionId != extension || !hello.ProfileId.SequenceEqual(profile) || hello.IsPairing) return null;
                return new BrowserAdmission(clientPoint, null,
                    LookupLogins: (_, _) => ValueTask.FromResult<IReadOnlyList<LoginLookupChoice>>(
                        [new LoginLookupChoice(new string('0', 32), "Demo", "user")]),
                    UpdateLogin: (updateRequest, _) =>
                    {
                        calls++;
                        if (updateRequest.Handle != new string('0', 32)) throw new InvalidDataException("Wrong handle.");
                        CryptographicOperations.ZeroMemory(updateRequest.NewPassword);
                        return ValueTask.FromResult((byte)0);
                    });
            },
            testAckTimeout: fault == "ack-missing" ? TimeSpan.FromMilliseconds(200) : null);
        byte[] ack = LoginCompletionWire.EncodeAck(updateId, applied: true);
        var run = StatusChannel.RunAsync(client, client, server: false, clientKey,
            new StatusPeer(extension, profile, serverPoint), token,
            testExchange: (lookup, lookupResponse),
            testSelection: (update, updateResponse, 1),
            testCompletionAck: fault == "ack-missing" ? null : ack);
        bool valid = fault is null;
        if (valid)
        {
            await Task.WhenAll(serve, run);
            if (calls != 1) throw new InvalidOperationException("The update did not run once.");
            return;
        }

        try
        {
            await serve;
            throw new InvalidOperationException("The malformed update was accepted.");
        }
        catch (InvalidDataException) { }
        finally { server.Dispose(); }
        try { await run; }
        catch (Exception error) when (error is IOException or InvalidDataException)
        {
            if (calls == 0) return;
        }
        if (fault == "ack-missing" && calls == 1) return;
        throw new InvalidOperationException("A malformed update reached its handler.");
    }
}
