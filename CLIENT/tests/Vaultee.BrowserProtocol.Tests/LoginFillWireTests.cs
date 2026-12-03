using System.Security.Cryptography;
using System.Text;
using Vaultee.BrowserProtocol;

internal static class LoginFillWireTests
{
    private static readonly byte[] CipherFrame = "{\"v\":1,\"kind\":\"data\",\"sid\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"seq\":\"1\",\"ct\":\"AA\",\"tag\":\"AAAAAAAAAAAAAAAAAAAAAA\"}"u8.ToArray();

    internal static Task CodecAsync()
    {
        var request = new LoginSelectionRequest(new(new byte[16], 7, "abc", "https://example.test"), new string('a', 32));
        byte[] output = new byte[LoginFillWire.EncodedLength("user", "pAss"u8)];
        LoginFillWire.EncodeResponse(request, "user", "pAss"u8, output);
        byte[] expected = [131, .. new byte[16], 0, 0, 4, .. "user"u8, 0, 4, .. "pAss"u8];
        if (!output.SequenceEqual(expected)) throw new InvalidOperationException("Fill response encoding changed.");
        foreach (int length in new[] { output.Length - 1, output.Length + 1 })
            Reject(() => LoginFillWire.EncodeResponse(request, "user", "pAss"u8, new byte[length]));
        Reject(() => LoginFillWire.EncodedLength("user", []));
        Reject(() => LoginFillWire.EncodedLength(new string('a', 1025), "pAss"u8));
        Reject(() => LoginFillWire.EncodedLength("user\n", "pAss"u8));
        Reject(() => LoginFillWire.EncodedLength("user", new byte[16385]));
        Reject(() => LoginFillWire.EncodedLength("user", [0xff]));
        if (LoginFillWire.EncodedLength(new string('a', 1024), new byte[16384]) != LoginFillWire.MaxResponse)
            throw new InvalidOperationException("Fill response maximum changed.");
        CryptographicOperations.ZeroMemory(output);
        CryptographicOperations.ZeroMemory(expected);
        return Task.CompletedTask;
    }

    internal static Task ProtectorAsync()
    {
        int calls = 0;
        using var scope = new BrowserResponseProtector(_ => { calls++; return BrowserEncryptedFrame.TakeEncoded((byte[])CipherFrame.Clone()); }, default);
        using var frame = scope.Protect("synthetic"u8);
        Reject(() => scope.Protect("retry"u8));
        if (calls != 1) throw new InvalidOperationException("A response sequence was encrypted twice.");
        using var ended = new BrowserResponseProtector(_ => throw new InvalidOperationException("A disposed scope encrypted data."), default);
        ended.Dispose();
        Reject(() => ended.Protect("late"u8));
        return Task.CompletedTask;
    }

    internal static Task CancellationAsync()
    {
        using var lifetime = new CancellationTokenSource();
        byte[] encoded = (byte[])CipherFrame.Clone();
        using var scope = new BrowserResponseProtector(_ =>
        {
            var result = BrowserEncryptedFrame.TakeEncoded(encoded);
            lifetime.Cancel();
            return result;
        }, lifetime.Token);
        try { scope.Protect("synthetic"u8); }
        catch (OperationCanceledException)
        {
            if (encoded.All(value => value == 0)) return Task.CompletedTask;
        }
        throw new InvalidOperationException("A canceled response retained its prepared ciphertext.");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (Exception error) when (error is InvalidDataException or InvalidOperationException or DecoderFallbackException) { return; }
        throw new InvalidOperationException("An invalid fill response operation was accepted.");
    }
}
