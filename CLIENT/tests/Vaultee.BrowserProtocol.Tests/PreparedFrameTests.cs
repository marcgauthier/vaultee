using System.Buffers.Binary;
using System.Text;
using Vaultee.BrowserProtocol;

internal static class PreparedFrameTests
{
    private const string Envelope = """{"v":1,"kind":"data","sid":"AAAAAAAAAAAAAAAAAAAAAA","seq":"1","ct":"AA","tag":"AAAAAAAAAAAAAAAAAAAAAA"}""";

    internal static async Task WriteOnceAsync()
    {
        byte[] encoded = Encoding.UTF8.GetBytes(Envelope);
        using var frame = BrowserEncryptedFrame.TakeEncoded(encoded);
        using var output = new MemoryStream();
        await frame.WriteOnceAsync(output, default);
        byte[] wire = output.ToArray();
        if (BinaryPrimitives.ReadUInt32LittleEndian(wire) != wire.Length - 4 ||
            Encoding.UTF8.GetString(wire, 4, wire.Length - 4) != Envelope || encoded.Any(value => value != 0))
            throw new InvalidOperationException("The prepared frame did not preserve framing or clear its owned buffer.");
        try { await frame.WriteOnceAsync(output, default); }
        catch (InvalidOperationException) { return; }
        throw new InvalidOperationException("A prepared frame was written twice.");
    }

    internal static async Task DisposedAsync()
    {
        byte[] encoded = Encoding.UTF8.GetBytes(Envelope);
        var frame = BrowserEncryptedFrame.TakeEncoded(encoded);
        frame.Dispose();
        if (encoded.Any(value => value != 0)) throw new InvalidOperationException("A rejected frame buffer was retained.");
        using var output = new MemoryStream();
        try { await frame.WriteOnceAsync(output, default); }
        catch (InvalidOperationException) when (output.Length == 0) { return; }
        throw new InvalidOperationException("A disposed frame reached the transport.");
    }

    internal static async Task CanceledAsync()
    {
        byte[] encoded = Encoding.UTF8.GetBytes(Envelope);
        using var frame = BrowserEncryptedFrame.TakeEncoded(encoded);
        using var output = new MemoryStream();
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        try { await frame.WriteOnceAsync(output, canceled.Token); }
        catch (OperationCanceledException)
        {
            if (output.Length != 0 || encoded.Any(value => value != 0)) throw new InvalidOperationException("Canceled frame wrote or retained bytes.");
            try { await frame.WriteOnceAsync(output, default); }
            catch (InvalidOperationException) { return; }
        }
        throw new InvalidOperationException("A canceled frame could be retried.");
    }

    internal static Task RejectPublicHandshakeAsync()
    {
        byte[] encoded = "{\"v\":1,\"kind\":\"hello\",\"b\":\"AA\"}"u8.ToArray();
        try { BrowserEncryptedFrame.TakeEncoded(encoded); }
        catch (InvalidDataException)
        {
            if (encoded.All(value => value == 0)) return Task.CompletedTask;
        }
        throw new InvalidOperationException("A public handshake entered the encrypted frame handoff.");
    }
}
