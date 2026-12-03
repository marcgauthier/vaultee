using System.Buffers.Binary;
using System.Text;
using Vaultee.BrowserProtocol;

if (args is ["--webcrypto-fixture"])
{
    Console.WriteLine(WebCryptoFixture.Create());
    return 0;
}

if (args is ["--listen-status", var extensionId, var profile, var publicPoint] && OperatingSystem.IsWindows())
    return await StatusLabListener.RunAsync(extensionId, profile, publicPoint);
if (args is ["--pair-status-lab", var pairingExtension] && OperatingSystem.IsWindows())
    return await StatusLabListener.PairAsync(pairingExtension);
if (args is ["--serve-https-login-fixture"])
    return await HttpsLoginFixture.RunAsync();

const string hello = """{"v":1,"kind":"hello","b":"AA"}""";
const string sessionId = "AAAAAAAAAAAAAAAAAAAAAA";
const string biggestCounter = "18446744073709551615";
string Data(string sequence, string ct = "AA") =>
    $$"""{"kind":"data","v":1,"tag":"{{sessionId}}","sid":"{{sessionId}}","ct":"{{ct}}","seq":"{{sequence}}"}""";

var cases = new (string Name, Func<Task> Run)[]
{
    ("encode bounded fill fields without a password string", LoginFillWireTests.CodecAsync),
    ("use a response encryption capability once", LoginFillWireTests.ProtectorAsync),
    ("clear prepared ciphertext when response protection is canceled", LoginFillWireTests.CancellationAsync),
    ("write a prepared encrypted frame once and clear its owned buffer", PreparedFrameTests.WriteOnceAsync),
    ("discard a disposed prepared frame before transport", PreparedFrameTests.DisposedAsync),
    ("never retry a canceled prepared frame", PreparedFrameTests.CanceledAsync),
    ("exclude public handshakes from encrypted frame ownership", PreparedFrameTests.RejectPublicHandshakeAsync),
    ("verify bounded login lookup wire encoding", LoginLookupWireTests.ValidateCodecAsync),
    ("reject swept opcodes and truncations across login codecs", LoginLookupWireTests.NegativeSweepAsync),
    ("verify bounded Phase 3 command wire encoding", BrowserCommandWireTests.CodecAsync),
    ("reject swept Phase 3 command mutations", BrowserCommandWireTests.NegativeSweepAsync),
    ("exchange generate over the authenticated channel", () => BrowserCommandWireTests.ExchangeAsync("generate")),
    ("exchange save over the authenticated channel", () => BrowserCommandWireTests.ExchangeAsync("save")),
    ("exchange update on its lookup connection", () => BrowserCommandWireTests.ExchangeUpdateAsync()),
    ("reject truncated command before dispatch", () => BrowserCommandWireTests.ExchangeAsync("generate", "truncated")),
    ("reject unknown command opcode", () => BrowserCommandWireTests.ExchangeAsync("generate", "opcode")),
    ("reject command without responder opt-in", () => BrowserCommandWireTests.ExchangeAsync("generate", "not-enabled")),
    ("reject command with missing ack", () => BrowserCommandWireTests.ExchangeAsync("save", "ack-missing")),
    ("reject update with reused request ID", () => BrowserCommandWireTests.ExchangeUpdateAsync("request-id")),
    ("reject update with changed origin", () => BrowserCommandWireTests.ExchangeUpdateAsync("changed-origin")),
    ("reject update with missing ack", () => BrowserCommandWireTests.ExchangeUpdateAsync("ack-missing")),
    ("dispatch lookup over the mutually authenticated encrypted channel", () => LoginLookupWireTests.ExchangeAsync()),
    ("refuse malformed authenticated lookup before dispatch", () => LoginLookupWireTests.ExchangeAsync(invalid: true)),
    ("select a login on the original encrypted connection", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "valid")),
    ("complete an empty lookup without waiting for selection", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "empty")),
    ("reject selection replay counter", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "replay")),
    ("reject reused selection request ID", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "request-id")),
    ("reject changed selection tab", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "tab")),
    ("reject changed selection document", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "document")),
    ("reject changed selection origin", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "origin")),
    ("reject substituted selection handle", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "handle")),
    ("reject completion ack with wrong request ID", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "ack-id")),
    ("reject completion ack with bad result", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "ack-result")),
    ("reject truncated completion ack", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "ack-truncated")),
    ("reject missing completion ack", () => LoginLookupWireTests.ExchangeAsync(selectionFault: "ack-missing")),
    ("match shared exact HTTPS origin vectors", BrowserOriginTests.RunAsync),
    ("authenticate pinned peers and exchange encrypted status over the local pipe", () => StatusChannelTests.RunAsync()),
    ("reject changed desktop pin", () => StatusChannelTests.RunAsync(StatusFault.DesktopPin)),
    ("reject changed browser pin", () => StatusChannelTests.RunAsync(StatusFault.BrowserPin)),
    ("reject wrong profile", () => StatusChannelTests.RunAsync(StatusFault.Profile)),
    ("reject modified ephemeral hello", () => StatusChannelTests.RunAsync(StatusFault.Hello)),
    ("reject invalid P-256 points", () => StatusChannelTests.RunAsync(StatusFault.InvalidPoint)),
    ("reject reflected identity proof", () => StatusChannelTests.RunAsync(StatusFault.ReflectedProof)),
    ("reject modified Finished tag", () => StatusChannelTests.RunAsync(StatusFault.Finished)),
    ("reject skipped status counter", () => StatusChannelTests.RunAsync(StatusFault.Sequence)),
    ("reject replay from a previous authenticated session", StatusChannelTests.ReplayAsync),
    ("publish approved pairing after the browser acknowledges its pin", () => StatusChannelTests.RunAsync(StatusFault.PairingCommit)),
    ("reject pairing when desktop approval is declined", () => StatusChannelTests.RunAsync(StatusFault.PairingRejected)),
    ("do not commit pairing after a tampered pin acknowledgment", () => StatusChannelTests.RunAsync(StatusFault.PairingBadAck)),
    ("do not acknowledge failed pairing publication", () => StatusChannelTests.RunAsync(StatusFault.PairingPublicationFailed)),
    ("cancel a pending desktop prompt when the browser disconnects", () => StatusChannelTests.RunAsync(StatusFault.PairingDisconnect)),
    ("confirm both sides of the synthetic pairing handshake", () => StatusChannelTests.RunAsync(StatusFault.Pairing)),
    ("reject different one-time pairing secrets", () => StatusChannelTests.RunAsync(StatusFault.WrongPairingSecret)),
    ("reject a tampered initiator pairing proof", () => StatusChannelTests.RunAsync(StatusFault.PairingProof)),
    ("reject application data before authentication", () => StatusChannelTests.RunAsync(StatusFault.EarlyData)),
    ("suppress the status response when the endpoint is canceled", () => StatusChannelTests.RunAsync(StatusFault.CancelBeforeStatus)),
    ("accept public hello and proof", () => CheckValid(hello, hello.Replace("hello", "proof"))),
    ("accept encrypted frames and canonical counters", () => CheckValid(Data("0"), Data(biggestCounter), Data("0").Replace("data", "finished"))),
    ("accept exact payload limit", () => CheckValid(Data("1", new string('A', 87_382)))),
    ("reject unknown or duplicate keys and unexpected field combinations", () => CheckInvalid(
        hello.Replace("\"b\"", "\"extra\""), hello.Replace("\"b\"", "\"kind\""), hello.Insert(1, "\"v\":1,"),
        hello.Replace("\"b\"", "\"\\u0062\""), hello.Replace("hello", "data"), hello.Replace("hello", "unknown"),
        hello.Insert(1, "\"ct\":\"AA\","), Data("1").Replace($",\"sid\":\"{sessionId}\"", ""))),
    ("reject wrong versions, escaping, nesting and trailing data", () => CheckInvalid(
        hello.Replace(":1", ":2"), hello.Replace(":1", ":1.0"), hello.Replace("\"AA\"", "[\"AA\"]"),
        hello.Replace("AA", "\\u0041A"), hello + "{}", "[" + hello + "]", "", " " + hello[..^1])),
    ("reject noncanonical binary fields and oversized payloads", () => CheckInvalid(
        Data("0", "AB"), Data("0", "AA="), Data("0", "AA+_"), Data("0", "A"), Data("0", ""),
        Data("0", new string('A', 87_383)), Data("0").Replace(sessionId, "AA"), hello.Replace("AA", new string('A', 1_367)))),
    ("reject noncanonical counters and overflow", () => CheckInvalid(
        Data(""), Data("-0"), Data("+1"), Data("01"), Data("1.0"), Data(" 1"), Data("1e0"), Data("18446744073709551616"))),
    ("reject invalid UTF-8", () =>
    {
        byte[] bytes = Encoding.UTF8.GetBytes(hello);
        bytes[^3] = 0xc0;
        return ThrowsSync<InvalidDataException>(() => BrowserFrame.Validate(bytes));
    }),
    ("reject every truncated prefix of a frame body", async () =>
    {
        byte[] bytes = Encoding.UTF8.GetBytes(Data("6"));
        for (int length = 0; length < bytes.Length; length++)
        {
            int truncatedLength = length;
            await ThrowsSync<InvalidDataException>(() => BrowserFrame.Validate(bytes.AsSpan(0, truncatedLength)));
        }
    }),
    ("reject unencrypted application fields", () => CheckInvalid(
        """{"v":1,"kind":"data","password":"synthetic-canary"}""",
        """{"v":1,"kind":"hello","b":"AA","origin":"https://test.invalid"}""")),
    ("read fragmented frames, multiple frames and clean EOF", async () =>
    {
        using var output = new MemoryStream();
        byte[] bytes = Encoding.UTF8.GetBytes(hello);
        await BrowserFrame.WriteAsync(output, bytes, default);
        await BrowserFrame.WriteAsync(output, bytes, default);
        using var input = new FragmentedStream(output.ToArray());
        for (int i = 0; i < 2; i++)
            Require((await BrowserFrame.ReadAsync(input, default))!.AsSpan().SequenceEqual(bytes));
        Require(await BrowserFrame.ReadAsync(input, default) is null);
    }),
    ("reject oversized, overflowing, zero and truncated frames", async () =>
    {
        foreach (uint invalid in new[] { 0u, (uint)BrowserFrame.MaxFrameBytes + 1, uint.MaxValue })
        {
            using var stream = new MemoryStream(Prefix(invalid));
            await Throws<InvalidDataException>(async () => { await BrowserFrame.ReadAsync(stream, default); });
            Require(stream.Position == sizeof(uint));
        }

        foreach (byte[] truncated in new[] { new byte[] { 1 }, Prefix(16) })
        {
            using var stream = new MemoryStream(truncated);
            await Throws<EndOfStreamException>(async () => { await BrowserFrame.ReadAsync(stream, default); });
        }
    }),
    ("rejected write emits no transport bytes", async () =>
    {
        using var stream = new MemoryStream();
        await Throws<InvalidDataException>(async () =>
            await BrowserFrame.WriteAsync(stream, Encoding.UTF8.GetBytes("{}"), default));
        Require(stream.Length == 0);
    }),
    ("observe canceled read and write", async () =>
    {
        using var stream = new MemoryStream();
        var canceled = new CancellationToken(true);
        await Throws<OperationCanceledException>(async () => { await BrowserFrame.ReadAsync(stream, canceled); });
        await Throws<OperationCanceledException>(async () =>
            await BrowserFrame.WriteAsync(stream, Encoding.UTF8.GetBytes(hello), canceled));
        Require(stream.Length == 0);
    }),
};

if (OperatingSystem.IsWindows())
    cases = [.. cases, ("reject a pre-existing Windows pipe endpoint", StatusChannelTests.RejectExistingEndpointAsync)];

int failed = 0;
foreach (var test in cases)
{
    try
    {
        await test.Run();
        Console.WriteLine($"PASS {test.Name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.Error.WriteLine($"FAIL {test.Name}: {ex}");
    }
}

Console.WriteLine($"Passed: {cases.Length - failed}. Failed: {failed}.");
return failed == 0 ? 0 : 1;

static Task CheckValid(params string[] frames)
{
    foreach (string frame in frames)
        BrowserFrame.Validate(Encoding.UTF8.GetBytes(frame));
    return Task.CompletedTask;
}

static async Task CheckInvalid(params string[] frames)
{
    foreach (string frame in frames)
        await ThrowsSync<InvalidDataException>(() => BrowserFrame.Validate(Encoding.UTF8.GetBytes(frame)));
}

static byte[] Prefix(uint value)
{
    var bytes = new byte[sizeof(uint)];
    BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
    return bytes;
}

static void Require(bool condition)
{
    if (!condition)
        throw new InvalidOperationException("Assertion failed.");
}

static Task ThrowsSync<T>(Action action) where T : Exception => Throws<T>(() =>
{
    action();
    return Task.CompletedTask;
});

static async Task Throws<T>(Func<Task> action) where T : Exception
{
    try { await action(); }
    catch (T) { return; }
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}

sealed class FragmentedStream(byte[] bytes) : MemoryStream(bytes)
{
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        base.ReadAsync(buffer[..Math.Min(buffer.Length, 1)], cancellationToken);
}
