using System.Security.Cryptography;
using Vaultee.Core.Crypto;
namespace Vaultee.Core.Tests;

public static class HardeningTests
{
    public static void Register()
    {
        TestRunner.Add("hardening/native-ownership", Ownership);
        TestRunner.Add("hardening/buffer-disposal-bounds", Disposal);
        TestRunner.Add("hardening/cancelled-session-context", Cancellation);
        TestRunner.Add("hardening/bounded-secret-gzip", Gzip);
        TestRunner.Add("hardening/allocation-failure", AllocationFailure);
    }
    private static void Ownership()
    {
        byte[] original = { 1, 2, 3 };
        using SecretBuffer buffer = original;
        Assert.True(original.All(x => x == 0), "Transferred managed source cleared.");
        using var clone = buffer.Clone();
        clone.Span[0] = 9;
        Assert.Equal((byte)1, buffer.Span[0]);
        Assert.Equal((byte)9, clone.Span[0]);
    }
    private static void Disposal()
    {
        var buffer = new SecretBuffer(16);
        buffer.Span.Fill(0xff);
        buffer.Dispose();
        buffer.Dispose();
        Assert.Throws<ObjectDisposedException>(() => { _ = buffer.Span.Length; });
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecretBuffer(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecretBuffer(16 * 1024 * 1024 + 1));
    }
    private static void Cancellation()
    {
        using var old = new CancellationTokenSource();
        using (new SecretActionContext(old.Token))
        {
            SecretActionContext.Check();
            old.Cancel();
            Assert.Throws<OperationCanceledException>(SecretActionContext.Check);
            using (new SecretActionContext(CancellationToken.None))
                SecretActionContext.Check();
            Assert.Throws<OperationCanceledException>(SecretActionContext.Check);
        }
        SecretActionContext.Check();
        Assert.Throws<OperationCanceledException>(() => new SecretActionContext(old.Token));
        SecretActionContext.Check();
    }
    private static void Gzip()
    {
        using var raw = SecretBuffer.FromText(new string('a', 1024));
        using var encoded = SecretGzip.Compress(raw);
        using var roundtrip = SecretGzip.Decompress(encoded, 1024);
        Assert.True(raw.Span.SequenceEqual(roundtrip.Span), "Native gzip round trip.");
        Assert.Throws<VaultFormatException>(() => SecretGzip.Decompress(encoded, 16));
        using var truncated = SecretBuffer.Copy(encoded.Span[..^1]);
        Assert.Throws<VaultFormatException>(() => SecretGzip.Decompress(truncated, 1024));
        encoded.Span[^8] ^= 1;
        Assert.Throws<VaultFormatException>(() => SecretGzip.Decompress(encoded, 1024));
    }
    private static void AllocationFailure()
    {
        SecretBuffer.FailAllocationForTests = true;
        try
        {
            Assert.Throws<CryptographicException>(() => new SecretBuffer(32));
        }
        finally { SecretBuffer.FailAllocationForTests = false; }
        using var next = new SecretBuffer(32);
        Assert.Equal(32, next.Length);
    }
}
