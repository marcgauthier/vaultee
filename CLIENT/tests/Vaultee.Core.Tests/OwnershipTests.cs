
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

public static class OwnershipTests
{
    public static void Register()
    {
        TestRunner.Add("ownership/dpapi-errors-preserve-native-cause", DpapiErrors);
        foreach (bool fail in new[] { false, true })
            TestRunner.Add("ownership/native-copy-" + (fail ? "failure" : "success"), () => Native(fail));
        TestRunner.Add("ownership/archive-read-cleanup", ArchiveCleanup);
        TestRunner.Add("ownership/export-rng-failures", RandomFailures);
        TestRunner.Add("ownership/export-allocation-failure", AllocationFailure);
        TestRunner.Add("ownership/export-signing-and-publication-cleanup", ExportLateFailures);
        TestRunner.Add("ownership/nonce-boundaries", Nonces);
        TestRunner.Add("ownership/frame-boundaries", Frames);
        TestRunner.Add("ownership/seeded-archive-mutations-256", Mutations);
        foreach (var phase in new[] { "create", "collision", "partial-write", "flush", "close", "commit", "cleanup" })
            foreach (bool exists in new[] { false, true })
            {
                var p = phase; var e = exists;
                TestRunner.Add("ownership/publication-" + p + "-" + e, () => Publication(p, e));
            }
    }

    private static void DpapiErrors()
    {
        foreach (var code in new[] { 2, 5, 13 })
        {
            var error = WindowsDpapiProtector.Failure("protection", code);
            Assert.Equal(code, ((System.ComponentModel.Win32Exception)error.InnerException!).NativeErrorCode);
            Assert.Contains(error.Message, "Win32 error " + code);
            Assert.Equal(code == 2, error.Message.Contains("profile"));
        }
    }

    private static void Native(bool fail)
    {
        var pointer = Marshal.AllocHGlobal(32);
        var original = Enumerable.Repeat((byte)0xAB, 32).ToArray();
        Marshal.Copy(original, 0, pointer, 32);
        byte[]? managed = null;
        bool released = false;
        void Release(IntPtr p)
        {
            var observed = new byte[32];
            Marshal.Copy(p, observed, 0, 32);
            try { Assert.True(observed.All(b => b == 0), "Native plaintext must clear before release."); }
            finally { Marshal.FreeHGlobal(p); released = true; }
        }
        byte[] Copy() => WindowsDpapiProtector.CopyAndReleasePlaintext(pointer, 32, Release, bytes =>
        {
            managed = bytes;
            if (fail) throw new IOException("Synthetic copy failure.");
        });
        if (fail)
        {
            Assert.Throws<IOException>(() => Copy());
            Assert.True(managed!.All(b => b == 0), "Failed managed copy must clear.");
        }
        else
        {
            var result = Copy();
            Assert.True(result.SequenceEqual(original), "Caller must receive intact plaintext.");
            CryptographicOperations.ZeroMemory(result);
        }
        Assert.True(released, "Native allocation must release.");
    }

    private static void ArchiveCleanup()
    {
        using var f = new MalformedArchiveTests.Fixture();
        foreach (var scenario in new[] { "valid", "late-tag", "truncated", "json" })
        {
            var payload = scenario == "json" ? System.Text.Encoding.UTF8.GetBytes(new string('!', 300)) : f.Payload();
            var packet = f.Envelope(payload);
            var bytes = packet.Bytes;
            if (scenario == "late-tag") bytes[packet.Second + 4] ^= 1;
            if (scenario == "truncated") Array.Resize(ref bytes, bytes.Length - 1);
            f.Write(bytes);
            byte[]? owned = null;
            try
            {
                VaultTransfer.Read(f.PathName, f.Enc, f.Sign, n => owned = new byte[n]);
                Assert.Equal("valid", scenario);
            }
            catch (Exception ex) when (ex is CryptographicException or EndOfStreamException or System.Text.Json.JsonException)
            { Assert.NotEqual("valid", scenario); }
            Assert.NotNull(owned);
            Assert.True(owned!.All(b => b == 0), "Decrypted backing buffer must clear on every exit.");
        }
    }

    private static void RandomFailures()
    {
        using var f = new MalformedArchiveTests.Fixture();
        foreach (int failAt in new[] { 1, 2 })
        {
            var previous = new byte[] { 7, 8, 9 }; File.WriteAllBytes(f.PathName, previous);
            var vault = LocalVaultStore.Parse(f.Payload());
            vault.DeviceMaster = new byte[] { 9, 9 };
            byte[]? payload = null; int calls = 0;
            Assert.Throws<CryptographicException>(() =>
                VaultTransfer.Export(f.PathName, vault, f.Enc, f.Sign, null, span =>
                {
                    if (++calls == failAt) throw new CryptographicException("Synthetic RNG failure.");
                    RandomNumberGenerator.Fill(span);
                }, bytes => payload = bytes));
            Assert.True(payload!.All(b => b == 0), "Serialized payload must clear on RNG failure.");
            Assert.True(vault.DeviceMaster.SequenceEqual(new byte[] { 9, 9 }), "Device binding must restore.");
            Assert.True(File.ReadAllBytes(f.PathName).SequenceEqual(previous), "Failed export must preserve destination.");
        }
    }

    private static void AllocationFailure()
    {
        using var f = new MalformedArchiveTests.Fixture();
        byte[]? payload = null;
        SecretBuffer.FailAllocationForTests = true;
        try
        {
            Assert.Throws<CryptographicException>(() => VaultTransfer.Export(f.PathName,
                LocalVaultStore.Parse(f.Payload()), f.Enc, f.Sign, null,
                RandomNumberGenerator.Fill, bytes => payload = bytes));
            Assert.True(payload!.All(b => b == 0), "Payload must clear when locked allocation fails.");
            Assert.False(File.Exists(f.PathName), "No archive may publish.");
        }
        finally { SecretBuffer.FailAllocationForTests = false; }
    }


    private static void ExportLateFailures()
    {
        using var f = new MalformedArchiveTests.Fixture();
        using var publicSigner = RSA.Create();
        publicSigner.ImportSubjectPublicKeyInfo(f.Sign.ExportSubjectPublicKeyInfo(), out _);
        foreach (bool publication in new[] { false, true })
        {
            byte[]? payload = null;
            File.WriteAllBytes(f.PathName, new byte[] { 42 });
            try
            {
                if (publication) LocalVaultStore.PublicationFaultForTests = _ => throw new IOException("Synthetic publication failure.");
                Assert.Throws<Exception>(() => VaultTransfer.Export(f.PathName, LocalVaultStore.Parse(f.Payload()),
                    f.Enc, publication ? f.Sign : publicSigner, null, RandomNumberGenerator.Fill, bytes => payload = bytes));
                Assert.True(payload!.All(b => b == 0), "Payload must clear on late export failure.");
                Assert.True(File.ReadAllBytes(f.PathName).SequenceEqual(new byte[] { 42 }), "Destination must survive.");
            }
            finally { LocalVaultStore.PublicationFaultForTests = null; }
        }
    }

    private static void Nonces()
    {
        var prefix = new byte[] { 1, 2, 3, 4 };
        var values = new ulong[] { 0, 1, 255, 256, uint.MaxValue, (ulong)uint.MaxValue + 1, ulong.MaxValue };
        var seen = new HashSet<string>();
        foreach (var n in values)
        {
            var nonce = VaultTransfer.Nonce(prefix, n);
            Assert.True(nonce.AsSpan(0, 4).SequenceEqual(prefix), "Prefix must be preserved.");
            Assert.Equal(n, System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(nonce.AsSpan(4)));
            Assert.True(seen.Add(Convert.ToHexString(nonce)), "Frame nonces must differ.");
        }
    }

    private static void Frames()
    {
        using var f = new MalformedArchiveTests.Fixture();
        foreach (int length in new[] { 65535, 65536, 65537, 131072 })
        {
            var payload = f.Payload();
            var padded = Enumerable.Repeat((byte)' ', length).ToArray();
            payload.CopyTo(padded, 0);
            f.Write(f.Envelope(padded, frameSize: 65536).Bytes);
            Assert.Equal("synthetic", VaultTransfer.Read(f.PathName, f.Enc, f.Sign).Identity.UserId);
        }
    }

    private static void Mutations()
    {
        using var f = new MalformedArchiveTests.Fixture();
        var packet = f.Envelope(f.Payload()); var rng = new Random(302030);
        for (int i = 0; i < 256; i++)
        {
            var bytes = packet.Bytes.ToArray();
            int index = rng.Next(bytes.Length);
            bytes[index] ^= (byte)(1 << rng.Next(8));
            f.Write(bytes); // trusted signature reaches parser, unwrap and GCM checks
            bool rejected = false;
            try { VaultTransfer.Read(f.PathName, f.Enc, f.Sign); }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException or EndOfStreamException or System.Text.Json.JsonException)
            { rejected = true; }
            Assert.True(rejected, "Seeded malformed archive accepted at iteration " + i);
        }
    }

    private sealed class FaultFiles(string phase) : LocalVaultStore.PublicationFiles
    {
        internal string? Temp;
        internal override Stream Create(string path)
        {
            Temp = path;
            if (phase == "create") throw new UnauthorizedAccessException("Synthetic access denial.");
            if (phase == "collision") { File.WriteAllBytes(path, new byte[] { 99 }); throw new IOException("Synthetic CreateNew collision."); }
            return base.Create(path);
        }
        internal override void Write(Stream stream, byte[] bytes)
        {
            if (phase == "partial-write") { stream.Write(bytes.AsSpan(0, 1)); throw new IOException("Synthetic disk full."); }
            base.Write(stream, bytes);
        }
        internal override void Flush(Stream stream)
        {
            if (phase == "flush") throw new IOException("Synthetic flush failure.");
            base.Flush(stream);
        }
        internal override void Close(Stream stream)
        {
            base.Close(stream);
            if (phase == "close") throw new IOException("Synthetic close failure.");
        }
        internal override void Commit(string temp, string target)
        {
            if (phase is "commit" or "cleanup") throw new UnauthorizedAccessException("Synthetic replace failure.");
            base.Commit(temp, target);
        }
        internal override void Delete(string temp)
        {
            if (phase == "cleanup") throw new IOException("Synthetic cleanup failure.");
            base.Delete(temp);
        }
    }

    private static void Publication(string phase, bool exists)
    {
        var directory = Path.Combine(Path.GetTempPath(), "vaultee-ownership-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory); var path = Path.Combine(directory, "vault");
        var old = new byte[] { 1, 2, 3 }; var files = new FaultFiles(phase);
        var unrelated = Path.Combine(directory, "unrelated.tmp"); File.WriteAllBytes(unrelated, old);
        try
        {
            if (exists) { File.WriteAllBytes(path, old); File.WriteAllBytes(path + ".previous", old); }
            var error = Assert.Throws<Exception>(() => LocalVaultStore.Publish(path, new byte[] { 4, 5, 6 }, files));
            if (phase == "cleanup")
                Assert.Equal(2, ((AggregateException)error).InnerExceptions.Count);
            Assert.Equal(exists, File.Exists(path));
            if (exists)
            {
                Assert.True(File.ReadAllBytes(path).SequenceEqual(old), "Prior destination must survive.");
                Assert.True(File.ReadAllBytes(path + ".previous").SequenceEqual(old), "Prior backup must survive.");
            }
            Assert.True(File.ReadAllBytes(unrelated).SequenceEqual(old), "Unowned temporary file must survive.");
            Assert.Equal(phase is "cleanup" or "collision", File.Exists(files.Temp));
            if (phase == "collision") Assert.Equal((byte)99, File.ReadAllBytes(files.Temp!)[0]);
        }
        finally { Directory.Delete(directory, true); }
    }
}
