using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;
public static class MalformedArchiveTests
{
    public static void Register()
    {
        foreach (var name in new[]
        {
            "bad-magic",
            "negative-total",
            "oversized-total",
            "invalid-wrap-length",
            "negative-frame",
            "oversized-frame",
            "truncated-frame",
            "bad-gcm-tag",
            "missing-terminal",
            "trailing-bytes",
            "wrong-total",
            "reordered-frames",
            "duplicate-frame",
            "duplicate-json",
            "unknown-json-field",
            "unsupported-version",
            "embedded-master",
            "oversized-file"
        }

        )
        {
            var scenario = name;
            TestRunner.Add("malformed-archive/" + scenario, () => Reject(scenario));
        }

        TestRunner.Add("malformed-archive/independent-valid-fixture", Valid);
    }

    internal sealed class Fixture : IDisposable
    {
        internal readonly RSA Sign = RSA.Create(2048), Enc = RSA.Create(2048);
        private readonly string directory = Path.Combine(Path.GetTempPath(), "vaultee-invalid-" + Guid.NewGuid().ToString("N"));
        internal string PathName => Path.Combine(directory, "test.vaultee");

        internal Fixture()
        {
            Directory.CreateDirectory(directory);
        }

        internal byte[] Payload() => JsonSerializer.SerializeToUtf8Bytes(new LocalVaultSnapshot { Identity = new CredentialIdentity { UserId = "synthetic", VaultId = new string ('a', 32), SigningKeyId = Convert.ToHexString(SHA256.HashData(Sign.ExportSubjectPublicKeyInfo())).ToLowerInvariant(), SigningPublicKey = Convert.ToBase64String(Sign.ExportSubjectPublicKeyInfo()) }, MasterVerifier = new byte[32] });
        // Independent test encoder: deliberately uses multiple short frames.
        internal (byte[] Bytes, int Start, int Second) Envelope(byte[] payload, bool terminal = true, int? declaredLength = null, int frameSize = 64)
        {
            var key = RandomNumberGenerator.GetBytes(32);
            try
            {
                using var stream = new MemoryStream();
                using var writer = new BinaryWriter(stream);
                writer.Write(Encoding.ASCII.GetBytes("VAULTEE-EXPORT-1"));
                writer.Write(declaredLength ?? payload.Length);
                var wrap = Enc.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
                writer.Write(wrap.Length);
                writer.Write(wrap);
                writer.Write(0);
                var prefix = new byte[]
                {
                    1,
                    2,
                    3,
                    4
                };
                writer.Write(prefix);
                var hash = SHA256.HashData(stream.ToArray());
                int start = (int)stream.Position, second = 0;
                using var aes = new AesGcm(key, 16);
                ulong index = 0;
                for (int offset = 0; offset < payload.Length;)
                {
                    int count = Math.Min(frameSize, payload.Length - offset);
                    if (index == 1)
                        second = (int)stream.Position;
                    Frame(writer, aes, prefix, hash, index++, payload.AsSpan(offset, count));
                    offset += count;
                }

                if (terminal)
                    Frame(writer, aes, prefix, hash, index, ReadOnlySpan<byte>.Empty);
                return (stream.ToArray(), start, second);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        private static void Frame(BinaryWriter writer, AesGcm aes, byte[] prefix, byte[] hash, ulong index, ReadOnlySpan<byte> plain)
        {
            var nonce = new byte[12];
            prefix.CopyTo(nonce, 0);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), index);
            var aad = new byte[44];
            hash.CopyTo(aad, 0);
            BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(32), index);
            BinaryPrimitives.WriteInt32BigEndian(aad.AsSpan(40), plain.Length);
            var cipher = new byte[plain.Length];
            var tag = new byte[16];
            aes.Encrypt(nonce, plain, cipher, tag, aad);
            writer.Write(cipher.Length);
            writer.Write(cipher);
            writer.Write(tag);
        }

        internal void Write(byte[] unsigned)
        {
            var signature = Sign.SignData(unsigned, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            using var stream = File.Create(PathName);
            stream.Write(unsigned);
            stream.Write(signature);
        }

        public void Dispose()
        {
            Sign.Dispose();
            Enc.Dispose();
            Directory.Delete(directory, true);
        }
    }

    private static void Valid()
    {
        using var f = new Fixture();
        f.Write(f.Envelope(f.Payload()).Bytes);
        Assert.Equal("synthetic", VaultTransfer.Read(f.PathName, f.Enc, f.Sign).Identity.UserId);
    }

    private static void Reject(string scenario)
    {
        using var f = new Fixture();
        var payload = f.Payload();
        string json = Encoding.UTF8.GetString(payload);
        if (scenario == "duplicate-json")
            payload = Encoding.UTF8.GetBytes(json.Insert(1, "\"Version\":1,"));
        if (scenario == "unknown-json-field")
            payload = Encoding.UTF8.GetBytes(json.Insert(1, "\"Unexpected\":true,"));
        if (scenario == "unsupported-version")
            payload = Encoding.UTF8.GetBytes(json.Replace("\"Version\":1", "\"Version\":999"));
        if (scenario == "embedded-master")
            payload = Encoding.UTF8.GetBytes(json.Replace("\"DeviceMaster\":\"\"", "\"DeviceMaster\":\"AQID\""));
        var packet = f.Envelope(payload, scenario != "missing-terminal", scenario == "wrong-total" ? payload.Length + 1 : null);
        var bytes = packet.Bytes;
        int magic = Encoding.ASCII.GetByteCount("VAULTEE-EXPORT-1");
        switch (scenario)
        {
            case "bad-magic":
                bytes[0] ^= 1;
                break;
            case "negative-total":
                BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(magic), -1);
                break;
            case "oversized-total":
                BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(magic), int.MaxValue);
                break;
            case "invalid-wrap-length":
                BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(magic + 4), int.MaxValue);
                break;
            case "negative-frame":
                BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(packet.Start), -1);
                break;
            case "oversized-frame":
                BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(packet.Start), 65537);
                break;
            case "truncated-frame":
                Array.Resize(ref bytes, packet.Start + 10);
                break;
            case "bad-gcm-tag":
                bytes[packet.Second - 1] ^= 1;
                break;
            case "trailing-bytes":
                bytes = bytes.Concat(new byte[] { 1 }).ToArray();
                break;
            case "wrong-total":
                break; // Header and GCM tags already bind the deliberately incorrect declared length.
            case "reordered-frames":
            {
                int size = packet.Second - packet.Start;
                var first = bytes.AsSpan(packet.Start, size).ToArray();
                bytes.AsSpan(packet.Second, size).CopyTo(bytes.AsSpan(packet.Start, size));
                first.CopyTo(bytes, packet.Second);
                break;
            }

            case "duplicate-frame":
            {
                int size = packet.Second - packet.Start;
                bytes.AsSpan(packet.Start, size).CopyTo(bytes.AsSpan(packet.Second, size));
                break;
            }
        }

        f.Write(bytes);
        if (scenario == "oversized-file")
        {
            using var stream = new FileStream(f.PathName, FileMode.Open, FileAccess.Write);
            stream.SetLength((long)LocalVaultStore.MaxBytes + 1);
        }

        // A valid outer signature ensures parser/GCM checks are exercised, not merely signature rejection.
        bool rejected = false;
        try
        {
            VaultTransfer.Read(f.PathName, f.Enc, f.Sign);
        }
        catch (Exception ex)when (ex is InvalidDataException or EndOfStreamException or CryptographicException or JsonException)
        {
            rejected = true;
        }

        Assert.True(rejected, "Malformed archive accepted: " + scenario);
    }
}
