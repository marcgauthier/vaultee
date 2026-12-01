using System.Security.Cryptography;
using System.Text;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;
public static class LocalVaultTests
{
    public static void Register()
    {
        TestRunner.Add("local-vault/durable-roundtrip-and-master", Roundtrip);
        TestRunner.Add("local-vault/publication-failures", PublicationFailures);
        TestRunner.Add("local-vault/framed-record-and-recovery-roundtrip", FramedTransfer);
        TestRunner.Add("local-vault/export-import-and-tamper", Transfer);
        TestRunner.Add("local-vault/archive-rsa-bounds-for-both-recipients", ArchiveRecipientSizes);
        TestRunner.Add("local-vault/failed-validation-preserves-live", InvalidSave);
    }

    private sealed class Protector : IDataProtector
    {
        private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
        public byte[] Protect(byte[] p)
        {
            var result = new byte[p.Length + 28];
            RandomNumberGenerator.Fill(result.AsSpan(0, 12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(result.AsSpan(0, 12), p, result.AsSpan(28), result.AsSpan(12, 16));
            return result;
        }

        public byte[] Unprotect(byte[] b)
        {
            var result = new byte[b.Length - 28];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(b.AsSpan(0, 12), b.AsSpan(28), b.AsSpan(12, 16), result);
            return result;
        }
    }

    private static LocalVaultSnapshot Sample(RSA sign, byte[] master)
    {
        return new LocalVaultSnapshot
        {
            Identity = new CredentialIdentity
            {
                UserId = "local-test",
                VaultId = new string ('a', 32),
                SigningKeyId = Convert.ToHexString(SHA256.HashData(sign.ExportSubjectPublicKeyInfo())).ToLowerInvariant(),
                SigningPublicKey = Convert.ToBase64String(sign.ExportSubjectPublicKeyInfo())
            },
            MasterVerifier = LocalVaultStore.Verifier(master, new string ('a', 32))
        };
    }

    private static string Dir()
    {
        var path = Path.Combine(Path.GetTempPath(), "vaultee-local-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void Roundtrip()
    {
        var dir = Dir();
        try
        {
            using var rsa = RSA.Create(2048);
            var master = RandomNumberGenerator.GetBytes(16);
            var store = new LocalVaultStore(Path.Combine(dir, "vault.vlt"), new Protector());
            var v = Sample(rsa, master);
            store.SetMaster(v, master);
            store.Save(v);
            using var loaded = store.Master(store.Load());
            Assert.True(loaded.Span.SequenceEqual(master), "Master lost.");
            Assert.False(Encoding.UTF8.GetString(File.ReadAllBytes(store.FilePath)).Contains("local-test"), "Metadata leaked.");
            store.Save(v);
            Assert.True(File.Exists(store.FilePath + ".previous"), "Previous vault absent.");
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void ArchiveRecipientSizes()
    {
        var dir = Dir();
        try
        {
            using var key = RSA.Create(2048);
            using var recovery = RSA.Create(4096);
            using var unsupported = RSA.Create(1024);
            var vault = Sample(key, new byte[16]);
            string path = Path.Combine(dir, "backup.vaultee");
            VaultTransfer.Export(path, vault, key, key, recovery);
            var original = File.ReadAllBytes(path);
            Assert.Equal(vault.Identity.VaultId, VaultTransfer.Read(path, recovery, key).Identity.VaultId);
            Assert.Throws<VaultVerifyException>(() => VaultTransfer.Export(path, vault, unsupported, key, recovery));
            Assert.Throws<VaultVerifyException>(() => VaultTransfer.Export(path, vault, key, key, unsupported));
            Assert.False(VaultSignatures.IsSupportedRsaSize(4104), "Oversized recipient accepted.");
            Assert.True(original.SequenceEqual(File.ReadAllBytes(path)), "Invalid recipient replaced a usable backup.");
        }
        finally { Directory.Delete(dir, true); }
    }

    private static void Transfer()
    {
        var dir = Dir();
        try
        {
            using var sign = RSA.Create(2048);
            using var enc = RSA.Create(2048);
            using var wrong = RSA.Create(2048);
            var master = RandomNumberGenerator.GetBytes(16);
            var v = Sample(sign, master);
            v.DeviceMaster = new byte[]
            {
                1,
                2,
                3
            };
            var path = Path.Combine(dir, "export.vaultee");
            VaultTransfer.Export(path, v, enc, sign);
            var imported = VaultTransfer.Read(path, enc, sign);
            Assert.Equal(0, imported.DeviceMaster.Length);
            Assert.Throws<CryptographicException>(() => VaultTransfer.Read(path, enc, wrong));
            Assert.Throws<CryptographicException>(() => VaultTransfer.Read(path, wrong, sign));
            var destination = new LocalVaultStore(Path.Combine(dir, "other.vlt"), new Protector());
            Assert.Throws<CryptographicException>(() => destination.Import(imported, new byte[16]));
            Assert.False(destination.Exists, "Wrong phrase published vault.");
            destination.Import(imported, master);
            using var back = destination.Master(destination.Load());
            Assert.True(back.Span.SequenceEqual(master), "Portable master lost.");
            var bytes = File.ReadAllBytes(path);
            bytes[bytes.Length / 2] ^= 1;
            File.WriteAllBytes(path, bytes);
            Assert.Throws<CryptographicException>(() => VaultTransfer.Read(path, enc, sign));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void InvalidSave()
    {
        var dir = Dir();
        try
        {
            using var rsa = RSA.Create(2048);
            var master = RandomNumberGenerator.GetBytes(16);
            var store = new LocalVaultStore(Path.Combine(dir, "vault.vlt"), new Protector());
            var v = Sample(rsa, master);
            store.SetMaster(v, master);
            store.Save(v);
            var before = File.ReadAllBytes(store.FilePath);
            v.Version = 999;
            Assert.Throws<InvalidDataException>(() => store.Save(v));
            Assert.True(before.SequenceEqual(File.ReadAllBytes(store.FilePath)), "Rejected save modified vault.");
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void PublicationFailures()
    {
        var dir = Dir();
        try
        {
            using var rsa = RSA.Create(2048);
            var master = RandomNumberGenerator.GetBytes(16);
            var store = new LocalVaultStore(Path.Combine(dir, "vault.vlt"), new Protector());
            var v = Sample(rsa, master);
            store.SetMaster(v, master);
            store.Save(v);
            var before = File.ReadAllBytes(store.FilePath);
            foreach (var failure in new[]
            {
                "write",
                "flush",
                "publish"
            }

            )
            {
                LocalVaultStore.PublicationFaultForTests = phase =>
                {
                    if (phase == failure)
                        throw new IOException("Injected publication failure.");
                };
                try
                {
                    Assert.Throws<IOException>(() => store.Save(v));
                    Assert.True(before.SequenceEqual(File.ReadAllBytes(store.FilePath)), "Incomplete replacement published.");
                    Assert.Equal(0, Directory.GetFiles(dir, "*.tmp").Length);
                }
                finally
                {
                    LocalVaultStore.PublicationFaultForTests = null;
                }
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void FramedTransfer()
    {
        var dir = Dir();
        try
        {
            using var sign = RSA.Create(2048);
            using var enc = RSA.Create(2048);
            using var recovery = RSA.Create(2048);
            var master = RandomNumberGenerator.GetBytes(16);
            var v = Sample(sign, master);
            string id = Guid.NewGuid().ToString("N");
            string stamp = DateTimeOffset.UtcNow.ToString("O");
            var file = new CredentialFile
            {
                Version = 3,
                RecordId = id,
                RecordVersion = 1,
                Metadata = new CredentialMetadata
                {
                    RecordId = id,
                    RecordVersion = 1,
                    Name = "synthetic",
                    Created = stamp,
                    Modified = stamp,
                    PasswordChanged = stamp
                },
                Sealed = new SealedRecordDto
                {
                    KeyId = new string ('b', 64),
                    WrappedKey = Convert.ToBase64String(new byte[256]),
                    Nonce = Convert.ToBase64String(new byte[12]),
                    Tag = Convert.ToBase64String(new byte[16]),
                    Ciphertext = Convert.ToBase64String(RandomNumberGenerator.GetBytes(96000)),
                    PinKdf = RecordPin.KdfVaultPbkdf2V1
                }
            };
            CredentialSigner.Sign(file, sign);
            v.Records.Add(file);
            var path = Path.Combine(dir, "framed.vaultee");
            VaultTransfer.Export(path, v, enc, sign, recovery);
            var opened = VaultTransfer.Read(path, recovery, sign);
            Assert.Equal(file.Sealed.Ciphertext, opened.Records.Single().Sealed.Ciphertext);
            Assert.Equal(1, opened.Records.Count);
            var destination = new LocalVaultStore(Path.Combine(dir, "vault.vlt"), new Protector());
            destination.Import(opened, master);
            var old = File.ReadAllBytes(destination.FilePath);
            LocalVaultStore.PublicationFaultForTests = phase =>
            {
                if (phase == "publish")
                    throw new IOException();
            };
            try
            {
                Assert.Throws<IOException>(() => destination.Import(opened, master));
                Assert.True(old.SequenceEqual(File.ReadAllBytes(destination.FilePath)), "Failed import changed live vault.");
            }
            finally
            {
                LocalVaultStore.PublicationFaultForTests = null;
            }

            var duplicate = LocalVaultStore.Parse(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(opened));
            duplicate.Records.Add(duplicate.Records[0]);
            Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(duplicate));
            var raw = File.ReadAllBytes(path);
            Array.Resize(ref raw, raw.Length - 1);
            File.WriteAllBytes(path, raw);
            Assert.Throws<CryptographicException>(() => VaultTransfer.Read(path, enc, sign));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
