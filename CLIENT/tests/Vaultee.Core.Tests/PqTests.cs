using System.Security.Cryptography;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

public static class PqTests
{
    public static void Register()
    {
        TestRunner.Add("pqc/mldsa-roundtrip", RoundTrip);
        TestRunner.Add("pqc/mldsa-unsupported-fails-closed", UnsupportedFailsClosed);
        TestRunner.Add("pqc/seed-roundtrip", SeedRoundtrip);
        TestRunner.Add("pqc/seed-wrong-vault-rejected", SeedWrongVault);
        TestRunner.Add("pqc/seed-tamper-rejected", SeedTamper);
        TestRunner.Add("pqc/seed-missing-fails-closed", SeedMissing);
        TestRunner.Add("pqc/dual-record-roundtrip", DualRecordRoundtrip);
        TestRunner.Add("pqc/dual-record-tamper-rejected", DualRecordTamper);
        TestRunner.Add("pqc/dual-record-wrong-pq-key-rejected", DualRecordWrongKey);
        TestRunner.Add("pqc/dual-record-retired-key-verifies", DualRecordRetiredKey);
        TestRunner.Add("pqc/dual-record-rsa-only-stable", RsaOnlyStable);
        TestRunner.Add("pqc/export-v3-roundtrip", ExportV3Roundtrip);
        TestRunner.Add("pqc/export-v3-wrong-expected-id-rejected", ExportV3WrongId);
        TestRunner.Add("pqc/export-v3-tamper-rejected", ExportV3Tamper);
        TestRunner.Add("pqc/export-v3-v1-mutual-reject", ExportV3V1MutualReject);
        TestRunner.Add("pqc/export-v1-carries-pq-content", ExportV1CarriesPq);
        TestRunner.Add("pqc/export-v4-roundtrip", ExportV4Roundtrip);
        TestRunner.Add("pqc/export-v4-wrong-expected-id-rejected", ExportV4WrongId);
        TestRunner.Add("pqc/legacy-file-without-pq-members-opens", LegacyFileOpens);
        TestRunner.Add("pqc/unsupported-v3-read-fails-closed", UnsupportedV3Read);
        TestRunner.Add("pqc/identity-rsa-only-ignores-pq", IdentityRsaOnly);
        TestRunner.Add("pqc/identity-pq-validation", IdentityPqValidation);
        TestRunner.Add("pqc/unsupported-load-fails-closed", UnsupportedLoadFailsClosed);
    }

    private static void RequireSupported()
    {
        if (!PqSignatures.IsSupported)
        {
            throw new TestSkippedException("ML-DSA is not supported on this platform.");
        }
    }

    private static void RoundTrip()
    {
        RequireSupported();
        using var key = PqSignatures.GenerateKey();
        Assert.Equal(MLDsaAlgorithm.MLDsa65, key.Algorithm);
        byte[] message = "synthetic-pq-message"u8.ToArray();
        byte[] sig = PqSignatures.Sign(key, message, PqSignatures.RecordContext);
        Assert.Equal(PqSignatures.SignatureSizeInBytes, sig.Length);
        Assert.True(PqSignatures.Verify(key, message, sig, PqSignatures.RecordContext), "Valid PQ signature rejected.");
        sig[sig.Length / 2] ^= 1;
        Assert.False(PqSignatures.Verify(key, message, sig, PqSignatures.RecordContext), "Tampered PQ signature accepted.");
        Assert.False(PqSignatures.Verify(key, message, sig, PqSignatures.HeaderContext), "Cross-context PQ signature accepted.");
        using var other = PqSignatures.GenerateKey();
        byte[] fresh = PqSignatures.Sign(key, message, PqSignatures.RecordContext);
        Assert.False(PqSignatures.Verify(other, message, fresh, PqSignatures.RecordContext), "Wrong-key PQ signature accepted.");
        string id = PqSignatures.SigningKeyIdForMLDsa(key);
        Assert.Equal(64, id.Length);
        using var pub = PqSignatures.ImportPublicKey(key.ExportMLDsaPublicKey());
        Assert.Equal(id, PqSignatures.SigningKeyIdForMLDsa(pub));
        Assert.True(PqSignatures.Verify(pub, message, fresh, PqSignatures.RecordContext), "SPKI-imported PQ key rejected.");
    }

    private static void UnsupportedFailsClosed()
    {
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            Assert.False(PqSignatures.IsSupported, "Probe override ignored.");
            Assert.Throws<InvalidOperationException>(() => PqSignatures.GenerateKey());
            Assert.Throws<InvalidOperationException>(() => PqSignatures.RequireSupported());
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private sealed class XorProtector : IDataProtector
    {
        public byte[] Protect(byte[] plaintext)
        {
            byte[] copy = plaintext.ToArray();
            for (int i = 0; i < copy.Length; i++) copy[i] ^= 0x5A;
            return copy;
        }

        public byte[] Unprotect(byte[] protectedBlob)
        {
            byte[] copy = protectedBlob.ToArray();
            for (int i = 0; i < copy.Length; i++) copy[i] ^= 0x5A;
            return copy;
        }
    }

    private static string Dir()
    {
        var path = Path.Combine(Path.GetTempPath(), "vaultee-pq-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void SeedRoundtrip()
    {
        var dir = Dir();
        try
        {
            var store = new PqSeedStore(Path.Combine(dir, "pq-seed.dat"), new XorProtector());
            string vaultId = new string('a', 32);
            byte[] seed = RandomNumberGenerator.GetBytes(PqSignatures.PrivateSeedSizeInBytes);
            try
            {
                store.Save(vaultId, seed);
                Assert.True(store.Exists, "Seed file missing after save.");
                using var loaded = store.Load(vaultId);
                Assert.True(loaded.Span.SequenceEqual(seed), "Seed lost.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void SeedWrongVault()
    {
        var dir = Dir();
        try
        {
            var store = new PqSeedStore(Path.Combine(dir, "pq-seed.dat"), new XorProtector());
            byte[] seed = RandomNumberGenerator.GetBytes(PqSignatures.PrivateSeedSizeInBytes);
            try
            {
                store.Save(new string('a', 32), seed);
                Assert.Throws<CryptographicException>(() => store.Load(new string('b', 32)));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void SeedTamper()
    {
        var dir = Dir();
        try
        {
            string path = Path.Combine(dir, "pq-seed.dat");
            var store = new PqSeedStore(path, new XorProtector());
            string vaultId = new string('a', 32);
            byte[] seed = RandomNumberGenerator.GetBytes(PqSignatures.PrivateSeedSizeInBytes);
            try
            {
                store.Save(vaultId, seed);
                byte[] blob = File.ReadAllBytes(path);
                blob[0] ^= 1;
                File.WriteAllBytes(path, blob);
                Assert.Throws<CryptographicException>(() => store.Load(vaultId));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void SeedMissing()
    {
        var dir = Dir();
        try
        {
            var store = new PqSeedStore(Path.Combine(dir, "pq-seed.dat"), new XorProtector());
            Assert.False(store.Exists, "Seed file exists before save.");
            Assert.Throws<InvalidOperationException>(() => store.Load(new string('a', 32)));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static LocalVaultSnapshot SampleVault()
    {
        using var rsa = RSA.Create(2048);
        byte[] master = RandomNumberGenerator.GetBytes(16);
        try
        {
            var v = new LocalVaultSnapshot
            {
                Identity = new CredentialIdentity
                {
                    UserId = "local-test",
                    VaultId = new string('a', 32),
                    SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant(),
                    SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())
                },
                MasterVerifier = LocalVaultStore.Verifier(master, new string('a', 32))
            };
            return v;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
        }
    }

    private static CredentialFile SampleRecord(RSA rsa, string keyId)
    {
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
                KeyId = keyId,
                WrappedKey = Convert.ToBase64String(new byte[256]),
                Nonce = Convert.ToBase64String(new byte[12]),
                Tag = Convert.ToBase64String(new byte[16]),
                Ciphertext = Convert.ToBase64String(new byte[32]),
                PinKdf = RecordPin.KdfVaultPbkdf2V1
            }
        };
        CredentialSigner.Sign(file, rsa);
        return file;
    }

    private static void DualRecordRoundtrip()
    {
        RequireSupported();
        using var rsa = RSA.Create(2048);
        using var pq = PqSignatures.GenerateKey();
        var v = SampleVault();
        v.Identity.SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        v.Identity.SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        v.Identity.PqSigningKeyId = PqSignatures.SigningKeyIdForMLDsa(pq);
        v.Identity.PqSigningPublicKey = Convert.ToBase64String(pq.ExportMLDsaPublicKey());
        var file = SampleRecord(rsa, new string('b', 64));
        CredentialSigner.SignDual(file, rsa, pq);
        Assert.True(file.PqSignature is not null, "Dual signing left no PQ slot.");
        v.Records.Add(file);
        LocalVaultStore.Validate(v);
    }

    private static void DualRecordTamper()
    {
        RequireSupported();
        using var rsa = RSA.Create(2048);
        using var pq = PqSignatures.GenerateKey();
        var v = SampleVault();
        v.Identity.SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        v.Identity.SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        v.Identity.PqSigningKeyId = PqSignatures.SigningKeyIdForMLDsa(pq);
        v.Identity.PqSigningPublicKey = Convert.ToBase64String(pq.ExportMLDsaPublicKey());
        var file = SampleRecord(rsa, new string('b', 64));
        CredentialSigner.SignDual(file, rsa, pq);
        v.Records.Add(file);
        LocalVaultStore.Validate(v);

        byte[] sig = Convert.FromBase64String(file.PqSignature!.Sig);
        sig[sig.Length / 2] ^= 1;
        file.PqSignature.Sig = Convert.ToBase64String(sig);
        Assert.Throws<RecordSignatureException>(() => LocalVaultStore.Validate(v));

        CredentialSigner.SignDual(file, rsa, pq);
        LocalVaultStore.Validate(v);
        file.PqSignature = null;
        Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(v));
    }

    private static void DualRecordWrongKey()
    {
        RequireSupported();
        using var rsa = RSA.Create(2048);
        using var pq = PqSignatures.GenerateKey();
        using var other = PqSignatures.GenerateKey();
        var v = SampleVault();
        v.Identity.SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        v.Identity.SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        v.Identity.PqSigningKeyId = PqSignatures.SigningKeyIdForMLDsa(pq);
        v.Identity.PqSigningPublicKey = Convert.ToBase64String(pq.ExportMLDsaPublicKey());
        var file = SampleRecord(rsa, new string('b', 64));
        CredentialSigner.SignDual(file, rsa, other);
        v.Records.Add(file);
        Assert.Throws<RecordSignatureException>(() => LocalVaultStore.Validate(v));
    }

    private static void DualRecordRetiredKey()
    {
        RequireSupported();
        using var rsa = RSA.Create(2048);
        using var current = PqSignatures.GenerateKey();
        using var retired = PqSignatures.GenerateKey();
        var v = SampleVault();
        v.Identity.SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        v.Identity.SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        v.Identity.PqSigningKeyId = PqSignatures.SigningKeyIdForMLDsa(current);
        v.Identity.PqSigningPublicKey = Convert.ToBase64String(current.ExportMLDsaPublicKey());
        v.Identity.RetiredPqSigningKeys.Add(new RetiredSigningKey
        {
            KeyId = PqSignatures.SigningKeyIdForMLDsa(retired),
            PublicKey = Convert.ToBase64String(retired.ExportMLDsaPublicKey())
        });
        var file = SampleRecord(rsa, new string('b', 64));
        CredentialSigner.SignDual(file, rsa, retired);
        v.Records.Add(file);
        LocalVaultStore.Validate(v);
    }

    private static void RsaOnlyStable()
    {
        using var rsa = RSA.Create(2048);
        var file = SampleRecord(rsa, new string('b', 64));
        Assert.True(file.PqSignature is null, "RSA-only signing wrote a PQ slot.");
        byte[] json = CredentialStore.InnerToJson(file);
        try
        {
            string text = System.Text.Encoding.UTF8.GetString(json);
            Assert.False(text.Contains("PqSignature", StringComparison.Ordinal), "RSA-only record JSON changed shape.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
        var v = SampleVault();
        v.Identity.SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        v.Identity.SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        v.Records.Add(file);
        LocalVaultStore.Validate(v);
    }

    private sealed class TransferFixture : IDisposable
    {
        internal readonly RSA Sign = RSA.Create(2048);
        internal readonly RSA Enc = RSA.Create(2048);
        internal readonly MLDsa Pq;
        internal readonly string VaultId = Pwv2Snapshots.RandomId();
        internal readonly SecretBuffer Master;
        private readonly RSAParameters encParameters;
        private readonly string directory = Path.Combine(Path.GetTempPath(), "vaultee-pq-transfer-" + Guid.NewGuid().ToString("N"));

        internal TransferFixture()
        {
            Directory.CreateDirectory(directory);
            Pq = PqSignatures.GenerateKey();
            var master = new SecretBuffer(VaultMnemonic.EntropyBytes);
            RandomNumberGenerator.Fill(master.Span);
            Master = master;
            encParameters = Enc.ExportParameters(true);
        }

        internal string PathName(string name) => Path.Combine(directory, name);

        internal static string RsaKeyId(RSA rsa) =>
            Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();

        internal string PqKeyId => PqSignatures.SigningKeyIdForMLDsa(Pq);

        internal RSA? OpenPrivate(string keyId)
        {
            if (keyId != RsaKeyId(Enc))
                return null;
            var rsa = RSA.Create();
            rsa.ImportParameters(encParameters);
            return rsa;
        }

        internal CredentialFile SealRecord(string name)
        {
            var input = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, name, "pw-" + name);
            input.PinUtf8 = SecretBuffer.FromText("123456");
            try
            {
                var component = RecordCrypto.SealRecord(input, Pwv2Snapshots.UserId, VaultId, Enc,
                    RsaKeyId(Enc), null, null, Master);
                try
                {
                    var file = new CredentialFile
                    {
                        Version = 3,
                        RecordId = input.RecordId,
                        RecordVersion = input.RecordVersion,
                        Sealed = SealedRecordDto.FromSealedComponent(component.Sealed),
                        Metadata = new CredentialMetadata
                        {
                            RecordId = input.RecordId,
                            RecordVersion = input.RecordVersion,
                            Name = input.Name,
                            Url = input.Url,
                            Username = input.Username,
                            Created = input.Created.ToString("O"),
                            Modified = input.Modified.ToString("O"),
                            PasswordChanged = input.PasswordChanged.ToString("O"),
                        },
                    };
                    CredentialSigner.SignDual(file, Sign, Pq);
                    return file;
                }
                finally
                {
                    component.Sealed.Clear();
                }
            }
            finally
            {
                input.Clear();
            }
        }

        internal LocalVaultSnapshot Snapshot(params CredentialFile[] records) => new()
        {
            Identity = new CredentialIdentity
            {
                UserId = Pwv2Snapshots.UserId,
                VaultId = VaultId,
                SigningKeyId = RsaKeyId(Sign),
                SigningPublicKey = Convert.ToBase64String(Sign.ExportSubjectPublicKeyInfo()),
                PqSigningKeyId = PqKeyId,
                PqSigningPublicKey = Convert.ToBase64String(Pq.ExportMLDsaPublicKey()),
            },
            Records = records.ToList(),
            MasterVerifier = LocalVaultStore.Verifier(Master.Span, VaultId),
        };

        public void Dispose()
        {
            Sign.Dispose();
            Enc.Dispose();
            Pq.Dispose();
            Master.Dispose();
            Directory.Delete(directory, true);
        }
    }

    private static void ExportV3Roundtrip()
    {
        RequireSupported();
        using var f = new TransferFixture();
        var record = f.SealRecord("bank");
        string file = f.PathName("v3.vaultee");
        VaultTransfer.Export(file, f.Snapshot(record), f.Enc, f.Sign, null, f.Pq);
        Assert.Equal(new ExportPeek(3, null), VaultTransfer.PeekExport(file));
        Assert.Equal(f.PqKeyId, VaultTransfer.PeekPqFingerprint(file));
        var opened = VaultTransfer.ReadV3(file, f.Enc, f.Sign, f.PqKeyId);
        Assert.Equal(1, opened.Records.Count);
        Assert.Equal(f.PqKeyId, opened.Identity.PqSigningKeyId);
        Assert.True(opened.Records.Single().PqSignature is not null, "PQ slot lost in transfer.");
    }

    private static void ExportV3WrongId()
    {
        RequireSupported();
        using var f = new TransferFixture();
        string file = f.PathName("v3.vaultee");
        VaultTransfer.Export(file, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign, null, f.Pq);
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadV3(file, f.Enc, f.Sign, new string('0', 64)));
    }

    private static void ExportV3Tamper()
    {
        RequireSupported();
        using var f = new TransferFixture();
        string file = f.PathName("v3.vaultee");
        VaultTransfer.Export(file, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign, null, f.Pq);
        byte[] blob = File.ReadAllBytes(file);
        blob[blob.Length - 1] ^= 1;
        File.WriteAllBytes(file, blob);
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadV3(file, f.Enc, f.Sign, f.PqKeyId));
        VaultTransfer.Export(file, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign, null, f.Pq);
        blob = File.ReadAllBytes(file);
        blob[blob.Length / 2] ^= 1;
        File.WriteAllBytes(file, blob);
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadV3(file, f.Enc, f.Sign, f.PqKeyId));
    }

    private static void ExportV3V1MutualReject()
    {
        RequireSupported();
        using var f = new TransferFixture();
        string v1 = f.PathName("v1.vaultee");
        VaultTransfer.Export(v1, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign);
        Assert.Equal(new ExportPeek(1, null), VaultTransfer.PeekExport(v1));
        Assert.Throws<InvalidDataException>(() => VaultTransfer.PeekPqFingerprint(v1));
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadV3(v1, f.Enc, f.Sign, f.PqKeyId));
        string v3 = f.PathName("v3.vaultee");
        VaultTransfer.Export(v3, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign, null, f.Pq);
        Assert.Throws<CryptographicException>(() => VaultTransfer.Read(v3, f.Enc, f.Sign));
    }

    private static void ExportV1CarriesPq()
    {
        RequireSupported();
        using var f = new TransferFixture();
        string file = f.PathName("v1.vaultee");
        VaultTransfer.Export(file, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign);
        var opened = VaultTransfer.Read(file, f.Enc, f.Sign);
        Assert.Equal(f.PqKeyId, opened.Identity.PqSigningKeyId);
        Assert.True(opened.Records.Single().PqSignature is not null, "PQ content lost in v1 transfer.");
    }

    private static void ExportV4Roundtrip()
    {
        RequireSupported();
        using var f = new TransferFixture();
        var record = f.SealRecord("bank");
        using var code = VaultTransfer.GenerateExportCode();
        string file = f.PathName("v4.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(record), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode, f.Pq);
        Assert.Equal(new ExportPeek(4, ExportSecretKind.GeneratedCode), VaultTransfer.PeekExport(file));
        Assert.Equal(f.PqKeyId, VaultTransfer.PeekPqFingerprint(file));
        using var archive = VaultTransfer.ReadPortableV4(file, code, f.Sign, f.PqKeyId);
        Assert.Equal(f.PqKeyId, archive.Snapshot.Identity.PqSigningKeyId);
        using var recordKey = archive.OpenRecordKey(record.RecordId, record.RecordVersion, record.Sealed.KeyId);
        Assert.Equal(32, recordKey.Length);
    }

    private static void ExportV4WrongId()
    {
        RequireSupported();
        using var f = new TransferFixture();
        using var code = VaultTransfer.GenerateExportCode();
        string file = f.PathName("v4.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode, f.Pq);
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadPortableV4(file, code, f.Sign, new string('0', 64)));
    }

    private static void LegacyFileOpens()
    {
        using var rsa = RSA.Create(2048);
        var v = SampleVault();
        v.Identity.SigningKeyId = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        v.Identity.SigningPublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(v, LocalVaultStore.Options);
        string text = System.Text.Encoding.UTF8.GetString(json);
        Assert.False(text.Contains("PqSigningKeyId", StringComparison.Ordinal), "RSA-only save carries PQ members.");
        text = text.Replace(",\"RetiredPqSigningKeys\":[]", "");
        var parsed = LocalVaultStore.Parse(System.Text.Encoding.UTF8.GetBytes(text));
        Assert.False(parsed.Identity.IsPqEnrolled, "Legacy file gained PQ enrollment.");
        LocalVaultStore.Validate(parsed);
    }

    private static void UnsupportedV3Read()
    {
        RequireSupported();
        using var f = new TransferFixture();
        string file = f.PathName("v3.vaultee");
        VaultTransfer.Export(file, f.Snapshot(f.SealRecord("bank")), f.Enc, f.Sign, null, f.Pq);
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            Assert.Throws<InvalidOperationException>(() => VaultTransfer.ReadV3(file, f.Enc, f.Sign, f.PqKeyId));
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void IdentityRsaOnly()
    {
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            LocalVaultStore.Validate(SampleVault());
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void IdentityPqValidation()
    {
        RequireSupported();
        using var key = PqSignatures.GenerateKey();
        string goodId = PqSignatures.SigningKeyIdForMLDsa(key);
        string goodKey = Convert.ToBase64String(key.ExportMLDsaPublicKey());
        var valid = SampleVault();
        valid.Identity.PqSigningKeyId = goodId;
        valid.Identity.PqSigningPublicKey = goodKey;
        LocalVaultStore.Validate(valid);

        var incomplete = SampleVault();
        incomplete.Identity.PqSigningKeyId = goodId;
        Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(incomplete));

        var badLength = SampleVault();
        badLength.Identity.PqSigningKeyId = goodId;
        badLength.Identity.PqSigningPublicKey = Convert.ToBase64String(new byte[16]);
        Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(badLength));

        var mismatch = SampleVault();
        mismatch.Identity.PqSigningKeyId = new string('0', 64);
        mismatch.Identity.PqSigningPublicKey = goodKey;
        Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(mismatch));

        var dup = SampleVault();
        dup.Identity.PqSigningKeyId = goodId;
        dup.Identity.PqSigningPublicKey = goodKey;
        dup.Identity.RetiredPqSigningKeys.Add(new RetiredSigningKey { KeyId = goodId, PublicKey = goodKey });
        Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(dup));

        var overCap = SampleVault();
        overCap.Identity.PqSigningKeyId = goodId;
        overCap.Identity.PqSigningPublicKey = goodKey;
        using var other = PqSignatures.GenerateKey();
        string otherId = PqSignatures.SigningKeyIdForMLDsa(other);
        string otherKey = Convert.ToBase64String(other.ExportMLDsaPublicKey());
        for (int i = 0; i <= CredentialIdentity.MaxRetiredKeys; i++)
            overCap.Identity.RetiredPqSigningKeys.Add(new RetiredSigningKey { KeyId = otherId + i, PublicKey = otherKey });
        Assert.Throws<InvalidDataException>(() => LocalVaultStore.Validate(overCap));
    }

    private static void UnsupportedLoadFailsClosed()
    {
        var dir = Dir();
        try
        {
            using var rsa = RSA.Create(2048);
            byte[] master = RandomNumberGenerator.GetBytes(16);
            try
            {
                var protector = new XorProtector();
                var store = new LocalVaultStore(Path.Combine(dir, "vault.vlt"), protector);
                var v = SampleVault();
                v.MasterVerifier = LocalVaultStore.Verifier(master, v.Identity.VaultId);
                byte[] zeros = new byte[PqSignatures.PublicKeySizeInBytes];
                v.Identity.PqSigningKeyId = Convert.ToHexString(SHA256.HashData(zeros)).ToLowerInvariant();
                v.Identity.PqSigningPublicKey = Convert.ToBase64String(zeros);
                store.SetMaster(v, master);
                var probe = PqSignatures.IsSupportedProbe;
                PqSignatures.IsSupportedProbe = () => false;
                try
                {
                    Assert.Throws<InvalidOperationException>(() => store.Save(v));
                }
                finally
                {
                    PqSignatures.IsSupportedProbe = probe;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(master);
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
