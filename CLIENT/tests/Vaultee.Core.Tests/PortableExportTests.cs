// Portable (password/code) transfer envelope v2: round-trips through
// the export wraps with PIN + master intact, version/kind peeking,
// v1/v2 mutual rejection, tampered-recipient rejection via re-signed
// fixtures, fail-closed translation, verbatim payload records, and
// empty-vault portability.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

public static class PortableExportTests
{
    public static void Register()
    {
        TestRunner.Add("portable/randomized-roundtrips-and-rejection", RandomizedRoundtrips);
        TestRunner.Add("portable/code-roundtrip-opens-records", CodeRoundtrip);
        TestRunner.Add("portable/password-roundtrip-and-wrong-secret", PasswordRoundtrip);
        TestRunner.Add("portable/peek-reports-version-and-kind", PeekKind);
        TestRunner.Add("portable/envelope-versions-reject-each-other", CrossReject);
        TestRunner.Add("portable/recipient-tampering-rejected", RecipientTampering);
        TestRunner.Add("portable/wrap-tampering-rejected", WrapTampering);
        TestRunner.Add("portable/wrap-record-matching", WrapRecordMatching);
        TestRunner.Add("portable/export-fails-closed-without-unwrap-key", UnwrappableFails);
        TestRunner.Add("portable/payload-keeps-records-verbatim", PayloadVerbatim);
        TestRunner.Add("portable/empty-vault-roundtrip", EmptyVault);
    }

    private static void RandomizedRoundtrips()
    {
        string? configured = Environment.GetEnvironmentVariable("VAULTEE_E2E_SEED");
        int seed = configured is null ? RandomNumberGenerator.GetInt32(int.MaxValue)
            : int.Parse(configured, System.Globalization.CultureInfo.InvariantCulture);
        string mode = Environment.GetEnvironmentVariable("VAULTEE_E2E_MODE") ?? "full";
        if (mode is not ("full" or "extended")) throw new InvalidOperationException("Unknown VAULTEE_E2E_MODE.");
        var random = new Random(seed);
        Console.WriteLine($"Randomized portable campaign seed={seed}, mode={mode}");
        int rounds = mode == "extended" ? 10 : 1;
        for (int round = 0; round < rounds; round++)
        foreach (int count in new[] { 0, 1, random.Next(3, 9) })
        foreach (var kind in new[] { ExportSecretKind.GeneratedCode, ExportSecretKind.UserPassword })
        {
            using var f = new Fixture();
            var records = new List<CredentialFile>();
            var expected = new List<(string Password, string Pin)>();
            for (int i = 0; i < count; i++)
            {
                string password = "Q7! café 日本語\n" + random.NextInt64().ToString("x");
                string pin = random.Next(100000, 1000000).ToString(System.Globalization.CultureInfo.InvariantCulture);
                expected.Add((password, pin));
                records.Add(f.SealRecord("entry-" + i + "-" + random.NextInt64().ToString("x"), password, pin));
            }
            using var secret = kind == ExportSecretKind.GeneratedCode ? VaultTransfer.GenerateExportCode()
                : SecretBuffer.FromText("Q7!" + random.NextInt64().ToString("x") + "café-Z9");
            string file = f.PathName("random.vaultee");
            VaultTransfer.ExportPortable(file, f.Snapshot(records.ToArray()), f.Enc, f.Sign, null,
                f.OpenPrivate, secret, kind);
            using (var archive = VaultTransfer.ReadPortable(file, secret, f.Sign))
            {
                Assert.Equal(count, archive.Snapshot.Records.Count);
                for (int i = 0; i < count; i++)
                {
                    var record = archive.Snapshot.Records.Single(r => r.RecordId == records[i].RecordId);
                    Assert.True(CredentialStore.InnerToJson(record).AsSpan().SequenceEqual(CredentialStore.InnerToJson(records[i])),
                        "Roundtrip changed sealed record bytes.");
                    Assert.True(f.OpenPassword(archive, record, expected[i].Pin) == expected[i].Password,
                        "Randomized record contents differ.");
                    string wrongPin = expected[i].Pin == "000000" ? "999999" : "000000";
                    Assert.Throws<VaultPinException>(() => f.OpenPassword(archive, record, wrongPin));
                }
            }
            using var wrong = SecretBuffer.FromText("Definitely-not-the-export-secret");
            Assert.Throws<CryptographicException>(() => VaultTransfer.ReadPortable(file, wrong, f.Sign));
            Reject(() => { using var ignored = VaultTransfer.ReadPortable(file, secret, f.Stranger); });
            byte[] original = File.ReadAllBytes(file);
            foreach (string mutation in new[] { "empty", "truncate", "flip", "append", "version" })
            {
                byte[] damaged = (byte[])original.Clone();
                switch (mutation)
                {
                    case "empty": damaged = []; break;
                    case "truncate": Array.Resize(ref damaged, random.Next(1, damaged.Length)); break;
                    case "flip": damaged[random.Next(16, damaged.Length)] ^= 1; break;
                    case "append": Array.Resize(ref damaged, damaged.Length + 1); break;
                    case "version": damaged[15] = (byte)'9'; break;
                }
                string bad = f.PathName(mutation + ".vaultee");
                File.WriteAllBytes(bad, damaged);
                Reject(() => { using var ignored = VaultTransfer.ReadPortable(bad, secret, f.Sign); });
                Assert.True(File.ReadAllBytes(file).AsSpan().SequenceEqual(original), "Rejected input changed the source archive.");
            }
            using var reopened = VaultTransfer.ReadPortable(file, secret, f.Sign);
            Assert.Equal(count, reopened.Snapshot.Records.Count);
        }
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException or VaultFormatException or EndOfStreamException)
        { return; }
        throw new TestFailureException("Invalid archive was accepted.");
    }

    private sealed class Fixture : IDisposable
    {
        internal readonly RSA Sign = RSA.Create(2048);
        internal readonly RSA Enc = RSA.Create(2048);
        internal readonly RSA Enc2 = RSA.Create(2048);
        internal readonly RSA Stranger = RSA.Create(2048);
        internal readonly string VaultId = Pwv2Snapshots.RandomId();
        internal readonly SecretBuffer Master;
        private readonly RSAParameters encParameters;
        private readonly string directory = Path.Combine(Path.GetTempPath(), "vaultee-portable-" + Guid.NewGuid().ToString("N"));

        internal Fixture()
        {
            Directory.CreateDirectory(directory);
            var master = new SecretBuffer(VaultMnemonic.EntropyBytes);
            RandomNumberGenerator.Fill(master.Span);
            Master = master;
            encParameters = Enc.ExportParameters(true);
        }

        internal string PathName(string name) => Path.Combine(directory, name);

        internal static string KeyId(RSA rsa) =>
            Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();

        internal RSA? OpenPrivate(string keyId)
        {
            if (keyId != KeyId(Enc))
                return null;
            var rsa = RSA.Create();
            rsa.ImportParameters(encParameters);
            return rsa;
        }

        internal CredentialFile SealRecord(string name, string password, string pin, RSA? wrap = null)
        {
            wrap ??= Enc;
            var input = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, name, password, "note-" + name);
            input.PinUtf8 = SecretBuffer.FromText(pin);
            try
            {
                var component = RecordCrypto.SealRecord(input, Pwv2Snapshots.UserId, VaultId, wrap,
                    KeyId(wrap), null, null, Master);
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
                            Tags = new List<string>(),
                            Created = input.Created.ToString("O"),
                            Modified = input.Modified.ToString("O"),
                            PasswordChanged = input.PasswordChanged.ToString("O"),
                        },
                    };
                    CredentialSigner.Sign(file, Sign);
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
                SigningKeyId = KeyId(Sign),
                SigningPublicKey = Convert.ToBase64String(Sign.ExportSubjectPublicKeyInfo()),
            },
            Records = records.ToList(),
            MasterVerifier = LocalVaultStore.Verifier(Master.Span, VaultId),
        };

        internal static RecordOpenContext OpenContext(string vaultId, CredentialFile record)
        {
            var m = record.Metadata;
            return new RecordOpenContext
            {
                UserId = Pwv2Snapshots.UserId,
                VaultId = vaultId,
                ExpectedMetadata = new RecordMetadata
                {
                    RecordId = record.RecordId,
                    RecordVersion = record.RecordVersion,
                    IsSecureNote = m.RecordType == "secure-note",
                    Name = m.Name,
                    Url = m.Url,
                    Username = m.Username,
                    Created = DateTimeOffset.Parse(m.Created),
                    Modified = DateTimeOffset.Parse(m.Modified),
                    PasswordChanged = DateTimeOffset.Parse(m.PasswordChanged),
                },
            };
        }

        internal string OpenPassword(PortableArchive archive, CredentialFile record, string pin)
        {
            using var cardKey = archive.OpenRecordKey(record.RecordId, record.RecordVersion, record.Sealed.KeyId);
            var component = new RecordComponent
            {
                RecordId = record.RecordId,
                RecordVersion = record.RecordVersion,
                Sealed = record.Sealed.ToSealedComponent(),
            };
            try
            {
                using var scope = new Pwv2Snapshots.LeaseScope();
                using var candidate = SecretBuffer.FromText(pin);
                using var opened = RecordCrypto.OpenRecordWithCardKey(component, OpenContext(VaultId, record),
                    scope.Lease, [candidate], Master, null, cardKey);
                return opened.PasswordString();
            }
            finally
            {
                component.Sealed.Clear();
            }
        }

        public void Dispose()
        {
            Sign.Dispose();
            Enc.Dispose();
            Enc2.Dispose();
            Stranger.Dispose();
            Master.Dispose();
            Directory.Delete(directory, true);
        }
    }

    private static void CodeRoundtrip()
    {
        using var f = new Fixture();
        var first = f.SealRecord("bank", "s3cr3t-bank", "123456");
        var second = f.SealRecord("mail", "s3cr3t-mail", "654321");
        using var code = VaultTransfer.GenerateExportCode();
        Assert.Equal(16, code.Length);
        string file = f.PathName("code.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(first, second), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode);
        Assert.Equal(new ExportPeek(2, ExportSecretKind.GeneratedCode), VaultTransfer.PeekExport(file));
        using var archive = VaultTransfer.ReadPortable(file, code, f.Sign);
        Assert.Equal(ExportSecretKind.GeneratedCode, archive.SecretKind);
        Assert.Equal(2, archive.Snapshot.Records.Count);
        Assert.Equal("s3cr3t-bank", f.OpenPassword(archive, first, "123456"));
        Assert.Equal("s3cr3t-mail", f.OpenPassword(archive, second, "654321"));
        Assert.Throws<VaultPinException>(() => f.OpenPassword(archive, first, "000000"));
    }

    private static void PasswordRoundtrip()
    {
        using var f = new Fixture();
        var record = f.SealRecord("bank", "s3cr3t-bank", "123456");
        using var password = SecretBuffer.FromText("correct horse battery staple 7271");
        string file = f.PathName("password.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(record), f.Enc, f.Sign, null,
            f.OpenPrivate, password, ExportSecretKind.UserPassword);
        Assert.Equal(new ExportPeek(2, ExportSecretKind.UserPassword), VaultTransfer.PeekExport(file));
        using var archive = VaultTransfer.ReadPortable(file, password, f.Sign);
        Assert.Equal("s3cr3t-bank", f.OpenPassword(archive, record, "123456"));
        using var wrong = SecretBuffer.FromText("correct horse battery staple 7272");
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadPortable(file, wrong, f.Sign));
        using var again = VaultTransfer.ReadPortable(file, password, f.Sign);
        Assert.Equal("s3cr3t-bank", f.OpenPassword(again, record, "123456"));
    }

    private static void PeekKind()
    {
        using var f = new Fixture();
        var record = f.SealRecord("bank", "s3cr3t-bank", "123456");
        string v1 = f.PathName("v1.vaultee");
        VaultTransfer.Export(v1, f.Snapshot(record), f.Enc, f.Sign);
        Assert.Equal(new ExportPeek(1, null), VaultTransfer.PeekExport(v1));
        using var code = VaultTransfer.GenerateExportCode();
        string v2 = f.PathName("v2.vaultee");
        VaultTransfer.ExportPortable(v2, f.Snapshot(record), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode);
        Assert.Equal(new ExportPeek(2, ExportSecretKind.GeneratedCode), VaultTransfer.PeekExport(v2));
        string garbage = f.PathName("garbage.vaultee");
        File.WriteAllBytes(garbage, new byte[] { 1, 2, 3 });
        Assert.Throws<InvalidDataException>(() => VaultTransfer.PeekExport(garbage));
        string empty = f.PathName("empty.vaultee");
        File.WriteAllBytes(empty, []);
        Assert.Throws<InvalidDataException>(() => VaultTransfer.PeekExport(empty));
    }

    private static void CrossReject()
    {
        using var f = new Fixture();
        var record = f.SealRecord("bank", "s3cr3t-bank", "123456");
        string v1 = f.PathName("v1.vaultee");
        VaultTransfer.Export(v1, f.Snapshot(record), f.Enc, f.Sign);
        using var code = VaultTransfer.GenerateExportCode();
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(v1, code, f.Sign));
        string v2 = f.PathName("v2.vaultee");
        VaultTransfer.ExportPortable(v2, f.Snapshot(record), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode);
        Assert.Throws<InvalidDataException>(() => VaultTransfer.Read(v2, f.Enc, f.Sign));
    }

    private static (int PasswordLength, int Kind, int Iterations, int Count, int FirstEntry, int Unsigned) LayoutV2(byte[] file)
    {
        using var stream = new MemoryStream(file, false);
        using var reader = new BinaryReader(stream);
        reader.ReadBytes(16);
        reader.ReadInt32();
        reader.ReadBytes(reader.ReadInt32());
        int secondary = reader.ReadInt32();
        if (secondary != 0)
            reader.ReadBytes(secondary);
        int passwordLength = (int)stream.Position;
        reader.ReadInt32();
        int kind = (int)stream.Position;
        reader.ReadByte();
        reader.ReadBytes(16);
        int iterations = (int)stream.Position;
        reader.ReadInt32();
        reader.ReadBytes(12 + 32 + 16);
        int count = (int)stream.Position;
        reader.ReadInt32();
        int firstEntry = (int)stream.Position;
        return (passwordLength, kind, iterations, count, firstEntry, file.Length - 256);
    }

    private static string Resigned(Fixture f, string name, byte[] file, Action<byte[]> mutate)
    {
        var layout = LayoutV2(file);
        var unsigned = file[..layout.Unsigned];
        mutate(unsigned);
        var signature = f.Sign.SignData(unsigned, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        string path = f.PathName(name);
        using (var stream = File.Create(path))
        {
            stream.Write(unsigned);
            stream.Write(signature);
        }
        return path;
    }

    private static void RecipientTampering()
    {
        using var f = new Fixture();
        var record = f.SealRecord("bank", "s3cr3t-bank", "123456");
        using var code = VaultTransfer.GenerateExportCode();
        string file = f.PathName("valid.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(record), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode);
        byte[] bytes = File.ReadAllBytes(file);
        var layout = LayoutV2(bytes);
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "kind.vaultee", bytes, u => u[layout.Kind] = 0x03), code, f.Sign));
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "iter-low.vaultee", bytes, u => BitConverter.GetBytes(50_000).CopyTo(u, layout.Iterations)), code, f.Sign));
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "iter-high.vaultee", bytes, u => BitConverter.GetBytes(20_000_000).CopyTo(u, layout.Iterations)), code, f.Sign));
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "len-short.vaultee", bytes, u => BitConverter.GetBytes(80).CopyTo(u, layout.PasswordLength)), code, f.Sign));
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "len-zero.vaultee", bytes, u => BitConverter.GetBytes(0).CopyTo(u, layout.PasswordLength)), code, f.Sign));
    }

    private static void WrapTampering()
    {
        using var f = new Fixture();
        var first = f.SealRecord("bank", "s3cr3t-bank", "123456");
        var second = f.SealRecord("mail", "s3cr3t-mail", "654321");
        using var code = VaultTransfer.GenerateExportCode();
        string file = f.PathName("valid.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(first, second), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode);
        byte[] bytes = File.ReadAllBytes(file);
        var layout = LayoutV2(bytes);
        // A re-signed header mutation breaks frame authentication: the
        // wrap section sits inside the header hash covered by frame AAD.
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "wrong-id.vaultee", bytes, u => u[layout.FirstEntry] ^= 0xFF), code, f.Sign));
        Assert.Throws<InvalidDataException>(() => VaultTransfer.ReadPortable(
            Resigned(f, "duplicate.vaultee", bytes, u => u.AsSpan(layout.FirstEntry, 76).CopyTo(u.AsSpan(layout.FirstEntry + 76))), code, f.Sign));
        using var archive = VaultTransfer.ReadPortable(file, code, f.Sign);
        Assert.Throws<CryptographicException>(() => archive.OpenRecordKey(first.RecordId, first.RecordVersion + 1, first.Sealed.KeyId));
        Assert.Throws<CryptographicException>(() => archive.OpenRecordKey(new string('b', 32), 1, first.Sealed.KeyId));
        string unsigned = f.PathName("nosig.vaultee");
        byte[] tampered = (byte[])bytes.Clone();
        tampered[layout.FirstEntry + 40] ^= 0x01;
        File.WriteAllBytes(unsigned, tampered);
        Assert.Throws<CryptographicException>(() => VaultTransfer.ReadPortable(unsigned, code, f.Sign));
    }

    private static void WrapRecordMatching()
    {
        using var f = new Fixture();
        var first = f.SealRecord("bank", "s3cr3t-bank", "123456");
        var second = f.SealRecord("mail", "s3cr3t-mail", "654321");
        var vault = f.Snapshot(first, second);
        var matching = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            [first.RecordId] = new byte[76],
            [second.RecordId] = new byte[76],
        };
        VaultTransfer.MatchWrapsToRecords(matching, vault);
        var shortTable = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            [first.RecordId] = new byte[76],
        };
        Assert.Throws<InvalidDataException>(() => VaultTransfer.MatchWrapsToRecords(shortTable, vault));
        var wrongIds = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            [first.RecordId] = new byte[76],
            [new string('c', 32)] = new byte[76],
        };
        Assert.Throws<InvalidDataException>(() => VaultTransfer.MatchWrapsToRecords(wrongIds, vault));
    }

    private static void UnwrappableFails()
    {
        using var f = new Fixture();
        var record = f.SealRecord("bank", "s3cr3t-bank", "123456");
        using var code = VaultTransfer.GenerateExportCode();
        string missing = f.PathName("missing.vaultee");
        Assert.Throws<VaultKeyException>(() => VaultTransfer.ExportPortable(missing, f.Snapshot(record),
            f.Enc, f.Sign, null, _ => null, code, ExportSecretKind.GeneratedCode));
        Assert.False(File.Exists(missing), "Failed export created a file.");
        var foreign = f.SealRecord("mail", "s3cr3t-mail", "654321", f.Enc2);
        string partial = f.PathName("partial.vaultee");
        Assert.Throws<VaultKeyException>(() => VaultTransfer.ExportPortable(partial, f.Snapshot(record, foreign),
            f.Enc, f.Sign, null, f.OpenPrivate, code, ExportSecretKind.GeneratedCode));
        Assert.False(File.Exists(partial), "Failed export created a file.");
    }

    private static void PayloadVerbatim()
    {
        using var f = new Fixture();
        var first = f.SealRecord("bank", "s3cr3t-bank", "123456");
        var second = f.SealRecord("mail", "s3cr3t-mail", "654321");
        byte[]? observed = null;
        using var code = VaultTransfer.GenerateExportCode();
        VaultTransfer.ExportPortable(f.PathName("verbatim.vaultee"), f.Snapshot(first, second), f.Enc, f.Sign,
            null, f.OpenPrivate, code, ExportSecretKind.GeneratedCode, RandomNumberGenerator.Fill, p => observed = (byte[])p.Clone());
        Assert.True(observed is not null, "Export did not report its payload.");
        var parsed = LocalVaultStore.Parse(observed!);
        Assert.Equal(2, parsed.Records.Count);
        Assert.True(CredentialStore.InnerToJson(parsed.Records[0]).AsSpan().SequenceEqual(CredentialStore.InnerToJson(first)),
            "Portable translation altered a record.");
        Assert.True(CredentialStore.InnerToJson(parsed.Records[1]).AsSpan().SequenceEqual(CredentialStore.InnerToJson(second)),
            "Portable translation altered a record.");
        Assert.False(Encoding.UTF8.GetString(observed!).Contains("PORTABLE-WRAP", StringComparison.Ordinal),
            "Portable wrap material leaked into the payload.");
    }

    private static void EmptyVault()
    {
        using var f = new Fixture();
        using var code = VaultTransfer.GenerateExportCode();
        string file = f.PathName("empty.vaultee");
        VaultTransfer.ExportPortable(file, f.Snapshot(), f.Enc, f.Sign, null,
            f.OpenPrivate, code, ExportSecretKind.GeneratedCode);
        Assert.Equal(new ExportPeek(2, ExportSecretKind.GeneratedCode), VaultTransfer.PeekExport(file));
        using var archive = VaultTransfer.ReadPortable(file, code, f.Sign);
        Assert.Equal(0, archive.Snapshot.Records.Count);
    }
}
