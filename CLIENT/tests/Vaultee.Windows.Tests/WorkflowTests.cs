using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;
internal static class WorkflowTests
{
    internal static void Register()
    {
        TestRunner.Add("workflow/create-restart-and-preserve-legacy", CreateRestart);
        TestRunner.Add("workflow/password-crud-and-restart", PasswordCrud);
        TestRunner.Add("workflow/secure-note-crud-and-metadata-privacy", SecureNotes);
        TestRunner.Add("workflow/list-without-private-key-or-pin", ListWithoutKey);
        TestRunner.Add("workflow/cancel-and-wrong-pin-preserve-record", WrongPin);
        TestRunner.Add("workflow/invalid-save-preserves-record-and-clears-input", InvalidSave);
        TestRunner.Add("workflow/lost-card-without-recovery-is-blocked", LostCard);
        TestRunner.Add("workflow/lost-card-opens-with-existing-recovery-key", RecoveryCard);
        TestRunner.Add("workflow/renew-certificate-preserves-secrets-and-stamps", Renew);
        TestRunner.Add("workflow/adding-recovery-requires-reseal", AddRecovery);
        TestRunner.Add("workflow/interrupted-renewal-preserves-whole-vault", FailedRenewal);
        TestRunner.Add("workflow/recovery-phrase-rotation-and-old-export", RotatePhrase);
        TestRunner.Add("workflow/rotate-reuses-in-memory-pins-across-records", RotateReusesInMemoryPins);
        TestRunner.Add("workflow/interrupted-phrase-rotation-preserves-whole-vault", FailedPhraseRotation);
        TestRunner.Add("workflow/signing-rotation-historical-records-and-new-writes", RotateSigner);
        TestRunner.Add("workflow/revoked-signer-blocks-writes-and-exports", Revoke);
        TestRunner.Add("workflow/revoked-signer-cannot-be-reenrolled", ReenrollRevoked);
        TestRunner.Add("workflow/import-replaces-with-restorable-backup", ImportReplacement);
        TestRunner.Add("workflow/wrong-phrase-and-backup-failure-preserve-live", FailedImport);
        TestRunner.Add("workflow/cross-profile-transfer-recovery-and-wrong-trust", Transfer);
        TestRunner.Add("workflow/old-signed-export-cannot-undo-local-revocation", RevokedImport);
        TestRunner.Add("workflow/preferences-persist-and-corruption-fails-closed", Preferences);
        TestRunner.Add("workflow/missing-certificates-block-creation", MissingCertificates);
        TestRunner.Add("workflow/export-cannot-overwrite-live-vault", ExportPath);
        TestRunner.Add("workflow/reseal-secure-notes-preserves-type-and-content", ResealNotes);
        TestRunner.Add("workflow/rotate-empty-vault", RotateEmpty);
        TestRunner.Add("workflow/import-clears-cached-pins", ImportClearsPins);
        TestRunner.Add("workflow/unregistered-signer-cannot-save", UnregisteredSigner);
        TestRunner.Add("workflow/revoked-copy-cannot-be-modified-even-with-old-key", RevokedCopy);
        TestRunner.Add("workflow/signing-history-limit-preserves-vault", SigningLimit);
        TestRunner.Add("workflow/corrupt-vault-never-reinitializes", CorruptVault);
        TestRunner.Add("local-certificates/explicit-encryption-and-signing-selection", CertificateSelection);
        TestRunner.Add("local-certificates/record-finds-original-among-unrelated-certificates", CertificateLookup);
        TestRunner.Add("local-certificates/reissued-certificate-does-not-silently-substitute", ReissuedCertificate);
    }

    internal sealed class Protector : IDataProtector, IDisposable
    {
        private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
        internal int? SuccessfulProtectsBeforeFailure;
        public byte[] Protect(byte[] plain)
        {
            if (SuccessfulProtectsBeforeFailure is int left)
            {
                if (left == 0)
                    throw new IOException("Injected protection failure.");
                SuccessfulProtectsBeforeFailure = left - 1;
            }

            var result = new byte[plain.Length + 28];
            RandomNumberGenerator.Fill(result.AsSpan(0, 12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(result.AsSpan(0, 12), plain, result.AsSpan(28), result.AsSpan(12, 16));
            return result;
        }

        public byte[] Unprotect(byte[] blob)
        {
            var result = new byte[blob.Length - 28];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), result);
            return result;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(key);
    }

    internal sealed class Fixture : IDisposable
    {
        internal readonly string DirectoryPath = Path.Combine(Path.GetTempPath(), "vaultee-workflow-" + Guid.NewGuid().ToString("N"));
        internal readonly Protector Protector = new();
        internal readonly List<X509Certificate2> Certificates = new();
        internal readonly X509Certificate2 Enc;
        internal readonly X509Certificate2 Sign;
        internal AppController Controller;
        internal string Phrase = "";
        internal Fixture(bool create = true)
        {
            Directory.CreateDirectory(DirectoryPath);
            Enc = Certificate("encryption");
            Sign = Certificate("signing");
            Controller = NewController();
            Select(Enc, Sign);
            Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
            if (create)
                Phrase = Controller.CreateVault();
        }

        internal X509Certificate2 Certificate(string label)
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=synthetic-" + label, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, true));
            var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            Certificates.Add(cert);
            return cert;
        }

        internal AppController NewController() => new(DirectoryPath, Protector, () => new X509Certificate2Collection(Certificates.Select(c => new X509Certificate2(c)).ToArray()));
        internal void Select(X509Certificate2 enc, X509Certificate2 sign, X509Certificate2? recovery = null)
        {
            Controller.Settings.EncThumbprint = enc.Thumbprint;
            Controller.Settings.SignThumbprint = sign.Thumbprint;
            Controller.Settings.RecoveryThumbprint = recovery?.Thumbprint;
            Controller.ReloadCertificates();
        }

        internal string Add(string name = "entry", bool note = false)
        {
            var id = Guid.NewGuid().ToString("N");
            var input = Input(id, name, note);
            Controller.StageSave(input);
            return id;
        }

        internal static SecretInput Input(string id, string name, bool note = false) => new()
        {
            RecordId = id,
            Name = name,
            IsSecureNote = note,
            Url = "https://example.test",
            Username = "synthetic-user",
            PasswordUtf8 = SecretBuffer.FromText(note ? "private title" : "synthetic-password"),
            NotesUtf8 = SecretBuffer.FromText("synthetic note content"),
            PinUtf8 = SecretBuffer.FromText("123456"),
            Created = DateTimeOffset.Parse("2026-01-01T00:00:00Z"),
            Modified = DateTimeOffset.Parse("2026-02-01T00:00:00Z"),
            PasswordChanged = DateTimeOffset.Parse("2026-01-02T00:00:00Z")
        };
        internal string Password(string id)
        {
            using var lease = Controller.Lease.Acquire();
            using var record = Controller.OpenRecord(id, lease);
            return record.PasswordString();
        }

        internal byte[] Disk() => File.ReadAllBytes(Controller.Store.FilePath);
        internal void Unchanged(byte[] before) => Assert.True(before.SequenceEqual(Disk()), "Failed operation changed live vault.");
        internal string Export(string name = "backup.vaultee")
        {
            var file = Path.Combine(DirectoryPath, name);
            Controller.Export(file);
            return file;
        }

        public void Dispose()
        {
            Controller.Dispose();
            foreach (var cert in Certificates.Append(Enc).Append(Sign).Distinct())
                cert.Dispose();
            Protector.Dispose();
            Directory.Delete(DirectoryPath, true);
        }
    }

    private static void CreateRestart()
    {
        using var f = new Fixture(false);
        var legacy = Path.Combine(f.DirectoryPath, "credentials");
        Directory.CreateDirectory(legacy);
        File.WriteAllText(Path.Combine(legacy, "legacy.txt"), "preserve");
        var phrase = f.Controller.CreateVault();
        using var entropy = VaultMnemonic.ToEntropy(phrase);
        Assert.Equal(16, entropy.Length);
        Assert.Throws<InvalidOperationException>(() => f.Controller.CreateVault());
        f.Controller.SaveSettings();
        f.Controller.Dispose();
        f.Controller = f.NewController();
        f.Controller.ReloadCertificates();
        Assert.True(phrase == f.Controller.RecoveryPhrase(), "Recovery phrase changed after restart.");
        Assert.Equal("preserve", File.ReadAllText(Path.Combine(legacy, "legacy.txt")));
    }

    private static void PasswordCrud()
    {
        using var f = new Fixture();
        var id = f.Add();
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Equal(1, f.Controller.ListRecords().Count);
        var input = Fixture.Input(id, "changed");
        input.PasswordUtf8 = SecretBuffer.FromText("replacement");
        f.Controller.StageSave(input);
        Assert.Equal("replacement", f.Password(id));
        Assert.Equal(2UL, f.Controller.Store.Load().Records.Single().RecordVersion);
        f.Controller.SaveSettings();
        f.Controller.Dispose();
        f.Controller = f.NewController();
        f.Controller.ReloadCertificates();
        f.Controller.PinPrompt = name => SecretBuffer.FromText(name == "second" ? "654321" : "123456");
        Assert.Equal("replacement", f.Password(id));
        f.Controller.Delete(id);
        Assert.Equal(0, f.Controller.ListRecords().Count);
    }

    private static void SecureNotes()
    {
        using var f = new Fixture();
        var id = f.Add("hidden", true);
        var meta = f.Controller.ListRecords().Single();
        Assert.Equal("Secure note", meta.Name);
        Assert.Equal("", meta.Url);
        Assert.Equal("", meta.Username);
        using (var lease = f.Controller.Lease.Acquire())
        {
            using var record = f.Controller.OpenRecord(id, lease);
            Assert.True(record.IsSecureNote, "Note type lost.");
            Assert.Equal("private title", record.PasswordString());
            Assert.Equal("synthetic note content", record.NotesString());
        }

        var input = Fixture.Input(id, "hidden", true);
        input.NotesUtf8 = SecretBuffer.FromText("edited note");
        f.Controller.StageSave(input);
        using (var lease = f.Controller.Lease.Acquire())
        {
            using var record = f.Controller.OpenRecord(id, lease);
            Assert.Equal("edited note", record.NotesString());
        }

        f.Controller.Delete(id);
        Assert.Equal(0, f.Controller.ListRecords().Count);
    }

    private static void ListWithoutKey()
    {
        using var f = new Fixture();
        f.Add();
        f.Certificates.Clear();
        f.Controller.ReloadCertificates();
        f.Controller.PinPrompt = _ => throw new TestFailureException("Listing prompted for PIN.");
        Assert.Equal(1, f.Controller.ListRecords().Count);
    }

    private static void WrongPin()
    {
        using var f = new Fixture();
        f.Controller.Settings.PinCacheMinutes = 0;
        var id = f.Add();
        var before = f.Disk();
        f.Controller.PinPrompt = _ => null;
        Assert.Throws<OperationCanceledException>(() => f.Password(id));
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("654321");
        Assert.Throws<VaultPinException>(() => f.Password(id));
        f.Unchanged(before);
    }

    private static void InvalidSave()
    {
        using var f = new Fixture();
        var id = f.Add();
        var before = f.Disk();
        var input = Fixture.Input(id, "changed");
        input.PinUtf8 = SecretBuffer.FromText("bad");
        Assert.Throws<VaultFormatException>(() => f.Controller.StageSave(input));
        Assert.Equal(0, input.PasswordUtf8.Length);
        f.Unchanged(before);
    }

    private static void LostCard()
    {
        using var f = new Fixture();
        var id = f.Add();
        f.Certificates.Remove(f.Enc);
        f.Select(f.Certificate("replacement"), f.Sign);
        Assert.Throws<VaultKeyException>(() => f.Password(id));
    }

    private static void RecoveryCard()
    {
        using var f = new Fixture();
        var recovery = f.Certificate("recovery");
        f.Select(f.Enc, f.Sign, recovery);
        var id = f.Add();
        f.Certificates.Remove(f.Enc);
        f.Select(f.Certificate("replacement"), f.Sign, recovery);
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void Renew()
    {
        using var f = new Fixture();
        var id = f.Add();
        var before = f.Controller.Store.Load().Records.Single();
        var replacement = f.Certificate("renewed");
        f.Select(replacement, f.Sign);
        Assert.True(f.Phrase == f.Controller.ResealAll(false), "Renewal changed recovery phrase.");
        f.Certificates.Remove(f.Enc);
        Assert.Equal("synthetic-password", f.Password(id));
        var after = f.Controller.Store.Load().Records.Single();
        Assert.Equal(before.RecordVersion, after.RecordVersion);
        Assert.Equal(before.Metadata.Created, after.Metadata.Created);
        Assert.Equal(before.Metadata.PasswordChanged, after.Metadata.PasswordChanged);
        Assert.Equal(CertificateSelector.KeyIdForCertificate(replacement), after.Sealed.KeyId);
    }

    private static void AddRecovery()
    {
        using var f = new Fixture();
        var id = f.Add();
        var recovery = f.Certificate("recovery");
        f.Select(f.Enc, f.Sign, recovery);
        Assert.Null(f.Controller.Store.Load().Records.Single().Sealed.RecoveryKeyId);
        f.Controller.ResealAll(false);
        Assert.Equal(CertificateSelector.KeyIdForCertificate(recovery), f.Controller.Store.Load().Records.Single().Sealed.RecoveryKeyId);
        f.Certificates.Remove(f.Enc);
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void FailedRenewal()
    {
        using var f = new Fixture();
        f.Controller.Settings.PinCacheMinutes = 0;
        var first = f.Add();
        var secondId = Guid.NewGuid().ToString("N");
        var secondInput = Fixture.Input(secondId, "second");
        secondInput.PinUtf8.Dispose();
        secondInput.PinUtf8 = SecretBuffer.FromText("654321");
        f.Controller.StageSave(secondInput);
        var second = secondId;
        var before = f.Disk();
        int calls = 0;
        f.Controller.PinPrompt = _ => ++calls == 1 ? SecretBuffer.FromText("123456") : null;
        f.Select(f.Certificate("renew"), f.Sign);
        Assert.Throws<OperationCanceledException>(() => f.Controller.ResealAll(false));
        f.Unchanged(before);
        f.Controller.PinPrompt = name => SecretBuffer.FromText(name == "second" ? "654321" : "123456");
        Assert.Equal("synthetic-password", f.Password(first));
        Assert.Equal("synthetic-password", f.Password(second));
    }

    private static void RotatePhrase()
    {
        using var f = new Fixture();
        var id = f.Add();
        var export = f.Export();
        var newPhrase = f.Controller.ResealAll(true);
        Assert.True(f.Phrase != newPhrase, "Rotation retained old phrase.");
        Assert.True(newPhrase == f.Controller.RecoveryPhrase(), "Rotated phrase not persisted.");
        Assert.Equal("synthetic-password", f.Password(id));
        var old = f.Controller.ReadImport(export);
        using var oldMaster = VaultMnemonic.ToEntropy(f.Phrase);
        Assert.True(CryptographicOperations.FixedTimeEquals(old.MasterVerifier, LocalVaultStore.Verifier(oldMaster.Span, old.Identity.VaultId)), "Old backup lost its original phrase.");
    }

    private static void RotateReusesInMemoryPins()
    {
        using var f = new Fixture();
        var ids = new List<(string Id, string Name, string Pin)>();
        for (int i = 0; i < 6; i++)
        {
            string id = Guid.NewGuid().ToString("N");
            string pin = i % 2 == 0 ? "111111" : "222222";
            string name = $"entry-{i}";
            var input = Fixture.Input(id, name);
            input.PinUtf8.Dispose();
            input.PinUtf8 = SecretBuffer.FromText(pin);
            f.Controller.StageSave(input);
            ids.Add((id, name, pin));
        }
        f.Controller.SaveSettings();

        // Part A: Reopen with empty cache, pre-cache one PIN ("111111"), then rotate.
        // Only the missing distinct PIN ("222222") should be prompted once across all 6 records.
        using (var c = f.NewController())
        {
            c.ReloadCertificates();
            c.PinPrompt = _ => SecretBuffer.FromText("111111");
            using (var lease = c.Lease.Acquire())
            using (var opened = c.OpenRecord(ids[0].Id, lease))
                Assert.Equal("synthetic-password", opened.PasswordString());

            int prompts = 0;
            c.PinPrompt = name =>
            {
                prompts++;
                var expectedPin = ids.Single(x => x.Name == name).Pin;
                return SecretBuffer.FromText(expectedPin);
            };
            var phrase1 = c.ResealAll(true);
            Assert.Equal(1, prompts, "Pre-cached PIN should open its matching records without prompting, and the second PIN should be asked once.");
            Assert.True(phrase1 != f.Phrase, "Phrase did not rotate.");
        }

        // Part B: With PinCacheMinutes = 0, rotation must still prompt at most once per distinct PIN (2 total for 6 records),
        // and leave zero PINs cached after completion.
        using (var c = f.NewController())
        {
            c.ReloadCertificates();
            c.Settings.PinCacheMinutes = 0;
            int prompts = 0;
            c.PinPrompt = name =>
            {
                prompts++;
                var expectedPin = ids.Single(x => x.Name == name).Pin;
                return SecretBuffer.FromText(expectedPin);
            };
            _ = c.ResealAll(true);
            Assert.Equal(2, prompts, "Rotation with PinCacheMinutes=0 must still reuse in-memory PINs within the operation.");

            // After ResealAll finishes, cache must remain cleared (subsequent open still prompts)
            // and each record must remain bound to its own distinct PIN (wrong PIN rejected).
            int postPrompts = 0;
            c.PinPrompt = name =>
            {
                postPrompts++;
                return SecretBuffer.FromText(ids.Single(x => x.Name == name).Pin);
            };
            foreach (var item in ids)
            {
                using var lease = c.Lease.Acquire();
                using var opened = c.OpenRecord(item.Id, lease);
                Assert.Equal("synthetic-password", opened.PasswordString());
            }
            Assert.Equal(6, postPrompts, "Operation PIN pool must be cleared after ResealAll when PinCacheMinutes=0.");

            // Verify cross-PIN isolation: record 0 ("111111") must reject "222222" and record 1 ("222222") must reject "111111".
            c.PinPrompt = _ => SecretBuffer.FromText("222222");
            using (var lease = c.Lease.Acquire())
                Assert.Throws<VaultPinException>(() => c.OpenRecord(ids[0].Id, lease));
            c.PinPrompt = _ => SecretBuffer.FromText("111111");
            using (var lease = c.Lease.Acquire())
                Assert.Throws<VaultPinException>(() => c.OpenRecord(ids[1].Id, lease));
        }
    }

    private static void FailedPhraseRotation()
    {
        using var f = new Fixture();
        f.Add();
        var before = f.Disk();
        f.Protector.SuccessfulProtectsBeforeFailure = 1;
        Assert.Throws<IOException>(() => f.Controller.ResealAll(true));
        f.Unchanged(before);
        Assert.True(f.Phrase == f.Controller.RecoveryPhrase(), "Failed rotation changed phrase.");
    }

    private static void RotateSigner()
    {
        using var f = new Fixture();
        var id = f.Add();
        var old = f.Controller.Store.Load().Identity.SigningKeyId;
        var replacement = f.Certificate("new-signer");
        f.Select(f.Enc, replacement);
        f.Controller.EnrollSelectedSigner();
        Assert.True(f.Controller.Store.Load().Identity.RetiredSigningKeys.Any(k => k.KeyId == old), "Old trust lost.");
        Assert.Equal("synthetic-password", f.Password(id));
        f.Add("new");
        Assert.Equal(2, f.Controller.ListRecords().Count);
        f.Export();
    }

    private static void Revoke()
    {
        using var f = new Fixture();
        var id = f.Add();
        f.Controller.RevokeSigner(id);
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Throws<InvalidOperationException>(() => f.Add());
        Assert.Throws<CryptographicException>(() => f.Export());
        var replacement = f.Certificate("safe-signer");
        f.Select(f.Enc, replacement);
        f.Controller.EnrollSelectedSigner();
        f.Add("new");
        Assert.Equal(2, f.Controller.ListRecords().Count);
    }

    private static void ReenrollRevoked()
    {
        using var f = new Fixture();
        var id = f.Add();
        f.Controller.RevokeSigner(id);
        Assert.Throws<InvalidOperationException>(f.Controller.EnrollSelectedSigner);
    }

    private static void ImportReplacement()
    {
        using var f = new Fixture();
        var id = f.Add();
        var archive = f.Export();
        f.Controller.Delete(id);
        f.Add("destination-only");
        var previous = f.Disk();
        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        f.Controller.Import(f.Controller.ReadImport(archive), master);
        Assert.Equal(id, f.Controller.ListRecords().Single().RecordId);
        Assert.Equal("synthetic-password", f.Password(id));
        var backup = Directory.GetFiles(f.DirectoryPath, "vault.vlt.before-import-*").Single();
        Assert.True(previous.SequenceEqual(File.ReadAllBytes(backup)), "Pre-import backup differs from old vault.");
    }

    private static void FailedImport()
    {
        using var f = new Fixture();
        f.Add();
        var candidate = f.Controller.ReadImport(f.Export());
        var before = f.Disk();
        using (var bad = new SecretBuffer(16))
            Assert.Throws<CryptographicException>(() => f.Controller.Import(candidate, bad));
        f.Unchanged(before);
        var blocker = Path.Combine(f.DirectoryPath, "vault.vlt.previous");
        if (File.Exists(blocker))
            File.Delete(blocker);
        Directory.CreateDirectory(blocker);
        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        Assert.Throws<IOException>(() => f.Controller.Import(candidate, master));
        f.Unchanged(before);
    }

    private static void Transfer()
    {
        using var source = new Fixture();
        var recovery = source.Certificate("recovery");
        source.Select(source.Enc, source.Sign, recovery);
        var id = source.Add();
        var archive = source.Export();
        using var destination = new Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        var candidate = destination.Controller.ReadImport(archive);
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.Import(candidate, master);
        Assert.Equal("synthetic-password", destination.Password(id));
        Assert.Throws<CryptographicException>(() => destination.Protector.Unprotect(source.Disk()));
        destination.Select(destination.Enc, destination.Sign);
        Assert.Throws<CryptographicException>(() => destination.Controller.ReadImport(archive));
        destination.Certificates.Add(new X509Certificate2(recovery));
        destination.Select(destination.Enc, source.Sign, recovery);
        Assert.Equal(id, destination.Controller.ReadImport(archive).Records.Single().RecordId);
    }

    private static void RevokedImport()
    {
        using var f = new Fixture();
        var id = f.Add();
        var archive = f.Export();
        f.Controller.RevokeSigner(id);
        var before = f.Disk();
        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        Assert.Throws<InvalidDataException>(() => f.Controller.Import(f.Controller.ReadImport(archive), master));
        f.Unchanged(before);
    }

    private static void Preferences()
    {
        using var f = new Fixture();
        f.Controller.Settings.PinCacheMinutes = 19;
        f.Controller.Settings.LaunchAtLogin = true;
        f.Controller.Settings.DefaultPasswordLength = 30;
        f.Controller.SaveSettings();
        using (var reopened = f.NewController())
        {
            Assert.Equal(19, reopened.Settings.PinCacheMinutes);
            Assert.True(reopened.Settings.LaunchAtLogin, "Login preference lost.");
            Assert.Equal(30, reopened.Settings.DefaultPasswordLength);
        }

        File.WriteAllText(Path.Combine(f.DirectoryPath, "local-settings.json"), "broken");
        Assert.Throws<System.Text.Json.JsonException>(() => f.NewController());
    }

    private static void MissingCertificates()
    {
        using var f = new Fixture(false);
        f.Certificates.Clear();
        f.Controller.ReloadCertificates();
        Assert.False(f.Controller.CertificatesReady, "Missing certs accepted.");
        Assert.Throws<InvalidOperationException>(() => f.Controller.CreateVault());
        Assert.False(f.Controller.Store.Exists, "Failed enrollment created a vault.");
    }

    private static void ExportPath()
    {
        using var f = new Fixture();
        var before = f.Disk();
        Assert.Throws<InvalidOperationException>(() => f.Controller.Export(f.Controller.Store.FilePath));
        f.Unchanged(before);
    }

    private static void ResealNotes()
    {
        using var f = new Fixture();
        var id = f.Add("note", true);
        f.Select(f.Certificate("replacement"), f.Sign);
        f.Controller.ResealAll(true);
        using var lease = f.Controller.Lease.Acquire();
        using var note = f.Controller.OpenRecord(id, lease);
        Assert.True(note.IsSecureNote, "Reseal lost note type.");
        Assert.Equal("private title", note.PasswordString());
        Assert.Equal("synthetic note content", note.NotesString());
    }

    private static void RotateEmpty()
    {
        using var f = new Fixture();
        var phrase = f.Controller.ResealAll(true);
        Assert.True(phrase != f.Phrase, "Empty-vault rotation kept the old master.");
        Assert.True(phrase == f.Controller.RecoveryPhrase(), "New empty-vault master not stored.");
        Assert.Equal(0, f.Controller.ListRecords().Count);
    }

    private static void ImportClearsPins()
    {
        using var f = new Fixture();
        var id = f.Add();
        var archive = f.Export();
        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        f.Controller.Import(f.Controller.ReadImport(archive), master);
        int prompts = 0;
        f.Controller.PinPrompt = _ =>
        {
            prompts++;
            return SecretBuffer.FromText("123456");
        };
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Equal(1, prompts);
    }

    private static void UnregisteredSigner()
    {
        using var f = new Fixture();
        var before = f.Disk();
        f.Select(f.Enc, f.Certificate("not-enrolled"));
        Assert.Throws<InvalidOperationException>(() => f.Add());
        f.Unchanged(before);
    }

    private static void RevokedCopy()
    {
        using var f = new Fixture();
        var id = f.Add();
        f.Controller.RevokeSigner(id);
        var before = f.Disk();
        var snapshot = f.Controller.Store.Load();
        var record = snapshot.Records.Single();
        record.Metadata.Name = "altered";
        using var old = f.Sign.GetRSAPrivateKey()!;
        CredentialSigner.Sign(record, old);
        Assert.Throws<InvalidDataException>(() => f.Controller.Store.Save(snapshot));
        f.Unchanged(before);
    }

    private static void SigningLimit()
    {
        using var f = new Fixture();
        for (int i = 0; i < 8; i++)
        {
            f.Select(f.Enc, f.Certificate("signer-" + i));
            f.Controller.EnrollSelectedSigner();
        }

        Assert.Equal(8, f.Controller.Store.Load().Identity.RetiredSigningKeys.Count);
        var before = f.Disk();
        f.Select(f.Enc, f.Certificate("too-many"));
        Assert.Throws<InvalidOperationException>(f.Controller.EnrollSelectedSigner);
        f.Unchanged(before);
    }

    private static void CorruptVault()
    {
        using var f = new Fixture();
        var bytes = f.Disk();
        bytes[^1] ^= 1;
        File.WriteAllBytes(f.Controller.Store.FilePath, bytes);
        Assert.Throws<CryptographicException>(() => f.Controller.ListRecords());
        Assert.Throws<InvalidOperationException>(() => f.Controller.CreateVault());
        f.Unchanged(bytes);
    }

    private static void CertificateSelection()
    {
        using var f = new Fixture();
        var original = f.Add("original recipient");
        var enc = f.Certificate("selected-encryption");
        var sign = f.Certificate("selected-signing");
        f.Certificate("unselected-decoy");
        f.Select(enc, sign);
        f.Controller.EnrollSelectedSigner();
        var id = f.Add("selected recipient");
        var record = f.Controller.Store.Load().Records.Single(r => r.RecordId == id);
        Assert.Equal(CertificateSelector.KeyIdForCertificate(enc), record.Sealed.KeyId);
        Assert.Equal(CertificateSelector.SigningKeyIdForCertificate(sign), record.Signature!.KeyId);
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Equal("synthetic-password", f.Password(original));
    }

    private static void CertificateLookup()
    {
        using var f = new Fixture();
        var id = f.Add();
        var original = f.Controller.Store.Load().Records.Single().Sealed.KeyId;
        var decoy = f.Certificate("unrelated-selected-certificate");
        f.Certificate("second-unrelated-certificate");
        f.Certificates.Reverse();
        f.Select(decoy, f.Sign);
        Assert.NotEqual(original, CertificateSelector.KeyIdForCertificate(f.Controller.EncCert!));
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Equal(original, f.Controller.Store.Load().Records.Single().Sealed.KeyId);
    }

    private static void ReissuedCertificate()
    {
        using var f = new Fixture();
        var id = f.Add();
        var before = f.Disk();
        using var key = f.Enc.GetRSAPrivateKey()!;
        var request = new CertificateRequest("CN=synthetic-reissued", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, true));
        var reissued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        f.Certificates.Add(reissued);
        Assert.NotEqual(CertificateSelector.KeyIdForCertificate(f.Enc), CertificateSelector.KeyIdForCertificate(reissued));
        f.Certificates.Remove(f.Enc);
        f.Select(reissued, f.Sign);
        Assert.Throws<VaultKeyException>(() => f.Password(id));
        f.Unchanged(before);
        f.Certificates.Add(f.Enc);
        Assert.Equal("synthetic-password", f.Password(id));
    }
}
