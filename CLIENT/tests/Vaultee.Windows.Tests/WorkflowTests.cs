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
        TestRunner.Add("workflow/reuse-check-groups-duplicates", ReuseCheckGroups);
        TestRunner.Add("workflow/reuse-check-pin-skip-and-cancel", ReuseCheckPinSkipAndCancel);
        TestRunner.Add("workflow/age-limit-override-exempt-and-reject", AgeLimitOverride);
        TestRunner.Add("workflow/csv-import-batch-opens-with-pin", CsvImportBatch);
        TestRunner.Add("workflow/csv-import-atomic-on-bad-input", CsvImportAtomic);
        TestRunner.Add("workflow/invalid-save-preserves-record-and-clears-input", InvalidSave);
        TestRunner.Add("workflow/lost-card-without-recovery-is-blocked", LostCard);
        TestRunner.Add("workflow/lost-card-opens-with-existing-recovery-key", RecoveryCard);
        TestRunner.Add("workflow/renew-certificate-preserves-secrets-and-stamps", Renew);
        TestRunner.Add("workflow/adding-recovery-requires-reseal", AddRecovery);
        TestRunner.Add("workflow/interrupted-renewal-preserves-whole-vault", FailedRenewal);
        TestRunner.Add("workflow/recovery-phrase-rotation-and-old-export", RotatePhrase);
        TestRunner.Add("workflow/rotate-keeps-pin-cache-record-scoped", RotateKeepsPinsScoped);
        TestRunner.Add("workflow/interrupted-phrase-rotation-preserves-whole-vault", FailedPhraseRotation);
        TestRunner.Add("workflow/signing-rotation-historical-records-and-new-writes", RotateSigner);
        TestRunner.Add("workflow/unlock-and-enrollment-require-existing-authority", VerifyAuthority);
        TestRunner.Add("workflow/missing-configured-recovery-preserves-vault-and-backup", MissingConfiguredRecovery);
        TestRunner.Add("workflow/revoked-signer-blocks-writes-and-exports", Revoke);
        TestRunner.Add("workflow/revoked-signer-cannot-be-reenrolled", ReenrollRevoked);
        TestRunner.Add("workflow/import-replaces-with-restorable-backup", ImportReplacement);
        TestRunner.Add("workflow/wrong-phrase-and-backup-failure-preserve-live", FailedImport);
        TestRunner.Add("workflow/cross-profile-transfer-recovery-and-wrong-trust", Transfer);
        TestRunner.Add("workflow/recovery-card-and-expired-public-signer-restore", RestoreWithPublicSigner);
        TestRunner.Add("workflow/pin-cache-and-missing-lockout-state-fail-closed", PinScopeAndMissingState);
        TestRunner.Add("workflow/record-is-disposed-when-bookkeeping-fails", RecordCleanupOnBookkeepingFailure);
        TestRunner.Add("workflow/revocation-guards-final-save-renewal-and-export", RevocationAtPublication);
        TestRunner.Add("workflow/pending-revocation-blocks-publication", PendingRevocation);
        TestRunner.Add("workflow/lock-guards-final-publication", LockAtPublication);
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
        TestRunner.Add("workflow/pq-enrollment-on-creation", PqEnrollmentOnCreation);
        TestRunner.Add("workflow/pq-creation-without-support-stays-rsa-only", PqCreationWithoutSupport);
        TestRunner.Add("workflow/pq-missing-seed-blocks-key-load", PqMissingSeed);
        TestRunner.Add("workflow/tags-save-open-and-bulk-retag", TagsRoundtrip);
        TestRunner.Add("workflow/pq-dual-seal-and-open", PqDualSealAndOpen);
        TestRunner.Add("workflow/pq-rsa-only-records-lack-pq-slot", PqRsaOnlyRecords);
        TestRunner.Add("workflow/pq-reseal-keeps-dual", PqResealKeepsDual);
        TestRunner.Add("workflow/tags-rename-delete-and-case-insensitivity", TagRenameDelete);
        TestRunner.Add("workflow/tags-revoked-signer-refuses-retag", TagRevokedRefuses);
        TestRunner.Add("workflow/delete-records-removes-batch", DeleteBatch);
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
        internal Fixture(bool create = true, bool requireHardware = false, Func<EnterprisePolicy>? policyProvider = null)
        {
            Directory.CreateDirectory(DirectoryPath);
            Enc = Certificate("encryption");
            Sign = Certificate("signing");
            Controller = NewController(requireHardware, policyProvider);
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

        internal AppController NewController(bool requireHardware = false, Func<EnterprisePolicy>? policyProvider = null) => new(DirectoryPath, Protector, () => new X509Certificate2Collection(Certificates.Select(c => new X509Certificate2(c)).ToArray()), requireHardware: requireHardware, policyProvider: policyProvider);
        internal void Select(X509Certificate2 enc, X509Certificate2 sign, X509Certificate2? recovery = null)
        {
            Controller.Settings.EncThumbprint = enc.Thumbprint;
            Controller.Settings.SignThumbprint = sign.Thumbprint;
            Controller.Settings.RecoveryThumbprint = recovery?.Thumbprint;
            Controller.ReloadCertificates();
        }

        internal string Add(string name = "entry", bool note = false, bool withMfa = false)
        {
            var id = Guid.NewGuid().ToString("N");
            var input = Input(id, name, note);
            if (withMfa)
            {
                input.Mfa.Status = Vaultee.Core.Models.MfaStatus.Enabled;
                input.Mfa.Add(Vaultee.Core.Models.MfaMethod.AuthenticatorApp, "work phone"u8);
            }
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

        internal void AssertMfa(string id)
        {
            using var lease = Controller.Lease.Acquire();
            using var record = Controller.OpenRecord(id, lease);
            Assert.Equal(Vaultee.Core.Models.MfaStatus.Enabled, record.Mfa.Status);
            Assert.Equal(Vaultee.Core.Models.MfaMethod.AuthenticatorApp, record.Mfa.Methods.Single());
            Assert.True(record.Mfa.HintUtf8(Vaultee.Core.Models.MfaMethod.AuthenticatorApp).SequenceEqual("work phone"u8),
                "Saved MFA hint changed.");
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

    private static void RequirePqSupported()
    {
        if (!PqSignatures.IsSupported)
            throw new TestSkippedException("ML-DSA is not supported on this platform.");
    }

    // Runs a test with ML-DSA unavailable, pinning every fixture it
    // creates to the RSA-only behavior. Used by pre-PQ tests whose
    // mechanics (cards, recovery, transfer) are orthogonal to PQ;
    // PQ behavior itself is covered by the dedicated pqc/ tests.
    internal static void WithoutPqSupport(Action test)
    {
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            test();
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void PqEnrollmentOnCreation()
    {
        RequirePqSupported();
        using var f = new Fixture();
        var identity = f.Controller.Store.Load().Identity;
        Assert.True(identity.IsPqEnrolled, "New vault lacks a PQ key.");
        Assert.True(f.Controller.PqSeeds.Exists, "PQ seed file missing after creation.");
        Assert.Equal(identity.PqSigningKeyId, PqSignatures.SigningKeyIdForMLDsa(f.Controller.PqSigningKey()));
        f.Controller.Dispose();
        f.Controller = f.NewController();
        f.Controller.ReloadCertificates();
        Assert.Equal(identity.PqSigningKeyId, PqSignatures.SigningKeyIdForMLDsa(f.Controller.PqSigningKey()));
    }

    private static void PqCreationWithoutSupport()
    {
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            using var f = new Fixture();
            var identity = f.Controller.Store.Load().Identity;
            Assert.False(identity.IsPqEnrolled, "Unsupported platform enrolled a PQ key.");
            Assert.False(f.Controller.PqSeeds.Exists, "Unsupported platform wrote a PQ seed.");
            Assert.Throws<InvalidOperationException>(() => f.Controller.PqSigningKey());
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void PqMissingSeed()
    {
        RequirePqSupported();
        using var f = new Fixture();
        var id = f.Add();
        File.Delete(Path.Combine(f.DirectoryPath, "pq-seed.dat"));
        f.Controller.Dispose();
        f.Controller = f.NewController();
        f.Controller.ReloadCertificates();
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Assert.Throws<InvalidOperationException>(() => f.Controller.PqSigningKey());
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void PqDualSealAndOpen()
    {
        RequirePqSupported();
        using var f = new Fixture();
        var id = f.Add();
        var stored = f.Controller.Store.Load();
        var file = stored.Records.Single(r => r.RecordId == id);
        Assert.True(file.PqSignature is not null, "New record lacks a PQ signature.");
        Assert.Equal(stored.Identity.PqSigningKeyId, file.PqSignature!.KeyId);
        Assert.Equal(PqSignatures.AlgorithmMLDsa65, file.PqSignature.Algorithm);
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void PqRsaOnlyRecords()
    {
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            using var f = new Fixture();
            var id = f.Add();
            var file = f.Controller.Store.Load().Records.Single(r => r.RecordId == id);
            Assert.True(file.PqSignature is null, "RSA-only record carries a PQ slot.");
            Assert.True(file.Signature is not null, "RSA-only record lost its signature.");
            Assert.Equal("synthetic-password", f.Password(id));
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void PqResealKeepsDual()
    {
        RequirePqSupported();
        using var f = new Fixture();
        var id = f.Add();
        f.Controller.ResealAll(false);
        var file = f.Controller.Store.Load().Records.Single(r => r.RecordId == id);
        Assert.True(file.PqSignature is not null, "Reseal dropped the PQ signature.");
        Assert.Equal("synthetic-password", f.Password(id));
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

    private static void ReuseCheckGroups()
    {
        using var f = new Fixture();
        AddWithPassword(f, "first", "shared-secret");
        AddWithPassword(f, "second", "shared-secret");
        AddWithPassword(f, "third", "unique-secret");
        f.Add("note", true);
        var before = f.Disk();
        int calls = 0, lastDone = 0, lastTotal = 0;
        var result = f.Controller.CheckPasswordReuse((done, total) => { calls++; lastDone = done; lastTotal = total; });
        Assert.Equal(1, result.Groups.Count);
        Assert.Equal(2, result.Groups[0].Entries.Count);
        Assert.Equal("first", result.Groups[0].Entries[0].Name);
        Assert.Equal("second", result.Groups[0].Entries[1].Name);
        Assert.Equal(3, result.CheckedCount);
        Assert.Equal(0, result.Skipped.Count);
        Assert.Equal(3, calls);
        Assert.Equal(3, lastDone);
        Assert.Equal(3, lastTotal);
        f.Unchanged(before);
    }

    private static void ReuseCheckPinSkipAndCancel()
    {
        using var f = new Fixture();
        f.Controller.Settings.PinCacheMinutes = 0;
        AddWithPassword(f, "first", "shared-secret");
        AddWithPassword(f, "second", "shared-secret");
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("654321");
        var skipped = f.Controller.CheckPasswordReuse();
        Assert.Equal(0, skipped.Groups.Count);
        Assert.Equal(0, skipped.CheckedCount);
        Assert.Equal(2, skipped.Skipped.Count);
        Assert.Equal("Wrong PIN entered.", skipped.Skipped[0].Reason);
        f.Controller.PinPrompt = _ => null;
        Assert.Throws<OperationCanceledException>(() => f.Controller.CheckPasswordReuse());
    }

    private static void CsvImportBatch()
    {
        using var f = new Fixture();
        var rows = CsvImport.Parse("Title,Login,Pass\nAcme,amy,s3cret\nBeta,bob,hunter2\n");
        var preview = CsvImport.BuildPreview(f.Controller.ListRecords(), rows, CsvImport.SuggestMapping(rows[0].Fields));
        Assert.Equal(2, preview.Entries.Count);
        Assert.Equal(0, preview.Skipped.Count);
        using var pin = SecretBuffer.FromText("654321");
        Assert.Equal(2, f.Controller.ImportCsv(preview.Entries, pin));
        var stored = f.Controller.ListRecords();
        Assert.Equal(2, stored.Count);
        f.Controller.PinPrompt = _ => throw new TestFailureException("Prompted for a just-imported PIN.");
        using var lease = f.Controller.Lease.Acquire();
        foreach (var meta in stored)
        {
            using var opened = f.Controller.OpenRecord(meta.RecordId, lease);
            Assert.Equal(meta.Name == "Acme" ? "s3cret" : "hunter2", opened.PasswordString());
            Assert.Equal(1ul, opened.RecordVersion);
        }
        // Duplicates import as new entries with fresh ids when chosen.
        var again = CsvImport.BuildPreview(f.Controller.ListRecords(), rows, CsvImport.SuggestMapping(rows[0].Fields));
        Assert.True(again.Entries.All(e => e.Duplicate), "Re-imported rows must flag duplicates.");
        Assert.Equal(2, f.Controller.ImportCsv(again.Entries, pin));
        Assert.Equal(4, f.Controller.ListRecords().Count);
    }

    private static void CsvImportAtomic()
    {
        using var f = new Fixture();
        f.Add("existing");
        var rows = CsvImport.Parse("Name,Password\nNew entry,s3cret\n");
        var preview = CsvImport.BuildPreview(f.Controller.ListRecords(), rows, CsvImport.SuggestMapping(rows[0].Fields));
        var before = f.Disk();
        using var badPin = SecretBuffer.FromText("12");
        Assert.Throws<VaultFormatException>(() => f.Controller.ImportCsv(preview.Entries, badPin));
        f.Unchanged(before);
        using var pin = SecretBuffer.FromText("654321");
        Assert.Throws<ArgumentException>(() => f.Controller.ImportCsv(Array.Empty<CsvEntry>(), pin));
        f.Unchanged(before);
    }

    private static void AddWithPassword(Fixture f, string name, string password)
    {
        var input = Fixture.Input(Guid.NewGuid().ToString("N"), name);
        input.PasswordUtf8 = SecretBuffer.FromText(password);
        f.Controller.StageSave(input);
    }

    private static void AgeLimitOverride()
    {
        using var f = new Fixture();
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        SaveAged(f, "inherit", 45, null, now);
        SaveAged(f, "relaxed", 45, 90, now);
        SaveAged(f, "strict", 10, 7, now);
        SaveAged(f, "exempt", 400, 0, now);

        var stored = f.Controller.ListRecords().ToDictionary(r => r.Name);
        Assert.Null(stored["inherit"].PasswordMaxAgeDays);
        Assert.Equal(90, stored["relaxed"].PasswordMaxAgeDays);
        Assert.Equal(7, stored["strict"].PasswordMaxAgeDays);
        Assert.Equal(0, stored["exempt"].PasswordMaxAgeDays);

        var result = PasswordAgeReport.Evaluate(f.Controller.ListRecords(), 30, now);
        Assert.Equal(2, result.Count);
        Assert.Equal("inherit", result[0].Name);
        Assert.Equal(30, result[0].LimitDays);
        Assert.Equal("strict", result[1].Name);
        Assert.Equal(7, result[1].LimitDays);

        using var lease = f.Controller.Lease.Acquire();
        using var opened = f.Controller.OpenRecord(stored["relaxed"].RecordId, lease);
        Assert.Equal(90, opened.PasswordMaxAgeDays);

        var badLow = Fixture.Input(Guid.NewGuid().ToString("N"), "bad-low");
        badLow.PasswordMaxAgeDays = -1;
        Assert.Throws<ArgumentException>(() => f.Controller.StageSave(badLow));
        var badHigh = Fixture.Input(Guid.NewGuid().ToString("N"), "bad-high");
        badHigh.PasswordMaxAgeDays = 4000;
        Assert.Throws<ArgumentException>(() => f.Controller.StageSave(badHigh));
        Assert.Equal(4, f.Controller.ListRecords().Count);
    }

    private static void SaveAged(Fixture f, string name, int ageDays, int? limit, DateTimeOffset now)
    {
        var input = Fixture.Input(Guid.NewGuid().ToString("N"), name);
        input.Created = now.AddDays(-ageDays);
        input.PasswordChanged = now.AddDays(-ageDays);
        input.Modified = now.AddDays(-ageDays);
        input.PasswordMaxAgeDays = limit;
        f.Controller.StageSave(input);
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
        var id = f.Add(withMfa: true);
        var before = f.Controller.Store.Load().Records.Single();
        var replacement = f.Certificate("renewed");
        f.Select(replacement, f.Sign);
        Assert.True(f.Phrase == f.Controller.ResealAll(false), "Renewal changed recovery phrase.");
        f.Certificates.Remove(f.Enc);
        Assert.Equal("synthetic-password", f.Password(id));
        f.AssertMfa(id);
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

    private static void RotatePhrase() => WithoutPqSupport(RotatePhraseRsaOnly);

    private static void RotatePhraseRsaOnly()
    {
        using var f = new Fixture();
        var id = f.Add(withMfa: true);
        var export = f.Export();
        var newPhrase = f.Controller.ResealAll(true);
        Assert.True(f.Phrase != newPhrase, "Rotation retained old phrase.");
        Assert.True(newPhrase == f.Controller.RecoveryPhrase(), "Rotated phrase not persisted.");
        Assert.Equal("synthetic-password", f.Password(id));
        f.AssertMfa(id);
        var old = f.Controller.ReadImport(export);
        using var oldMaster = VaultMnemonic.ToEntropy(f.Phrase);
        Assert.True(CryptographicOperations.FixedTimeEquals(old.MasterVerifier, LocalVaultStore.Verifier(oldMaster.Span, old.Identity.VaultId)), "Old backup lost its original phrase.");
    }

    private static void RotateKeepsPinsScoped()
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

        // The cached PIN authorizes only the record that supplied it.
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
            Assert.Equal(5, prompts, "A cached PIN must authorize only its original record.");
            Assert.True(phrase1 != f.Phrase, "Phrase did not rotate.");
        }

        // Disabled caching requires a fresh prompt for every record.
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
            Assert.Equal(6, prompts, "Rotation must prompt once per record with caching disabled.");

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
            Assert.Equal(6, postPrompts);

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

    private static void VerifyAuthority() => WithoutPqSupport(VerifyAuthorityRsaOnly);

    private static void VerifyAuthorityRsaOnly()
    {
        using var f = new Fixture();
        f.Controller.VerifyUnlock();
        f.Add();
        var before = f.Disk();
        var newEnc = f.Certificate("unrelated");
        var newSign = f.Certificate("replacement");
        f.Certificates.Remove(f.Sign);
        f.Select(newEnc, newSign);
        Assert.Throws<CryptographicException>(() => f.Controller.VerifyUnlock(() => VaultMnemonic.ToEntropy(f.Phrase)));
        Assert.Throws<CryptographicException>(() => f.Controller.EnrollSelectedSigner(() => VaultMnemonic.ToEntropy(f.Phrase)));
        f.Select(f.Enc, newSign);
        Assert.Throws<CryptographicException>(() => f.Controller.VerifyUnlock());
        Assert.Throws<CryptographicException>(f.Controller.EnrollSelectedSigner);
        using (var other = new Fixture())
        using (var archiveMaster = VaultMnemonic.ToEntropy(other.Phrase))
        {
            var candidate = other.Controller.ReadImport(other.Export());
            Assert.Throws<CryptographicException>(() => f.Controller.Import(candidate, archiveMaster));
            Assert.Throws<CryptographicException>(() => f.Controller.Import(candidate, archiveMaster, () => archiveMaster.Clone()));
            Assert.Equal(0, Directory.GetFiles(f.DirectoryPath, "*.before-import-*").Length);
        }
        Assert.Throws<OperationCanceledException>(() => f.Controller.VerifyUnlock(() => null));
        Assert.Throws<CryptographicException>(() => f.Controller.EnrollSelectedSigner(() => new SecretBuffer(16)));
        f.Controller.VerifyUnlock(() => VaultMnemonic.ToEntropy(f.Phrase));
        f.Unchanged(before);
        f.Controller.EnrollSelectedSigner(() => VaultMnemonic.ToEntropy(f.Phrase));
        f.Controller.VerifyUnlock();
        f.Certificates.Add(f.Sign);
        f.Select(f.Enc, f.Sign);
        Assert.Throws<CryptographicException>(() => f.Controller.VerifyUnlock());
    }

    private static void MissingConfiguredRecovery()
    {
        using var f = new Fixture();
        var recovery = f.Certificate("configured-recovery");
        f.Select(f.Enc, f.Sign, recovery);
        var id = f.Add();
        var archive = f.Export();
        var before = f.Disk();
        var backup = File.ReadAllBytes(archive);
        f.Certificates.Remove(recovery);
        try
        {
            f.Controller.ReloadCertificates();
            Assert.Throws<RecoveryCertificateUnavailableException>(() => f.Add());
            Assert.Throws<RecoveryCertificateUnavailableException>(() => f.Controller.StageSave(Fixture.Input(id, "edit", false)));
            Assert.Throws<RecoveryCertificateUnavailableException>(() => f.Controller.ResealAll(false));
            Assert.Throws<RecoveryCertificateUnavailableException>(() => f.Controller.ResealAll(true));
            Assert.Throws<RecoveryCertificateUnavailableException>(() => f.Controller.Export(archive));
            f.Unchanged(before);
            Assert.True(backup.SequenceEqual(File.ReadAllBytes(archive)), "Existing export changed.");
            Assert.Equal("synthetic-password", f.Password(id));
        }
        finally { f.Certificates.Add(recovery); }
        f.Controller.ReloadCertificates();
        f.Controller.ResealAll(false);
        Assert.NotNull(f.Controller.Store.Load().Records.Single().Sealed.RecoveryWrappedKey);
        f.Select(f.Enc, f.Sign);
        f.Controller.ResealAll(false);
        Assert.Null(f.Controller.Store.Load().Records.Single().Sealed.RecoveryWrappedKey);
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
        Assert.Throws<CryptographicException>(f.Controller.EnrollSelectedSigner);
        f.Controller.EnrollSelectedSigner(() => VaultMnemonic.ToEntropy(f.Phrase));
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

    private static void ImportReplacement() => WithoutPqSupport(ImportReplacementRsaOnly);

    private static void ImportReplacementRsaOnly()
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

    private static void FailedImport() => WithoutPqSupport(FailedImportRsaOnly);

    private static void FailedImportRsaOnly()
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

    private static void Transfer() => WithoutPqSupport(TransferRsaOnly);

    private static void TransferRsaOnly()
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

    private static void RevokedImport() => WithoutPqSupport(RevokedImportRsaOnly);

    private static void RevokedImportRsaOnly()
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

    private static void RestoreWithPublicSigner() => WithoutPqSupport(RestoreWithPublicSignerRsaOnly);

    private static void RestoreWithPublicSignerRsaOnly()
    {
        using var source = new Fixture();
        var recovery = source.Certificate("recovery-only");
        source.Select(source.Enc, source.Sign, recovery);
        var id = source.Add();
        var archive = source.Export();
        using var key = source.Sign.GetRSAPrivateKey()!;
        var request = new CertificateRequest("CN=expired-source", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var expired = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow.AddDays(-1));
        using var publicOnly = CertificateSelector.LoadPublicCertificate(expired.RawData);
        using var destination = new Fixture(false);
        destination.Certificates.Add(new X509Certificate2(recovery));
        destination.Select(recovery, destination.Sign);
        Assert.False(publicOnly.HasPrivateKey, "Fixture exposes the old signing private key.");
        Assert.Throws<CryptographicException>(() => destination.Controller.ReadImport(archive, destination.Sign));
        var candidate = destination.Controller.ReadImport(archive, publicOnly);
        using var phrase = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.Import(candidate, phrase);
        destination.Controller.EnrollSelectedSigner(() => phrase.Clone());
        destination.Controller.ResealAll(false);
        Assert.Equal("synthetic-password", destination.Password(id));
        Assert.Equal(id, destination.Controller.ReadImport(destination.Export()).Records.Single().RecordId);
    }

    private static void PinScopeAndMissingState()
    {
        using var f = new Fixture();
        var first = f.Add("first");
        var second = f.Add("second");
        f.Controller.SaveSettings();
        using var reopened = f.NewController();
        reopened.ReloadCertificates();
        reopened.PinPrompt = _ => SecretBuffer.FromText("123456");
        using var lease = reopened.Lease.Acquire();
        using (reopened.OpenRecord(first, lease)) { }
        reopened.PinPrompt = _ => throw new OperationCanceledException();
        Assert.Throws<OperationCanceledException>(() => reopened.OpenRecord(second, lease));
        File.Delete(reopened.PinLockout.FilePath);
        using var restarted = f.NewController();
        restarted.ReloadCertificates();
        restarted.PinPrompt = _ => throw new TestFailureException("Missing state reached the PIN prompt.");
        Assert.Throws<PinRetryStateMissingException>(() => restarted.OpenRecord(first, lease));
    }

    private static void RecordCleanupOnBookkeepingFailure()
    {
        using var record = new SecretRecord
        {
            PasswordUtf8 = SecretBuffer.FromText("synthetic"),
            NotesUtf8 = SecretBuffer.FromText("synthetic note"),
            PinUtf8 = SecretBuffer.FromText("123456")
        };
        using var password = record.PasswordUtf8;
        using var notes = record.NotesUtf8;
        using var pin = record.PinUtf8;
        Assert.Throws<IOException>(() => AppController.CompleteRecordOpen(record, () => throw new IOException()));
        Assert.True(password.IsClosed && notes.IsClosed && pin.IsClosed, "Failed bookkeeping left secret buffers open.");
    }

    private static void RevocationAtPublication()
    {
        foreach (string operation in new[] { "save", "renew", "export" })
        {
            using var f = new Fixture();
            var id = f.Add();
            _ = f.Password(id);
            var path = f.Export();
            var before = f.Disk();
            var backup = File.ReadAllBytes(path);
            LocalVaultStore.PublicationFaultForTests = stage =>
            {
                if (stage != "publish") return;
                f.Controller.RevocationChecker = cert => cert.Thumbprint == f.Enc.Thumbprint
                    ? CertificateSelector.RevocationStatus.Revoked : CertificateSelector.RevocationStatus.Good;
                f.Controller.BeginBackgroundRevocationCheck().GetAwaiter().GetResult();
            };
            try
            {
                Assert.Throws<VaultCertificateRevokedException>(() =>
                {
                    switch (operation)
                    {
                        case "save": f.Add(); break;
                        case "renew": f.Controller.ResealAll(false); break;
                        case "export": f.Controller.Export(path); break;
                    }
                });
            }
            finally { LocalVaultStore.PublicationFaultForTests = null; }
            f.Controller.RevocationChecker = _ => CertificateSelector.RevocationStatus.Unavailable;
            f.Controller.ReloadCertificates();
            f.Controller.ActiveRevocationCheckTask.GetAwaiter().GetResult();
            Assert.Throws<VaultCertificateRevokedException>(() => f.Controller.Export(path));
            f.Unchanged(before);
            Assert.True(backup.SequenceEqual(File.ReadAllBytes(path)), "Blocked publication changed an existing backup.");
        }
    }

    private static void LockAtPublication()
    {
        UiWorkflowTests.Interactive();
        using var f = new Fixture();
        var before = f.Disk();
        LocalVaultStore.PublicationFaultForTests = stage =>
        {
            if (stage == "publish") Task.Run(SessionSecurity.Lock).GetAwaiter().GetResult();
        };
        try
        {
            Assert.Throws<OperationCanceledException>(() => f.Add());
            f.Unchanged(before);
        }
        finally
        {
            LocalVaultStore.PublicationFaultForTests = null;
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }

        using var lockStarted = new ManualResetEventSlim();
        Task? lockTask = null;
        var path = Path.Combine(f.DirectoryPath, "publication-test");
        try
        {
            using var operation = SessionSecurity.BeginOperation(commit =>
            {
                lockTask = Task.Run(() =>
                {
                    lockStarted.Set();
                    SessionSecurity.Lock();
                });
                Assert.True(lockStarted.Wait(5000), "Lock task did not start.");
                Assert.False(lockTask.IsCompleted, "Lock finished during an admitted file replacement.");
                commit();
            });
            LocalVaultStore.Publish(path, [1]);
            lockTask!.GetAwaiter().GetResult();
            Assert.True(SessionSecurity.IsLocked && File.Exists(path), "Admitted replacement must finish before locking.");
        }
        finally
        {
            lockTask?.GetAwaiter().GetResult();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void PendingRevocation()
    {
        using var f = new Fixture();
        using var finish = new ManualResetEventSlim();
        f.Controller.RevocationChecker = _ =>
        {
            if (!finish.Wait(5000))
                throw new TimeoutException();
            return CertificateSelector.RevocationStatus.Unavailable;
        };
        var check = f.Controller.BeginBackgroundRevocationCheck();
        try
        {
            Assert.Throws<RevocationCheckPendingException>(() => f.Add());
            Assert.Throws<RevocationCheckPendingException>(() => f.Export());
        }
        finally
        {
            finish.Set();
            check.GetAwaiter().GetResult();
        }
        f.Add();
        f.Export();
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

    private static void ImportClearsPins() => WithoutPqSupport(ImportClearsPinsRsaOnly);

    private static void ImportClearsPinsRsaOnly()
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

    private static void RevokedCopy() => WithoutPqSupport(RevokedCopyRsaOnly);

    private static void RevokedCopyRsaOnly()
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

    private static void TagsRoundtrip()
    {
        using var f = new Fixture();
        var saved = Input("tagged-entry");
        saved.Tags = new List<string> { "  Work ", "work", "Lab" };
        var id = saved.RecordId;
        f.Controller.StageSave(saved);
        var listed = f.Controller.ListRecords().Single(r => r.RecordId == id);
        Assert.Equal(2, listed.Tags.Count);
        Assert.Equal("Work", listed.Tags[0]);
        Assert.Equal("Lab", listed.Tags[1]);
        using (var lease = f.Controller.Lease.Acquire())
        using (var opened = f.Controller.OpenRecord(id, lease))
        {
            Assert.Equal(2, opened.Tags.Count);
            Assert.Equal("Work", opened.Tags[0]);
            Assert.Equal("Lab", opened.Tags[1]);
            Assert.Equal("synthetic-password", opened.PasswordString());
        }

        // Bulk retag normalizes, persists across restart, and leaves
        // the seal-bound version and stamps untouched.
        var second = f.Add("second");
        var before = f.Controller.ListRecords().Single(r => r.RecordId == id);
        f.Controller.SetRecordTags(new[] { id, second }, new[] { " Production ", "", "production" });
        foreach (var recordId in new[] { id, second })
        {
            var tags = f.Controller.ListRecords().Single(r => r.RecordId == recordId).Tags;
            Assert.Equal(1, tags.Count);
            Assert.Equal("Production", tags[0]);
        }
        var retagged = f.Controller.ListRecords().Single(r => r.RecordId == id);
        Assert.Equal(before.RecordVersion, retagged.RecordVersion);
        Assert.Equal(before.Modified, retagged.Modified);
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Equal("synthetic-password", f.Password(second));
        f.Controller.SaveSettings();
        f.Controller.Dispose();
        f.Controller = f.NewController();
        f.Controller.ReloadCertificates();
        Assert.Equal("Production", f.Controller.ListRecords().Single(r => r.RecordId == id).Tags.Single());

        // A save without tags keeps the stored tags; bad tags fail
        // the save and leave the vault alone.
        var keep = Input("tagged-entry");
        keep.RecordId = id;
        keep.Tags = null;
        f.Controller.StageSave(keep);
        Assert.Equal("Production", f.Controller.ListRecords().Single(r => r.RecordId == id).Tags.Single());
        var stored = f.Controller.ListRecords();
        var bad = Input("tagged-entry");
        bad.RecordId = id;
        bad.Tags = new List<string> { "a,b" };
        Assert.Throws<ArgumentException>(() => f.Controller.StageSave(bad));
        Assert.Equal(stored.Count, f.Controller.ListRecords().Count);
        Assert.Equal("Production", f.Controller.ListRecords().Single(r => r.RecordId == id).Tags.Single());
        Assert.Equal(2UL, f.Controller.ListRecords().Single(r => r.RecordId == id).RecordVersion);
    }

    private static void TagRenameDelete()
    {
        using var f = new Fixture();
        var work = Input("one");
        work.Tags = new List<string> { "Work" };
        f.Controller.StageSave(work);
        var mixed = Input("two");
        mixed.Tags = new List<string> { "work", "Lab" };
        f.Controller.StageSave(mixed);
        var plain = f.Add("three");

        f.Controller.RenameTag("WORK", " Production ");
        Assert.True(f.Controller.ListRecords().Single(r => r.RecordId == work.RecordId).Tags.SequenceEqual(new[] { "Production" }), "Rename did not replace the tag.");
        Assert.True(f.Controller.ListRecords().Single(r => r.RecordId == mixed.RecordId).Tags.SequenceEqual(new[] { "Lab", "Production" }), "Rename did not append the tag.");
        Assert.Equal(0, f.Controller.ListRecords().Single(r => r.RecordId == plain).Tags.Count);

        // Renaming onto an existing tag merges instead of doubling.
        f.Controller.RenameTag("Lab", "Production");
        Assert.True(f.Controller.ListRecords().Single(r => r.RecordId == mixed.RecordId).Tags.SequenceEqual(new[] { "Production" }), "Rename did not merge onto the existing tag.");

        f.Controller.DeleteTag("production");
        Assert.Equal(0, f.Controller.ListRecords().Single(r => r.RecordId == work.RecordId).Tags.Count);
        Assert.Equal(0, f.Controller.ListRecords().Single(r => r.RecordId == mixed.RecordId).Tags.Count);
        Assert.Equal("synthetic-password", f.Password(work.RecordId));

        // Unknown tags are a no-op; empty or separator names fail.
        var stored = f.Controller.ListRecords();
        f.Controller.DeleteTag("absent");
        Assert.Equal(stored.Count, f.Controller.ListRecords().Count);
        Assert.Throws<ArgumentException>(() => f.Controller.RenameTag("Production", "  "));
        Assert.Throws<ArgumentException>(() => f.Controller.RenameTag("Production", "a;b"));
        Assert.Throws<ArgumentException>(() => f.Controller.SetRecordTags(new[] { work.RecordId }, new[] { "x", "x,y" }));
        Assert.Equal(0, f.Controller.ListRecords().Single(r => r.RecordId == work.RecordId).Tags.Count);

        // Removing from selected records keeps their other tags.
        f.Controller.SetRecordTags(new[] { work.RecordId, mixed.RecordId }, new[] { "Work", "Lab" });
        f.Controller.RemoveRecordTag(new[] { work.RecordId }, "WORK");
        Assert.True(f.Controller.ListRecords().Single(r => r.RecordId == work.RecordId).Tags.SequenceEqual(new[] { "Lab" }), "Remove did not drop the tag.");
        Assert.True(f.Controller.ListRecords().Single(r => r.RecordId == mixed.RecordId).Tags.SequenceEqual(new[] { "Work", "Lab" }), "Remove touched another record.");
        Assert.Equal("synthetic-password", f.Password(work.RecordId));
    }

    private static void TagRevokedRefuses()
    {
        using var f = new Fixture();
        var id = f.Add();
        f.Controller.RevokeSigner(id);
        // The revoked active signer blocks every tag write.
        Assert.Throws<InvalidOperationException>(() => f.Controller.SetRecordTags(new[] { id }, new[] { "Work" }));
        Assert.Throws<InvalidOperationException>(() => f.Controller.RenameTag("Work", "Lab"));
        Assert.Throws<InvalidOperationException>(() => f.Controller.DeleteTag("Work"));
        Assert.Equal("synthetic-password", f.Password(id));

        // After enrolling a replacement signer, the old record still
        // refuses a retag (its pinned copy must not be laundered),
        // while records under the new signer retag normally.
        var replacement = f.Certificate("safe-signer");
        f.Select(f.Enc, replacement);
        f.Controller.EnrollSelectedSigner(() => VaultMnemonic.ToEntropy(f.Phrase));
        var fresh = f.Add("new");
        Assert.Throws<InvalidOperationException>(() => f.Controller.SetRecordTags(new[] { id }, new[] { "Work" }));
        Assert.Throws<InvalidOperationException>(() => f.Controller.SetRecordTags(new[] { fresh, id }, new[] { "Work" }));
        Assert.Equal(0, f.Controller.ListRecords().Single(r => r.RecordId == fresh).Tags.Count);
        f.Controller.SetRecordTags(new[] { fresh }, new[] { "Work" });
        Assert.Equal("Work", f.Controller.ListRecords().Single(r => r.RecordId == fresh).Tags.Single());
        Assert.Equal("synthetic-password", f.Password(id));
        Assert.Equal("synthetic-password", f.Password(fresh));
    }

    private static void DeleteBatch()
    {
        using var f = new Fixture();
        var keep = f.Add("keep");
        var first = f.Add("first");
        var second = f.Add("second");
        f.Controller.DeleteRecords(new[] { first, second, first });
        var remaining = f.Controller.ListRecords();
        Assert.Equal(1, remaining.Count);
        Assert.Equal(keep, remaining[0].RecordId);
        Assert.Equal("synthetic-password", f.Password(keep));
    }

    private static SecretInput Input(string name)
    {
        var input = Fixture.Input(Guid.NewGuid().ToString("N"), name);
        return input;
    }
}
