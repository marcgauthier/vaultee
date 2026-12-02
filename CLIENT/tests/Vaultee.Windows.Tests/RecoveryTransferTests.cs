using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;
internal static class RecoveryTransferTests
{
    internal static void Register()
    {
        TestRunner.Add("recovery-transfer/lost-card-recover-renew-export-import", LostCardReplacement);
        TestRunner.Add("recovery-transfer/secure-notes-and-distinct-pins-roundtrip", NotesAndPins);
        TestRunner.Add("recovery-transfer/missing-recovery-blocks-renewal-preserves-vault", MissingRecovery);
        TestRunner.Add("recovery-transfer/untrusted-local-crl-offline-policy", CaRevocationCharacterization);
        TestRunner.Add("recovery-transfer/tpm-export-to-different-computer", TpmExportToDifferentComputer);
        TestRunner.Add("recovery-transfer/tpm-portable-code-roundtrip", TpmPortableCodeRoundtrip);
        TestRunner.Add("recovery-transfer/tpm-portable-password-roundtrip", TpmPortablePasswordRoundtrip);
        TestRunner.Add("recovery-transfer/tpm-portable-requires-unwrap-key", TpmPortableRequiresUnwrapKey);
        TestRunner.Add("recovery-transfer/tpm-portable-opens-on-source", TpmPortableOpensOnSource);
        TestRunner.Add("recovery-transfer/fresh-hardware-import-standard-empty", FreshHardwareImportStandardEmpty);
        TestRunner.Add("recovery-transfer/fresh-hardware-import-wrong-phrase-fails-closed", FreshHardwareImportWrongPhrase);
        TestRunner.Add("recovery-transfer/fresh-hardware-import-portable-reseals", FreshHardwareImportPortable);
        TestRunner.Add("recovery-transfer/fresh-hardware-import-dialog-flow", FreshHardwareImportDialogFlow);
        TestRunner.Add("recovery-transfer/pq-export-selects-version", PqExportSelectsVersion);
        TestRunner.Add("recovery-transfer/pq-import-ceremony-flow", PqImportCeremonyFlow);
        TestRunner.Add("recovery-transfer/pq-import-ceremony-decline-aborts", PqImportCeremonyDecline);
        TestRunner.Add("recovery-transfer/pq-first-save-adopts-local-key", PqFirstSaveAdoptsLocalKey);
        TestRunner.Add("recovery-transfer/pq-portable-v4-flow", PqPortableV4Flow);
        TestRunner.Add("recovery-transfer/pq-import-unsupported-aborts-before-ceremony", PqImportUnsupportedAborts);
        TestRunner.Add("recovery-transfer/merge-standard-applies-selection", () => WorkflowTests.WithoutPqSupport(MergeStandardAppliesSelection));
        TestRunner.Add("recovery-transfer/merge-atomic-on-cancel-and-bad-plan", () => WorkflowTests.WithoutPqSupport(MergeAtomicity));
        TestRunner.Add("recovery-transfer/merge-portable-reseals-to-destination", () => WorkflowTests.WithoutPqSupport(MergePortableReseals));
        TestRunner.Add("recovery-transfer/merge-into-pq-vault-dual-signs", MergeIntoPqVaultDualSigns);
        TestRunner.Add("backup/status-and-standard-verification", () => WorkflowTests.WithoutPqSupport(BackupStatusAndStandardVerification));
        TestRunner.Add("backup/portable-verification-and-cancellation", () => WorkflowTests.WithoutPqSupport(BackupPortableVerification));
        TestRunner.Add("backup/status-write-failure-preserves-export", () => WorkflowTests.WithoutPqSupport(BackupStatusWriteFailure));
        TestRunner.Add("backup/status-recovery-card-covers-every-record", () => WorkflowTests.WithoutPqSupport(BackupRecoveryCoverage));
        TestRunner.Add("backup/dual-signed-standard-and-portable-verification", BackupPqVerification);
    }

    private static void BackupStatusAndStandardVerification()
    {
        using var f = new WorkflowTests.Fixture();
        var first = f.Add();
        f.Add("second");
        _ = f.Password(first); // Verification must prompt even for an already cached PIN.
        Assert.Null(f.Controller.GetBackupStatus());
        string path = f.Export();
        var original = f.Controller.GetBackupStatus()!;
        Assert.Equal(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))), original.Fingerprint);
        Assert.Null(original.VerifiedAt);
        var before = f.Disk();

        string moved = Path.Combine(f.DirectoryPath, "moved.vaultee");
        File.Copy(path, moved);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = moved, Phrase = f.Phrase };
        int prompts = 0;
        f.Controller.PinPrompt = _ => { prompts++; return SecretBuffer.FromText("123456"); };
        var verified = MainForm.VerifyBackup(owner, f.Controller, dialogs);
        Assert.Equal(new BackupVerification(2, true, true), verified!.Value);
        Assert.Equal(2, prompts);
        Assert.Equal(0, dialogs.Confirmations);
        Assert.NotNull(f.Controller.GetBackupStatus()!.VerifiedAt);
        f.Unchanged(before);
        Assert.Equal(0, Directory.GetFiles(f.DirectoryPath, "*.before-import-*").Length);

        var verifiedStatus = f.Controller.GetBackupStatus();
        string blockedParent = Path.Combine(f.DirectoryPath, "blocked-parent");
        File.WriteAllText(blockedParent, "test");
        Assert.Throws<IOException>(() => f.Controller.Export(Path.Combine(blockedParent, "failure.vaultee")));
        Assert.Equal(verifiedStatus, f.Controller.GetBackupStatus());
        f.Export("new-export.vaultee");
        var latest = f.Controller.GetBackupStatus()!;
        Assert.Null(latest.VerifiedAt);
        Assert.Equal(new BackupVerification(2, false, false), MainForm.VerifyBackup(owner, f.Controller, dialogs)!.Value);
        Assert.Equal(latest, f.Controller.GetBackupStatus());

        var tampered = File.ReadAllBytes(moved);
        tampered[^1] ^= 1;
        File.WriteAllBytes(moved, tampered);
        Assert.Throws<CryptographicException>(() => MainForm.VerifyBackup(owner, f.Controller, dialogs));
        Assert.Equal(latest, f.Controller.GetBackupStatus());
        string statusPath = Path.Combine(f.DirectoryPath, "backup-status.dat");
        var corrupt = File.ReadAllBytes(statusPath);
        corrupt[^1] ^= 1;
        File.WriteAllBytes(statusPath, corrupt);
        Assert.Null(f.Controller.GetBackupStatus());
    }

    private static void BackupPortableVerification()
    {
        using var f = new WorkflowTests.Fixture();
        string id = f.Add();
        using var secret = VaultTransfer.GenerateExportCode();
        string path = Path.Combine(f.DirectoryPath, "portable-check.vaultee");
        Assert.True(f.Controller.ExportPortable(path, secret, ExportSecretKind.GeneratedCode), "Export status was not saved.");
        var initial = f.Controller.GetBackupStatus()!;
        Assert.Equal(BackupProtection.GeneratedCode, initial.Protection);
        var before = f.Disk();
        using var owner = new Form();
        string code = VaultMnemonic.ToPhrase(secret.Span);
        var dialogs = new FreshDialogs { File = path, Phrase = f.Phrase, ExportSecret = code };
        Assert.Null(MainForm.VerifyBackup(owner, f.Controller, new FreshDialogs { File = path, Phrase = f.Phrase }));
        Assert.Throws<CryptographicException>(() => MainForm.VerifyBackup(owner, f.Controller,
            new FreshDialogs { File = path, Phrase = f.Phrase, ExportSecret = VaultMnemonic.ToPhrase(new byte[16]) }));
        Assert.Throws<InvalidOperationException>(() => MainForm.VerifyBackup(owner, f.Controller,
            new FreshDialogs { File = path, Phrase = VaultMnemonic.ToPhrase(new byte[16]), ExportSecret = code }));
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("654321");
        Assert.Throws<VaultPinException>(() => MainForm.VerifyBackup(owner, f.Controller, dialogs));
        Assert.Equal(initial, f.Controller.GetBackupStatus());
        f.Controller.PinPrompt = _ =>
        {
            SessionSecurity.Lock();
            return SecretBuffer.FromText("123456");
        };
        try { Assert.Throws<OperationCanceledException>(() => MainForm.VerifyBackup(owner, f.Controller, dialogs)); }
        finally { SessionSecurity.Unlock(() => { }); }
        Assert.Equal(initial, f.Controller.GetBackupStatus());
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Assert.Equal(new BackupVerification(1, true, true), MainForm.VerifyBackup(owner, f.Controller, dialogs)!.Value);
        f.Controller.PinPrompt = _ => null;
        Assert.Throws<OperationCanceledException>(() => f.Password(id));
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("654321");
        var verifiedStatus = f.Controller.GetBackupStatus();
        for (int attempt = 0; attempt < 4; attempt++)
            Assert.Throws<VaultPinException>(() => MainForm.VerifyBackup(owner, f.Controller, dialogs));
        Assert.Throws<VaultPinLockoutException>(() => MainForm.VerifyBackup(owner, f.Controller, dialogs));
        Assert.Throws<VaultPinLockoutException>(() => MainForm.VerifyBackup(owner, f.Controller, dialogs));
        Assert.Equal(verifiedStatus, f.Controller.GetBackupStatus());
        f.Unchanged(before);
        Assert.Equal(0, dialogs.Confirmations);
    }

    private static void BackupStatusWriteFailure()
    {
        using var f = new WorkflowTests.Fixture();
        Directory.CreateDirectory(Path.Combine(f.DirectoryPath, "backup-status.dat"));
        string path = Path.Combine(f.DirectoryPath, "still-exported.vaultee");
        Assert.False(f.Controller.Export(path), "An unwritable backup status was reported as saved.");
        Assert.True(File.Exists(path), "Failed status write lost a successful export.");
        Assert.Null(f.Controller.GetBackupStatus());
        Assert.Equal(0, f.Controller.ReadImport(path).Records.Count);
    }

    private static void BackupPqVerification()
    {
        if (!PqSignatures.IsSupported)
            throw new TestSkippedException("ML-DSA is unavailable on this Windows test profile.");
        using var f = new WorkflowTests.Fixture();
        f.Add();
        using var owner = new Form();
        string standard = f.Export();
        using var password = SecretBuffer.FromText("synthetic export password");
        string portable = Path.Combine(f.DirectoryPath, "dual-portable.vaultee");

        Verify(standard, null);
        Assert.True(f.Controller.ExportPortable(portable, password, ExportSecretKind.UserPassword), "Portable export status was not saved.");
        Assert.Equal(BackupProtection.Password, f.Controller.GetBackupStatus()!.Protection);
        Verify(portable, "synthetic export password");

        void Verify(string path, string? exportSecret)
        {
            Assert.True(f.Controller.GetBackupStatus()!.RequiresPq, "Dual-signature requirement was lost.");
            var dialogs = new FreshDialogs { File = path, Phrase = f.Phrase, ExportSecret = exportSecret, ConfirmPq = false };
            Assert.Null(MainForm.VerifyBackup(owner, f.Controller, dialogs));
            Assert.Null(f.Controller.GetBackupStatus()!.VerifiedAt);
            Assert.NotNull(dialogs.SeenPqFingerprint);
            dialogs.ConfirmPq = true;
            Assert.Equal(new BackupVerification(1, true, true), MainForm.VerifyBackup(owner, f.Controller, dialogs)!.Value);
        }
    }

    private static void BackupRecoveryCoverage()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add("existing");
        var recovery = f.Certificate("backup-recovery");
        f.Select(f.Enc, f.Sign, recovery);
        f.Add("new");
        f.Export("partial-recovery.vaultee");
        Assert.False(f.Controller.GetBackupStatus()!.RecoveryCardIncluded, "An older record is missing recovery wrapping.");
        f.Controller.ResealAll(false);
        f.Export("complete-recovery.vaultee");
        Assert.True(f.Controller.GetBackupStatus()!.RecoveryCardIncluded, "Recovery wrapping covers every record.");
    }

    private static void MergeIntoPqVaultDualSigns()
    {
        RequirePqSupported();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add("pq-entry");
        string file = f.Export();
        string sourcePq = f.Controller.Store.Load().Identity.PqSigningKeyId!;
        var edit = WorkflowTests.Fixture.Input(id, "pq-entry");
        edit.PasswordUtf8 = SecretBuffer.FromText("live-password");
        f.Controller.StageSave(edit);
        using var signerPublic = CertificateSelector.LoadPublicCertificate(f.Sign.RawData);
        var candidate = f.Controller.ReadImportV3(file, signerPublic, sourcePq);
        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        var result = f.Controller.MergeStandard(candidate, master, new[] { new MergeChoice(id, MergeResolution.Replace) });
        Assert.Equal(1, result.Replaced);
        Assert.Equal("synthetic-password", f.Password(id));
        var stored = f.Controller.Store.Load();
        Assert.True(stored.Records.Single(r => r.RecordId == id).PqSignature is not null, "Merged record lost its PQ signature.");
    }

    private static void MergeStandardAppliesSelection()
    {
        using var f = new WorkflowTests.Fixture();
        var keep = f.Add("keep");
        var conflict = f.Add("conflict");
        var conflict2 = f.Add("conflict2");
        var archivedOnly = f.Add("archived-only");
        string file = f.Export();
        var edit = WorkflowTests.Fixture.Input(conflict, "conflict");
        edit.PasswordUtf8 = SecretBuffer.FromText("live-password");
        f.Controller.StageSave(edit);
        var edit2 = WorkflowTests.Fixture.Input(conflict2, "conflict2");
        edit2.PasswordUtf8 = SecretBuffer.FromText("live-password");
        f.Controller.StageSave(edit2);
        f.Controller.Delete(archivedOnly);
        var local = f.Add("local-only");

        using var signerPublic = CertificateSelector.LoadPublicCertificate(f.Sign.RawData);
        var candidate = f.Controller.ReadImport(file, signerPublic);
        var rows = VaultMerge.Compare(f.Controller.Store.Load(), candidate);
        Assert.Equal(4, rows.Count);

        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        var result = f.Controller.MergeStandard(candidate, master, new[]
        {
            new MergeChoice(conflict, MergeResolution.Replace),
            new MergeChoice(conflict2, MergeResolution.KeepBoth),
            new MergeChoice(archivedOnly, MergeResolution.Import),
        });
        Assert.Equal(1, result.Imported);
        Assert.Equal(1, result.Replaced);
        Assert.Equal(1, result.KeptBoth);
        Assert.Equal(1, result.Skipped);
        Assert.Equal("synthetic-password", f.Password(conflict));
        Assert.Equal("synthetic-password", f.Password(archivedOnly));
        Assert.Equal("synthetic-password", f.Password(keep));
        Assert.Equal("synthetic-password", f.Password(local));
        Assert.Equal("live-password", f.Password(conflict2));
        var stored = f.Controller.ListRecords();
        Assert.Equal(1ul, stored.Single(r => r.RecordId == conflict).RecordVersion);
        var copies = stored.Where(r => r.Name == "conflict2").ToList();
        Assert.Equal(2, copies.Count);
        Assert.Equal("synthetic-password", f.Password(copies.Single(r => r.RecordId != conflict2).RecordId));
    }

    private static void MergeAtomicity()
    {
        using var f = new WorkflowTests.Fixture();
        f.Controller.Settings.PinCacheMinutes = 0;
        var a = f.Add("a");
        var b = f.Add("b");
        string file = f.Export();
        f.Controller.Delete(b);
        using var signerPublic = CertificateSelector.LoadPublicCertificate(f.Sign.RawData);
        var candidate = f.Controller.ReadImport(file, signerPublic);
        var before = f.Disk();
        using var master = VaultMnemonic.ToEntropy(f.Phrase);
        f.Controller.PinPrompt = _ => throw new TestFailureException("Prompted during invalid plan.");
        Assert.Throws<ArgumentException>(() => f.Controller.MergeStandard(candidate, master, new[] { new MergeChoice(a, MergeResolution.Replace) }));
        f.Unchanged(before);
        f.Controller.PinPrompt = _ => null;
        Assert.Throws<OperationCanceledException>(() => f.Controller.MergeStandard(candidate, master, new[] { new MergeChoice(b, MergeResolution.Import) }));
        f.Unchanged(before);
    }

    private static void MergePortableReseals()
    {
        using var source = new WorkflowTests.Fixture();
        var id = source.Add("portable-entry");
        using var code = VaultTransfer.GenerateExportCode();
        string file = Path.Combine(source.DirectoryPath, "portable.vaultee");
        source.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        using var destination = new WorkflowTests.Fixture();
        var local = destination.Add("local-entry");
        string vaultId = destination.Controller.Store.Load().Identity.VaultId;
        destination.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        using var signerPublic = CertificateSelector.LoadPublicCertificate(source.Sign.RawData);
        using var archive = destination.Controller.ReadPortableImport(file, signerPublic, code);
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        var rows = VaultMerge.Compare(destination.Controller.Store.Load(), archive.Snapshot);
        Assert.Equal(1, rows.Count);
        Assert.Equal(MergeRowStatus.New, rows[0].Status);
        var result = destination.Controller.MergePortable(archive, master, new[] { new MergeChoice(id, MergeResolution.Import) });
        Assert.Equal(1, result.Imported);
        Assert.Equal("synthetic-password", destination.Password(id));
        Assert.Equal("synthetic-password", destination.Password(local));
        var stored = destination.Controller.Store.Load();
        Assert.Equal(vaultId, stored.Identity.VaultId);
        Assert.Equal(CertificateSelector.KeyIdForCertificate(destination.Enc),
            stored.Records.Single(r => r.RecordId == id).Sealed.KeyId);
    }

    private static void PqImportUnsupportedAborts()
    {
        RequirePqSupported();
        using var source = new WorkflowTests.Fixture();
        source.Add();
        var file = source.Export();
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = file, Phrase = source.Phrase, Confirm = true };
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            Assert.Throws<InvalidOperationException>(() => MainForm.ImportVault(owner, destination.Controller, dialogs));
            Assert.True(dialogs.SeenPqFingerprint is null, "Ceremony shown on unsupported platform.");
            Assert.False(destination.Controller.Store.Exists, "Aborted import wrote a vault.");
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void RequirePqSupported()
    {
        if (!PqSignatures.IsSupported)
            throw new TestSkippedException("ML-DSA is not supported on this platform.");
    }

    private static void PqExportSelectsVersion()
    {
        RequirePqSupported();
        using var pq = new WorkflowTests.Fixture();
        pq.Add();
        Assert.Equal(new ExportPeek(3, null), VaultTransfer.PeekExport(pq.Export()));
        using var code = VaultTransfer.GenerateExportCode();
        string portable = Path.Combine(pq.DirectoryPath, "pq.vaultee");
        pq.Controller.ExportPortable(portable, code, ExportSecretKind.GeneratedCode);
        Assert.Equal(new ExportPeek(4, ExportSecretKind.GeneratedCode), VaultTransfer.PeekExport(portable));
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            using var rsa = new WorkflowTests.Fixture();
            rsa.Add();
            Assert.Equal(new ExportPeek(1, null), VaultTransfer.PeekExport(rsa.Export()));
            using var code2 = VaultTransfer.GenerateExportCode();
            string portable2 = Path.Combine(rsa.DirectoryPath, "rsa.vaultee");
            rsa.Controller.ExportPortable(portable2, code2, ExportSecretKind.GeneratedCode);
            Assert.Equal(new ExportPeek(2, ExportSecretKind.GeneratedCode), VaultTransfer.PeekExport(portable2));
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void PqImportCeremonyFlow()
    {
        RequirePqSupported();
        using var source = new WorkflowTests.Fixture();
        var id = source.Add();
        var file = source.Export();
        string sourcePq = source.Controller.Store.Load().Identity.PqSigningKeyId!;
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = file, Phrase = source.Phrase, Confirm = true };
        Assert.True(MainForm.ImportVault(owner, destination.Controller, dialogs), "PQ import reported cancellation.");
        Assert.Equal(sourcePq, dialogs.SeenPqFingerprint);
        Assert.Equal(sourcePq, destination.Controller.Store.Load().Identity.PqSigningKeyId);
        Assert.Equal("synthetic-password", destination.Password(id));
    }

    private static void PqImportCeremonyDecline()
    {
        RequirePqSupported();
        using var source = new WorkflowTests.Fixture();
        source.Add();
        var file = source.Export();
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = file, Phrase = source.Phrase, Confirm = true, ConfirmPq = false };
        Assert.False(MainForm.ImportVault(owner, destination.Controller, dialogs), "Declined PQ ceremony imported.");
        Assert.False(destination.Controller.Store.Exists, "Declined import wrote a vault.");
    }

    private static void PqFirstSaveAdoptsLocalKey()
    {
        RequirePqSupported();
        using var source = new WorkflowTests.Fixture();
        var id = source.Add();
        var file = source.Export();
        string sourcePq = source.Controller.Store.Load().Identity.PqSigningKeyId!;
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = file, Phrase = source.Phrase, Confirm = true };
        Assert.True(MainForm.ImportVault(owner, destination.Controller, dialogs), "PQ import reported cancellation.");
        var added = destination.Add("second");
        var identity = destination.Controller.Store.Load().Identity;
        Assert.NotEqual(sourcePq, identity.PqSigningKeyId);
        Assert.True(identity.RetiredPqSigningKeys.Exists(k => k.KeyId == sourcePq), "Source PQ key not retired.");
        Assert.Equal("synthetic-password", destination.Password(added));
        Assert.Equal("synthetic-password", destination.Password(id));
    }

    private static void PqPortableV4Flow()
    {
        RequirePqSupported();
        using var source = new WorkflowTests.Fixture();
        var id = source.Add();
        using var code = VaultTransfer.GenerateExportCode();
        string codePhrase = VaultMnemonic.ToPhrase(code.Span);
        string file = Path.Combine(source.DirectoryPath, "portable.vaultee");
        source.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        string sourcePq = source.Controller.Store.Load().Identity.PqSigningKeyId!;
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = file, Phrase = source.Phrase, ExportSecret = codePhrase, Confirm = true };
        Assert.True(MainForm.ImportVault(owner, destination.Controller, dialogs), "PQ portable import reported cancellation.");
        Assert.Equal(sourcePq, dialogs.SeenPqFingerprint);
        var identity = destination.Controller.Store.Load().Identity;
        Assert.NotEqual(sourcePq, identity.PqSigningKeyId);
        Assert.True(identity.RetiredPqSigningKeys.Exists(k => k.KeyId == sourcePq), "Source PQ key not retired.");
        Assert.Equal("synthetic-password", destination.Password(id));
    }

    private static void AssertNote(WorkflowTests.Fixture f, string id)
    {
        using var lease = f.Controller.Lease.Acquire();
        using var record = f.Controller.OpenRecord(id, lease);
        Assert.True(record.IsSecureNote, "Secure note type lost.");
        Assert.Equal("private title", record.PasswordString());
        Assert.Equal("synthetic note content", record.NotesString());
    }

    private static void LostCardReplacement() => WorkflowTests.WithoutPqSupport(LostCardReplacementRsaOnly);

    private static void LostCardReplacementRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var recovery = source.Certificate("existing-recovery");
        source.Select(source.Enc, source.Sign, recovery);
        var password = source.Add();
        var note = source.Add("note", true);
        var oldArchive = source.Export("before-loss.vaultee");
        var before = source.Controller.Store.Load();
        source.Certificates.Remove(source.Enc);
        source.Certificates.Remove(source.Sign);
        var replacement = source.Certificate("replacement-card");
        var replacementSigner = source.Certificate("replacement-signing-card");
        source.Select(replacement, replacementSigner, recovery);
        Assert.Equal("synthetic-password", source.Password(password));
        AssertNote(source, note);
        source.Controller.EnrollSelectedSigner(() => VaultMnemonic.ToEntropy(source.Phrase));
        source.Controller.ResealAll(false);
        foreach (var record in source.Controller.Store.Load().Records)
        {
            var old = before.Records.Single(r => r.RecordId == record.RecordId);
            Assert.Equal(CertificateSelector.KeyIdForCertificate(replacement), record.Sealed.KeyId);
            Assert.Equal(old.RecordVersion, record.RecordVersion);
            Assert.Equal(old.Metadata.Created, record.Metadata.Created);
            Assert.Equal(old.Metadata.Modified, record.Metadata.Modified);
        }

        source.Certificates.Remove(recovery);
        source.Select(replacement, replacementSigner);
        Assert.Equal("synthetic-password", source.Password(password));
        AssertNote(source, note);
        Assert.Throws<CryptographicException>(() => source.Controller.ReadImport(oldArchive));
        var freshArchive = source.Export("after-replacement.vaultee");
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(replacement));
        destination.Certificates.Add(new X509Certificate2(replacementSigner));
        destination.Select(replacement, replacementSigner);
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.Import(destination.Controller.ReadImport(freshArchive), master);
        Assert.Equal("synthetic-password", destination.Password(password));
        AssertNote(destination, note);
    }

    private static void NotesAndPins() => WorkflowTests.WithoutPqSupport(NotesAndPinsRsaOnly);

    private static void NotesAndPinsRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var password = source.Add();
        var note = Guid.NewGuid().ToString("N");
        var input = WorkflowTests.Fixture.Input(note, "note", true);
        input.PinUtf8 = SecretBuffer.FromText("654321");
        source.Controller.StageSave(input);
        var archive = source.Export();
        using var destination = new WorkflowTests.Fixture(false);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        destination.Controller.Settings.PinCacheMinutes = 0;
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.Import(destination.Controller.ReadImport(archive), master);
        Assert.Equal(2, destination.Controller.ListRecords().Count);
        Assert.Equal("synthetic-password", destination.Password(password));
        var before = destination.Disk();
        Assert.Throws<VaultPinException>(() => AssertNote(destination, note));
        destination.Unchanged(before);
        destination.Controller.PinPrompt = _ => SecretBuffer.FromText("654321");
        AssertNote(destination, note);
        var metadata = destination.Controller.ListRecords().Single(r => r.RecordId == note);
        Assert.Equal("Secure note", metadata.Name);
        Assert.Equal("", metadata.Url);
        Assert.Equal("", metadata.Username);
    }

    private static void MissingRecovery()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        var before = f.Disk();
        f.Certificates.Remove(f.Enc);
        f.Select(f.Certificate("replacement"), f.Sign);
        Assert.Throws<VaultKeyException>(() => f.Controller.ResealAll(false));
        f.Unchanged(before);
    }

    // A TPM private key never leaves its chip (Export Policy 0, asserted on real
    // hardware by hardware/tpm-key-is-non-exportable). Each destination fixture
    // below therefore models a different computer: it gets an independent
    // protector and only public source certificates, never a source private key.
    // Part 1 proves an export without a recovery recipient is unusable there;
    // part 2 proves an export with a recovery card fully recovers there.
    private static void TpmExportToDifferentComputer() => WorkflowTests.WithoutPqSupport(TpmExportToDifferentComputerRsaOnly);

    private static void TpmExportToDifferentComputerRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var strandedId = source.Add();
        var strandedArchive = source.Export("tpm-no-recovery.vaultee");
        using var destination = new WorkflowTests.Fixture(false);
        using var sourceSignerPublic = CertificateSelector.LoadPublicCertificate(source.Sign.RawData);
        Assert.False(sourceSignerPublic.HasPrivateKey, "Destination holds the source signing private key.");
        Assert.False(destination.Certificates.Any(c => c.Thumbprint == source.Enc.Thumbprint && c.HasPrivateKey),
            "Destination holds the source encryption private key.");
        Assert.Throws<CryptographicException>(() => destination.Controller.ReadImport(strandedArchive, sourceSignerPublic));
        Assert.False(destination.Controller.Store.Exists, "Rejected import created a vault.");
        Assert.Throws<CryptographicException>(() => destination.Protector.Unprotect(source.Disk()));
        Assert.Equal("synthetic-password", source.Password(strandedId));

        using var recoverySource = new WorkflowTests.Fixture();
        var recoveryCard = recoverySource.Certificate("recovery-card");
        recoverySource.Select(recoverySource.Enc, recoverySource.Sign, recoveryCard);
        var portableId = recoverySource.Add(withMfa: true);
        var portableArchive = recoverySource.Export("tpm-with-recovery.vaultee");
        using var recoveryDestination = new WorkflowTests.Fixture(false);
        var recoveryOnDestination = new X509Certificate2(recoveryCard);
        recoveryDestination.Certificates.Add(recoveryOnDestination);
        recoveryDestination.Select(recoveryCard, recoveryDestination.Sign);
        using var portableSigner = CertificateSelector.LoadPublicCertificate(recoverySource.Sign.RawData);
        Assert.False(portableSigner.HasPrivateKey, "Destination holds the source signing private key.");
        var candidate = recoveryDestination.Controller.ReadImport(portableArchive, portableSigner);
        using var phrase = VaultMnemonic.ToEntropy(recoverySource.Phrase);
        recoveryDestination.Controller.Import(candidate, phrase);
        Assert.Equal("synthetic-password", recoveryDestination.Password(portableId));
        recoveryDestination.Controller.EnrollSelectedSigner(() => phrase.Clone());
        recoveryDestination.Select(recoveryDestination.Enc, recoveryDestination.Sign);
        recoveryDestination.Controller.ResealAll(false);
        Assert.True(recoveryDestination.Certificates.Remove(recoveryOnDestination), "Recovery card was not removed from the destination.");
        recoveryOnDestination.Dispose();
        Assert.Equal("synthetic-password", recoveryDestination.Password(portableId));
        recoveryDestination.AssertMfa(portableId);
        Assert.Equal(portableId, recoveryDestination.Controller.ReadImport(recoveryDestination.Export()).Records.Single().RecordId);
    }

    // Portable export through the controller: the source RSA stands in for
    // the non-exportable TPM key, and the destination fixture holds no
    // source private key, exactly as on a different computer.
    private static void TpmPortableCodeRoundtrip() => WorkflowTests.WithoutPqSupport(TpmPortableCodeRoundtripRsaOnly);

    private static void TpmPortableCodeRoundtripRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var password = source.Add(withMfa: true);
        var note = Guid.NewGuid().ToString("N");
        var input = WorkflowTests.Fixture.Input(note, "note", true);
        input.PinUtf8 = SecretBuffer.FromText("654321");
        source.Controller.StageSave(input);
        var before = source.Disk();
        using var code = VaultTransfer.GenerateExportCode();
        string file = Path.Combine(source.DirectoryPath, "portable.vaultee");
        source.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        source.Unchanged(before);
        using var destination = new WorkflowTests.Fixture(false);
        destination.Controller.PinPrompt = name => SecretBuffer.FromText(name == "Secure note" ? "654321" : "123456");
        using var signerPublic = CertificateSelector.LoadPublicCertificate(source.Sign.RawData);
        using var archive = destination.Controller.ReadPortableImport(file, signerPublic, code);
        Assert.Equal(ExportSecretKind.GeneratedCode, archive.SecretKind);
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.ImportPortable(archive, master);
        Assert.Equal("synthetic-password", destination.Password(password));
        destination.AssertMfa(password);
        using var lease = destination.Controller.Lease.Acquire();
        using var opened = destination.Controller.OpenRecord(note, lease);
        Assert.True(opened.IsSecureNote, "Secure note type lost in portable import.");
        Assert.Equal("private title", opened.PasswordString());
        var stored = destination.Controller.Store.Load();
        Assert.Equal(CertificateSelector.KeyIdForCertificate(destination.Enc),
            stored.Records.Single(r => r.RecordId == password).Sealed.KeyId);
        Assert.Equal(CertificateSelector.SigningKeyIdForCertificate(destination.Sign), stored.Identity.SigningKeyId);
        Assert.Equal(password, destination.Controller.ReadImport(destination.Export()).Records.Single(r => r.RecordId == password).RecordId);
    }

    private static void TpmPortablePasswordRoundtrip() => WorkflowTests.WithoutPqSupport(TpmPortablePasswordRoundtripRsaOnly);

    private static void TpmPortablePasswordRoundtripRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var id = source.Add();
        using var password = SecretBuffer.FromText("tpm portable test password 4829");
        string file = Path.Combine(source.DirectoryPath, "portable.vaultee");
        source.Controller.ExportPortable(file, password, ExportSecretKind.UserPassword);
        using var destination = new WorkflowTests.Fixture(false);
        using var signerPublic = CertificateSelector.LoadPublicCertificate(source.Sign.RawData);
        using var wrong = SecretBuffer.FromText("tpm portable test password 4830");
        Assert.Throws<CryptographicException>(() => destination.Controller.ReadPortableImport(file, signerPublic, wrong));
        Assert.False(destination.Controller.Store.Exists, "Rejected portable read created a vault.");
        using var archive = destination.Controller.ReadPortableImport(file, signerPublic, password);
        using var badMaster = new SecretBuffer(VaultMnemonic.EntropyBytes);
        Assert.Throws<CryptographicException>(() => destination.Controller.ImportPortable(archive, badMaster));
        Assert.False(destination.Controller.Store.Exists, "Wrong-phrase portable import created a vault.");
        destination.Controller.PinPrompt = _ => SecretBuffer.FromText("000000");
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        Assert.Throws<VaultPinException>(() => destination.Controller.ImportPortable(archive, master));
        Assert.False(destination.Controller.Store.Exists, "Wrong-PIN portable import created a vault.");
        destination.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        destination.Controller.ImportPortable(archive, master);
        Assert.Equal("synthetic-password", destination.Password(id));
    }

    private static void TpmPortableRequiresUnwrapKey()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        var before = f.Disk();
        f.Certificates.Remove(f.Enc);
        f.Select(f.Certificate("replacement"), f.Sign);
        using var code = VaultTransfer.GenerateExportCode();
        string file = Path.Combine(f.DirectoryPath, "portable.vaultee");
        Assert.Throws<VaultKeyException>(() => f.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode));
        Assert.False(File.Exists(file), "Failed portable export created a file.");
        f.Unchanged(before);
    }

    private static void TpmPortableOpensOnSource() => WorkflowTests.WithoutPqSupport(TpmPortableOpensOnSourceRsaOnly);

    private static void TpmPortableOpensOnSourceRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var id = source.Add();
        using var code = VaultTransfer.GenerateExportCode();
        string file = Path.Combine(source.DirectoryPath, "portable.vaultee");
        source.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        using var signerPublic = CertificateSelector.LoadPublicCertificate(source.Sign.RawData);
        using var archive = source.Controller.ReadPortableImport(file, signerPublic, code);
        Assert.Equal(id, archive.Snapshot.Records.Single().RecordId);
        Assert.Throws<InvalidDataException>(() => source.Controller.ReadImport(file));
    }

    // The signed file-URL CRL comes from an isolated, untrusted test CA.
    // Windows cannot confirm its revocation and the completed offline policy applies.
    private static void CaRevocationCharacterization()
    {
        using var f = new WorkflowTests.Fixture();
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=local-test-CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
        using var leafKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=local-revoked-leaf", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, true));
        string crlPath = Path.Combine(f.DirectoryPath, "revoked.crl");
        var uri = new Uri(crlPath).AbsoluteUri;
        var dp = new AsnWriter(AsnEncodingRules.DER);
        var context = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        dp.PushSequence();
        dp.PushSequence();
        dp.PushSequence(context);
        dp.PushSequence(context);
        dp.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
        dp.PopSequence(context);
        dp.PopSequence(context);
        dp.PopSequence();
        dp.PopSequence();
        request.CertificateExtensions.Add(new X509Extension("2.5.29.31", dp.Encode(), false));
        using var issued = request.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10), new byte[] { 1, 2, 3, 4, 5 });
        var leaf = issued.CopyWithPrivateKey(leafKey);
        f.Certificates.Add(leaf);
        var builder = new CertificateRevocationListBuilder();
        builder.AddEntry(leaf, DateTimeOffset.UtcNow.AddMinutes(-1), X509RevocationReason.KeyCompromise);
        var bytes = builder.Build(ca, BigInteger.One, DateTimeOffset.UtcNow.AddDays(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        File.WriteAllBytes(crlPath, bytes);
        var outer = new AsnReader(bytes, AsnEncodingRules.DER).ReadSequence();
        var tbs = outer.ReadEncodedValue();
        outer.ReadSequence();
        var signature = outer.ReadBitString(out var unused);
        Assert.Equal(0, unused);
        Assert.True(caKey.VerifyData(tbs.Span, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), "CRL signature invalid.");
        var body = new AsnReader(tbs, AsnEncodingRules.DER).ReadSequence();
        body.ReadInteger();
        body.ReadSequence();
        body.ReadEncodedValue();
        body.ReadUtcTime();
        body.ReadUtcTime();
        var entry = body.ReadSequence().ReadSequence();
        var serial = entry.ReadIntegerBytes();
        Assert.Equal(new BigInteger(leaf.GetSerialNumber(), true, false), new BigInteger(serial.Span, true, true));
        f.Select(leaf, f.Sign);
        f.Controller.ActiveRevocationCheckTask.GetAwaiter().GetResult();
        Assert.True(f.Controller.CertificatesReady, "Characterization changed: revoked leaf rejected.");
        var id = f.Add("revoked-encryption-key");
        Assert.Equal("synthetic-password", f.Password(id));
        f.Export();
        f.Select(leaf, leaf);
        f.Controller.ActiveRevocationCheckTask.GetAwaiter().GetResult();
        f.Controller.EnrollSelectedSigner();
        f.Add("revoked-signing-key");
        f.Export("revoked-signer.vaultee");
    }

    private sealed class FreshDialogs : IVaultImportDialogs
    {
        internal string? File;
        internal string? Phrase;
        internal string? ExportSecret;
        internal bool Confirm;
        internal bool ConfirmPq = true;
        internal int Confirmations;
        internal bool? SeenExistingVault;
        internal string? SeenPqFingerprint;
        public string? SelectFile(Form owner) => File;
        public X509Certificate2? SelectSigner(Form owner, X509Certificate2? selectedSigner) =>
            selectedSigner is null ? null : new(selectedSigner);
        public SecretBuffer? ReadPhrase(Form owner) => Phrase is null ? null : VaultMnemonic.ToEntropy(Phrase);
        public SecretBuffer? ReadExportSecret(Form owner, ExportSecretKind kind) =>
            ExportSecret is null ? null
                : kind == ExportSecretKind.GeneratedCode ? VaultMnemonic.ToEntropy(ExportSecret)
                : SecretBuffer.FromText(ExportSecret);
        public bool ConfirmPqFingerprint(Form owner, string fingerprintHex)
        {
            SeenPqFingerprint = fingerprintHex;
            return ConfirmPq;
        }
        public bool ConfirmReplacement(Form owner, LocalVaultSnapshot snapshot, bool existingVault = true)
        {
            Confirmations++;
            SeenExistingVault = existingVault;
            return Confirm;
        }
        public IReadOnlyList<MergeChoice>? SelectMergePlan(Form owner, LocalVaultSnapshot snapshot, IReadOnlyList<MergeRow> rows) => null;
    }

    private static void FreshHardwareImportStandardEmpty() => WorkflowTests.WithoutPqSupport(FreshHardwareImportStandardEmptyRsaOnly);

    private static void FreshHardwareImportStandardEmptyRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var archive = source.Export();
        using var destination = new WorkflowTests.Fixture(false, requireHardware: true);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        var hardware = new VaultHardwareBinding(VaultHardwareBinding.Card, source.Enc.Thumbprint, source.Sign.Thumbprint, null, null);
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        var candidate = destination.Controller.ReadImport(archive, source.Sign);
        destination.Controller.ImportFresh(candidate, master, hardware);
        Assert.Equal(hardware, destination.Controller.ReadHardwareBinding());
        var stored = destination.Controller.Store.Load();
        Assert.Equal(2, stored.Version);
        Assert.Equal(0, stored.Records.Count);
        Assert.Equal(source.Phrase, destination.Controller.RecoveryPhrase());
        Assert.Equal(0, Directory.GetFiles(destination.DirectoryPath, "*.before-import-*").Length);
    }

    private static void FreshHardwareImportWrongPhrase() => WorkflowTests.WithoutPqSupport(FreshHardwareImportWrongPhraseRsaOnly);

    private static void FreshHardwareImportWrongPhraseRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var archive = source.Export();
        using var destination = new WorkflowTests.Fixture(false, requireHardware: true);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        var hardware = new VaultHardwareBinding(VaultHardwareBinding.Card, source.Enc.Thumbprint, source.Sign.Thumbprint, null, null);
        var candidate = destination.Controller.ReadImport(archive, source.Sign);
        using var wrong = VaultMnemonic.ToEntropy(VaultMnemonic.ToPhrase(new byte[16]));
        Assert.Throws<CryptographicException>(() => destination.Controller.ImportFresh(candidate, wrong, hardware));
        Assert.False(destination.Controller.Store.Exists, "Rejected import wrote a vault.");
    }

    private static void FreshHardwareImportPortable() => WorkflowTests.WithoutPqSupport(FreshHardwareImportPortableRsaOnly);

    private static void FreshHardwareImportPortableRsaOnly()
    {
        using var source = new WorkflowTests.Fixture();
        var password = source.Add();
        using var code = VaultTransfer.GenerateExportCode();
        string file = Path.Combine(source.DirectoryPath, "portable.vaultee");
        source.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        using var destination = new WorkflowTests.Fixture(false, requireHardware: true);
        destination.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        var hardware = new VaultHardwareBinding(VaultHardwareBinding.Card, destination.Enc.Thumbprint, destination.Sign.Thumbprint, null, null);
        using var signerPublic = CertificateSelector.LoadPublicCertificate(source.Sign.RawData);
        using var archive = destination.Controller.ReadPortableImport(file, signerPublic, code);
        using var master = VaultMnemonic.ToEntropy(source.Phrase);
        destination.Controller.ImportFreshPortable(archive, master, hardware);
        Assert.Equal(hardware, destination.Controller.ReadHardwareBinding());
        var stored = destination.Controller.Store.Load();
        Assert.Equal(2, stored.Version);
        Assert.Equal(CertificateSelector.KeyIdForCertificate(destination.Enc),
            stored.Records.Single(r => r.RecordId == password).Sealed.KeyId);
        Assert.Equal(CertificateSelector.SigningKeyIdForCertificate(destination.Sign), stored.Identity.SigningKeyId);
        Assert.Equal(source.Phrase, destination.Controller.RecoveryPhrase());
    }

    private static void FreshHardwareImportDialogFlow()
    {
        using var source = new WorkflowTests.Fixture();
        var archive = source.Export();
        using var destination = new WorkflowTests.Fixture(false, requireHardware: true);
        destination.Certificates.Add(new X509Certificate2(source.Enc));
        destination.Certificates.Add(new X509Certificate2(source.Sign));
        destination.Select(source.Enc, source.Sign);
        var hardware = new VaultHardwareBinding(VaultHardwareBinding.Card, source.Enc.Thumbprint, source.Sign.Thumbprint, null, null);
        using var owner = new Form();
        var dialogs = new FreshDialogs { File = archive, Phrase = source.Phrase, Confirm = true };
        Assert.True(MainForm.ImportVaultFresh(owner, destination.Controller, hardware, dialogs), "Fresh import reported cancellation.");
        Assert.Equal(1, dialogs.Confirmations);
        Assert.Equal(false, dialogs.SeenExistingVault);
        Assert.Equal(hardware, destination.Controller.ReadHardwareBinding());
        Assert.Equal(source.Phrase, destination.Controller.RecoveryPhrase());
    }
}
