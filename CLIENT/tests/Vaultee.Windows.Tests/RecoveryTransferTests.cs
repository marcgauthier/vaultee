using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;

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
    }

    private static void AssertNote(WorkflowTests.Fixture f, string id)
    {
        using var lease = f.Controller.Lease.Acquire();
        using var record = f.Controller.OpenRecord(id, lease);
        Assert.True(record.IsSecureNote, "Secure note type lost.");
        Assert.Equal("private title", record.PasswordString());
        Assert.Equal("synthetic note content", record.NotesString());
    }

    private static void LostCardReplacement()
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

    private static void NotesAndPins()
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
    private static void TpmExportToDifferentComputer()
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
        var portableId = recoverySource.Add();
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
        Assert.Equal(portableId, recoveryDestination.Controller.ReadImport(recoveryDestination.Export()).Records.Single().RecordId);
    }

    // Portable export through the controller: the source RSA stands in for
    // the non-exportable TPM key, and the destination fixture holds no
    // source private key, exactly as on a different computer.
    private static void TpmPortableCodeRoundtrip()
    {
        using var source = new WorkflowTests.Fixture();
        var password = source.Add();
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

    private static void TpmPortablePasswordRoundtrip()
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

    private static void TpmPortableOpensOnSource()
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
}
