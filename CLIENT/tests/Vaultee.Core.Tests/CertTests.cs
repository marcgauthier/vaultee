using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;

namespace Vaultee.Core.Tests;

public static class CertTests
{
    public static void Register()
    {
        TestRunner.Add("certs/public-loader-rejects-private-key-bundle", PublicCertificateLoader);
        TestRunner.Add("certs/auth-candidate", AuthCandidate);
        TestRunner.Add("certs/auth-rejects", AuthRejects);
        TestRunner.Add("certs/encryption-candidate", EncryptionCandidate);
        TestRunner.Add("certs/encryption-rejects", EncryptionRejects);
        TestRunner.Add("certs/san-emails", SanEmails);
        TestRunner.Add("certs/thumbprint-lookup", ThumbprintLookup);
        TestRunner.Add("certs/oaep-test", OaepTest);
        TestRunner.Add("certs/revocation-classification-and-endpoint-detection", RevocationClassificationAndEndpoints);
        TestRunner.Add("certs/private-key-protection-inspection", PrivateKeyProtectionInspection);
    }

    private static X509Certificate2 MakeCert(
        string[] emails,
        bool clientEku,
        X509KeyUsageFlags? keyUsage = null,
        bool rsa = true, int rsaBits = 2048)
    {
        using var rsaKey = rsa ? RSA.Create(rsaBits) : null;
        using var ecKey = rsa ? null : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = rsa
            ? new CertificateRequest("CN=test", rsaKey!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=test", ecKey!, HashAlgorithmName.SHA256);
        if (clientEku)
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(CertificateSelector.ClientAuthOid) }, false));
        }
        if (keyUsage.HasValue)
        {
            req.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage.Value, false));
        }
        if (emails.Length > 0)
        {
            var san = new SubjectAlternativeNameBuilder();
            foreach (string email in emails)
            {
                san.AddEmailAddress(email);
            }
            req.CertificateExtensions.Add(san.Build());
        }
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static void PublicCertificateLoader()
    {
        using var original = MakeCert(Array.Empty<string>(), clientEku: false);
        using var publicOnly = CertificateSelector.LoadPublicCertificate(original.RawData);
        Assert.Equal(original.Thumbprint, publicOnly.Thumbprint);
        Assert.False(publicOnly.HasPrivateKey, "Public certificate must not contain a private key.");

        byte[] bundle = original.Export(X509ContentType.Pkcs12, "test-fixture");
        try
        {
            Assert.Throws<CryptographicException>(() => CertificateSelector.LoadPublicCertificate(bundle));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bundle);
        }
    }

    private static void AuthCandidate()
    {
        using var cert = MakeCert(new[] { "user@x.y" }, clientEku: true);
        Assert.True(CertificateSelector.IsAuthCandidate(cert), "Valid auth cert rejected.");
    }

    private static void AuthRejects()
    {
        using var noEmail = MakeCert(Array.Empty<string>(), clientEku: true);
        Assert.False(CertificateSelector.IsAuthCandidate(noEmail), "Missing email accepted.");
        using var twoEmails = MakeCert(new[] { "a@x.y", "b@x.y" }, clientEku: true);
        Assert.False(CertificateSelector.IsAuthCandidate(twoEmails), "Ambiguous email accepted.");
        using var noEku = MakeCert(new[] { "u@x.y" }, clientEku: false);
        Assert.False(CertificateSelector.IsAuthCandidate(noEku), "Missing EKU accepted.");
    }

    private static void EncryptionCandidate()
    {
        using var cert = MakeCert(
            Array.Empty<string>(), clientEku: false,
            X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature);
        Assert.True(CertificateSelector.IsEncryptionCandidate(cert), "Valid encryption cert rejected.");
    }

    private static void EncryptionRejects()
    {
        using var signOnly = MakeCert(Array.Empty<string>(), clientEku: false, X509KeyUsageFlags.DigitalSignature);
        Assert.False(CertificateSelector.IsEncryptionCandidate(signOnly), "Sign-only cert accepted.");
        using var ec = MakeCert(Array.Empty<string>(), clientEku: false, rsa: false);
        Assert.False(CertificateSelector.IsEncryptionCandidate(ec), "EC cert accepted.");
        using var weak = MakeCert(Array.Empty<string>(), clientEku: false, rsaBits: 1024);
        Assert.False(CertificateSelector.IsEncryptionCandidate(weak), "Unsupported wrapping key offered for selection.");
    }

    private static void SanEmails()
    {
        using var cert = MakeCert(new[] { "a@x.y", "b@x.y" }, clientEku: true);
        var emails = CertificateSelector.GetSanEmails(cert);
        Assert.Equal(2, emails.Count);
        Assert.Contains(string.Join(",", emails), "a@x.y");
    }

    private static void ThumbprintLookup()
    {
        using var cert = MakeCert(new[] { "u@x.y" }, clientEku: true);
        var coll = new X509Certificate2Collection { cert };
        string spaced = string.Join(" ", cert.Thumbprint.ToLowerInvariant().Chunk(2).Select(c => new string(c)));
        var found = CertificateSelector.FindByThumbprint(coll, spaced);
        Assert.NotNull(found);
        Assert.Null(CertificateSelector.FindByThumbprint(coll, new string('0', 40)));
    }

    private static void OaepTest()
    {
        using var good = MakeCert(Array.Empty<string>(), clientEku: false);
        Assert.True(CertificateSelector.TestRsaOaepSha256(good), "OAEP round-trip failed.");
        using var ec = MakeCert(Array.Empty<string>(), clientEku: false, rsa: false);
        Assert.False(CertificateSelector.TestRsaOaepSha256(ec), "EC cert passed RSA test.");
    }

    private static void RevocationClassificationAndEndpoints()
    {
        using var selfSigned = MakeCert(Array.Empty<string>(), clientEku: false);
        Assert.False(CertificateSelector.HasRevocationEndpoint(selfSigned), "Plain self-signed cert should have no CDP/AIA.");
        Assert.Equal(CertificateSelector.RevocationStatus.Unavailable, CertificateSelector.CheckRevocation(selfSigned));

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=cdp-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509Extension(new Oid(CertificateSelector.CrlDistributionPointsOid), new byte[] { 0x30, 0x00 }, critical: false));
        using var withCdp = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        Assert.True(CertificateSelector.HasRevocationEndpoint(withCdp), "CDP extension should be detected.");

        Assert.Equal(CertificateSelector.RevocationStatus.Good,
            CertificateSelector.ClassifyChainStatuses(Array.Empty<X509ChainStatusFlags>()));
        Assert.Equal(CertificateSelector.RevocationStatus.Unavailable,
            CertificateSelector.ClassifyChainStatuses(new[] { X509ChainStatusFlags.OfflineRevocation }));
        Assert.Equal(CertificateSelector.RevocationStatus.Unavailable,
            CertificateSelector.ClassifyChainStatuses(new[] { X509ChainStatusFlags.RevocationStatusUnknown }));
        Assert.Equal(CertificateSelector.RevocationStatus.Revoked,
            CertificateSelector.ClassifyChainStatuses(new[] { X509ChainStatusFlags.RevocationStatusUnknown, X509ChainStatusFlags.Revoked }));
    }

    private static void PrivateKeyProtectionInspection()
    {
        using var softwareCert = MakeCert(Array.Empty<string>(), clientEku: false);
        var info = CertificateSelector.InspectPrivateKeyProtection(softwareCert);
        Assert.False(info.IsHardwareBacked, "Ephemeral software cert must not be reported as hardware-backed.");
        Assert.True(info.IsExportable, "Ephemeral software cert should be detected as exportable.");
        Assert.True(info.IsSoftwareExportable, "Software exportable cert must flag IsSoftwareExportable.");

        Assert.False(CertificateSelector.ClassifyKeyProtection(isHardwareBacked: true, isExportable: false).IsSoftwareExportable,
            "Hardware-backed non-exportable key must not warn.");
        Assert.False(CertificateSelector.ClassifyKeyProtection(isHardwareBacked: true, isExportable: true).IsSoftwareExportable,
            "Hardware-backed key must not warn as software.");
        Assert.False(CertificateSelector.ClassifyKeyProtection(isHardwareBacked: false, isExportable: false).IsSoftwareExportable,
            "Non-exportable key must not flag IsSoftwareExportable.");
        Assert.True(CertificateSelector.ClassifyKeyProtection(isHardwareBacked: false, isExportable: true).IsSoftwareExportable,
            "Software exportable key must warn.");
    }
}
