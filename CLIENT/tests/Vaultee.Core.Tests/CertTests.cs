using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;

namespace Vaultee.Core.Tests;

public static class CertTests
{
    public static void Register()
    {
        TestRunner.Add("certs/auth-candidate", AuthCandidate);
        TestRunner.Add("certs/auth-rejects", AuthRejects);
        TestRunner.Add("certs/encryption-candidate", EncryptionCandidate);
        TestRunner.Add("certs/encryption-rejects", EncryptionRejects);
        TestRunner.Add("certs/san-emails", SanEmails);
        TestRunner.Add("certs/thumbprint-lookup", ThumbprintLookup);
        TestRunner.Add("certs/oaep-test", OaepTest);
    }

    private static X509Certificate2 MakeCert(
        string[] emails,
        bool clientEku,
        X509KeyUsageFlags? keyUsage = null,
        bool rsa = true)
    {
        using var rsaKey = rsa ? RSA.Create(2048) : null;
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
}
