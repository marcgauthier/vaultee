using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Certificates;

// Discovery and capability checks for the Entrust smart-card certificates.
// Private keys are used through the platform provider only (the Windows
// CSP/CNG prompts for the smart-card PIN); they are never exported.
public static class CertificateSelector
{
    public const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    public const string AnyEkuOid = "2.5.29.37.0";
    public const string SanOid = "2.5.29.17";

    // Opens a certificate store for reading. The caller disposes it.
    public static X509Store OpenStore(StoreName name, StoreLocation location)
    {
        var store = new X509Store(name, location);
        store.Open(OpenFlags.ReadOnly);
        return store;
    }

    // mTLS candidates: private key, currently valid, ClientAuth EKU and
    // exactly one SAN email (the server rejects anything else).
    public static List<X509Certificate2> AuthCandidates(X509Certificate2Collection certs)
    {
        return certs.Where(IsAuthCandidate).ToList();
    }

    // Encryption candidates: RSA key pair, currently valid, supporting
    // RSA key encipherment.
    public static List<X509Certificate2> EncryptionCandidates(X509Certificate2Collection certs)
    {
        return certs.Where(IsEncryptionCandidate).ToList();
    }

    public static bool IsAuthCandidate(X509Certificate2 cert)
    {
        if (!cert.HasPrivateKey || !IsCurrent(cert))
        {
            return false;
        }
        bool ekuOk = false;
        foreach (var ext in cert.Extensions.OfType<X509EnhancedKeyUsageExtension>())
        {
            foreach (var oid in ext.EnhancedKeyUsages)
            {
                if (oid.Value == ClientAuthOid || oid.Value == AnyEkuOid)
                {
                    ekuOk = true;
                }
            }
        }
        if (!ekuOk)
        {
            return false;
        }
        return GetSanEmails(cert).Count == 1;
    }

    public static bool IsEncryptionCandidate(X509Certificate2 cert)
    {
        if (!cert.HasPrivateKey || !IsCurrent(cert))
        {
            return false;
        }
        using (RSA? rsa = cert.GetRSAPublicKey())
        {
            if (rsa is null)
            {
                return false;
            }
        }
        foreach (var ext in cert.Extensions.OfType<X509KeyUsageExtension>())
        {
            if ((ext.KeyUsages & X509KeyUsageFlags.KeyEncipherment) == 0)
            {
                return false;
            }
        }
        return true;
    }

    public static bool IsCurrent(X509Certificate2 cert)
    {
        DateTime now = DateTime.UtcNow;
        return now >= cert.NotBefore.ToUniversalTime() && now <= cert.NotAfter.ToUniversalTime();
    }

    // Finds a certificate by thumbprint (case/space insensitive).
    public static X509Certificate2? FindByThumbprint(X509Certificate2Collection certs, string thumbprint)
    {
        string want = NormalizeThumbprint(thumbprint);
        return certs.FirstOrDefault(c => NormalizeThumbprint(c.Thumbprint) == want);
    }

    public static string NormalizeThumbprint(string thumbprint)
    {
        return thumbprint.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();
    }

    // PWV2 wrapping key ID: lowercase SHA-256 of the certificate DER.
    public static string KeyIdForCertificate(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        return Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();
    }

    // PWV2 signing key ID: lowercase SHA-256 of the public-key DER
    // SubjectPublicKeyInfo. Matches the server's SigningKeyID.
    public static string SigningKeyIdForRsa(RSA rsa)
    {
        ArgumentNullException.ThrowIfNull(rsa);
        return Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
    }

    public static string SigningKeyIdForCertificate(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        using RSA? rsa = cert.GetRSAPublicKey()
            ?? throw new InvalidOperationException("Certificate has no RSA public key.");
        return SigningKeyIdForRsa(rsa);
    }

    // Signing candidates: RSA key pair in the 2048-4096-bit range,
    // currently valid, with DigitalSignature key usage when the
    // extension is present. Independent from wrapping selection:
    // encryption-only capability never authorizes signing.
    public static List<X509Certificate2> SigningCandidates(X509Certificate2Collection certs)
    {
        return certs.Where(IsSigningCandidate).ToList();
    }

    public static bool IsSigningCandidate(X509Certificate2 cert)
    {
        if (!cert.HasPrivateKey || !IsCurrent(cert))
        {
            return false;
        }
        using (RSA? rsa = cert.GetRSAPublicKey())
        {
            if (rsa is null || rsa.KeySize < 2048 || rsa.KeySize > 4096)
            {
                return false;
            }
        }
        foreach (var ext in cert.Extensions.OfType<X509KeyUsageExtension>())
        {
            if ((ext.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                return false;
            }
        }
        return true;
    }

    // RSA-PSS-SHA256 sign/verify round-trip on the actual provider,
    // including on-card signing. On a real smart card this triggers the
    // Windows PIN prompt; the PIN is never seen by this code. Software
    // tests cannot prove card support; deployed cards need this check.
    public static bool TestRsaPssSha256(X509Certificate2 cert)
    {
        try
        {
            using RSA? pub = cert.GetRSAPublicKey();
            using RSA? priv = cert.GetRSAPrivateKey();
            if (pub is null || priv is null || pub.KeySize < 2048 || pub.KeySize > 4096)
            {
                return false;
            }
            byte[] digest = SHA256.HashData(RandomNumberGenerator.GetBytes(32));
            try
            {
                byte[] signature = priv.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                try
                {
                    return pub.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                }
                finally
                {
                    SecureClear.Bytes(signature);
                }
            }
            finally
            {
                SecureClear.Bytes(digest);
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static string DisplayName(X509Certificate2 cert)
    {
        string email = GetSanEmails(cert).FirstOrDefault() ?? cert.Subject;
        return $"{email} — expires {cert.NotAfter.ToLocalTime():yyyy-MM-dd} ({cert.Thumbprint})";
    }

    // All rfc822 SAN emails, parsed so ambiguity is detectable.
    public static List<string> GetSanEmails(X509Certificate2 cert)
    {
        var emails = new List<string>();
        foreach (var ext in cert.Extensions)
        {
            if (ext.Oid?.Value != SanOid)
            {
                continue;
            }
            try
            {
                AsnDecoder.ReadSequence(ext.RawData, AsnEncodingRules.DER, out int offset, out int length, out _);
                var reader = new AsnReader(ext.RawData.AsMemory(offset, length), AsnEncodingRules.DER);
                while (reader.HasData)
                {
                    Asn1Tag tag = reader.PeekTag();
                    if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 1)
                    {
                        emails.Add(reader.ReadCharacterString(
                            UniversalTagNumber.IA5String,
                            new Asn1Tag(TagClass.ContextSpecific, 1)));
                    }
                    else
                    {
                        reader.ReadEncodedValue();
                    }
                }
            }
            catch (AsnContentException)
            {
                // Unparseable SAN: no usable email.
            }
        }
        return emails;
    }

    // Wrap/unwrap round-trip proving RSA-OAEP-SHA256 support, including
    // on-card decryption. On a real smart card this triggers the Windows
    // PIN prompt; the PIN is never seen by this code.
    public static bool TestRsaOaepSha256(X509Certificate2 cert)
    {
        try
        {
            using RSA? pub = cert.GetRSAPublicKey();
            using RSA? priv = cert.GetRSAPrivateKey();
            if (pub is null || priv is null)
            {
                return false;
            }
            byte[] plain = RandomNumberGenerator.GetBytes(32);
            try
            {
                byte[] wrapped = pub.Encrypt(plain, RSAEncryptionPadding.OaepSHA256);
                try
                {
                    byte[] unwrapped = priv.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
                    try
                    {
                        return CryptographicOperations.FixedTimeEquals(plain, unwrapped);
                    }
                    finally
                    {
                        SecureClear.Bytes(unwrapped);
                    }
                }
                finally
                {
                    SecureClear.Bytes(wrapped);
                }
            }
            finally
            {
                SecureClear.Bytes(plain);
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
