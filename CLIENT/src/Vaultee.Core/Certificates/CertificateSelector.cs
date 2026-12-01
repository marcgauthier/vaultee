using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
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
    public const string CrlDistributionPointsOid = "2.5.29.31";
    public const string AuthorityInfoAccessOid = "1.3.6.1.5.5.7.1.1";

    public static X509Certificate2 LoadPublicCertificate(byte[] encoded)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadCertificate(encoded);
#else
        // The .NET 8 constructor also accepts keys and containers. Check the
        // format before calling it so import can only load a public certificate.
        if (X509Certificate2.GetCertContentType(encoded) != X509ContentType.Cert)
            throw new CryptographicException("Select a public X.509 certificate.");
        return new X509Certificate2(encoded);
#endif
    }

    public enum RevocationStatus
    {
        Good,
        Revoked,
        Unavailable
    }

    public sealed record PrivateKeyProtectionInfo(bool IsHardwareBacked, bool IsExportable)
    {
        public bool IsSoftwareExportable => !IsHardwareBacked && IsExportable;
    }

    private const uint NCryptImplHardwareFlag = 0x00000001u;
    private const uint NCryptImplRemovableFlag = 0x00000008u;

    // A failed inspection and an unfamiliar provider both require monitoring.
    public static bool IsVerifiedNonCardKey(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!OperatingSystem.IsWindows())
            return false;
        try
        {
            using RSA? rsa = certificate.GetRSAPrivateKey();
            if (rsa is RSACng cng)
            {
                using CngKey key = cng.Key;
                string? provider = key.Provider?.Provider;
                if (provider is not ("Microsoft Software Key Storage Provider" or "Microsoft Platform Crypto Provider"))
                    return false;
                if (key.IsEphemeral)
                    return provider == "Microsoft Software Key Storage Provider";
                using SafeNCryptProviderHandle handle = key.ProviderHandle;
                return !handle.IsInvalid &&
                    NCryptGetProperty(handle, "Impl Type", out uint flags, sizeof(uint), out _, 0) == 0 &&
                    (flags & NCryptImplRemovableFlag) == 0 &&
                    (provider == "Microsoft Platform Crypto Provider" || (flags & NCryptImplHardwareFlag) == 0);
            }
            if (rsa is RSACryptoServiceProvider csp)
            {
                var info = csp.CspKeyContainerInfo;
                return !info.HardwareDevice && !info.Removable && info.ProviderName is
                    ("Microsoft Enhanced RSA and AES Cryptographic Provider" or
                     "Microsoft Enhanced Cryptographic Provider v1.0" or
                     "Microsoft Strong Cryptographic Provider" or
                     "Microsoft Base Cryptographic Provider v1.0");
            }
            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    // Inspects whether a certificate's private key is hardware-backed (PKI smart
    // card / TPM) and/or exportable through Windows CNG or legacy CryptoAPI CSP.
    public static PrivateKeyProtectionInfo InspectPrivateKeyProtection(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        if (!cert.HasPrivateKey)
            return new PrivateKeyProtectionInfo(IsHardwareBacked: false, IsExportable: false);

        try
        {
            using RSA? priv = cert.GetRSAPrivateKey();
            if (priv is null)
                return new PrivateKeyProtectionInfo(IsHardwareBacked: false, IsExportable: false);

            if (OperatingSystem.IsWindows())
            {
                if (priv is RSACng cng)
                {
                    CngKey key = cng.Key;
                    bool isHardware = IsCngHardwareProvider(key);
                    bool isExportable = IsCngExportable(key, isHardware);
                    return new PrivateKeyProtectionInfo(isHardware, isExportable);
                }
                if (priv is RSACryptoServiceProvider csp)
                {
                    var info = csp.CspKeyContainerInfo;
                    bool isHardware = info.HardwareDevice || info.Removable;
                    bool isExportable = info.Exportable;
                    return new PrivateKeyProtectionInfo(isHardware, isExportable);
                }
            }

            // Generic managed/ephemeral RSA key is software-based and exportable.
            return new PrivateKeyProtectionInfo(IsHardwareBacked: false, IsExportable: true);
        }
        catch (CryptographicException)
        {
            return new PrivateKeyProtectionInfo(IsHardwareBacked: false, IsExportable: false);
        }
    }

    internal static PrivateKeyProtectionInfo ClassifyKeyProtection(bool isHardwareBacked, bool isExportable) =>
        new(isHardwareBacked, isExportable);

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool IsCngHardwareProvider(CngKey key)
    {
        try
        {
            if (key.IsEphemeral)
                return false;
            using SafeNCryptProviderHandle providerHandle = key.ProviderHandle;
            if (!providerHandle.IsInvalid &&
                NCryptGetProperty(providerHandle, "Impl Type", out uint implType, sizeof(uint), out int _, 0) == 0)
            {
                return (implType & (NCryptImplHardwareFlag | NCryptImplRemovableFlag)) != 0;
            }
        }
        catch
        {
        }

        string? providerName = key.Provider?.Provider;
        if (string.IsNullOrEmpty(providerName))
            return false;
        return providerName.Contains("Smart Card", StringComparison.OrdinalIgnoreCase)
            || providerName.Contains("Platform Crypto", StringComparison.OrdinalIgnoreCase)
            || providerName.Contains("Hardware", StringComparison.OrdinalIgnoreCase)
            || providerName.Contains("TPM", StringComparison.OrdinalIgnoreCase);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool IsCngExportable(CngKey key, bool isHardware)
    {
        try
        {
            CngExportPolicies policy = key.ExportPolicy;
            const CngExportPolicies ExportFlags =
                CngExportPolicies.AllowExport
                | CngExportPolicies.AllowPlaintextExport
                | CngExportPolicies.AllowArchiving
                | CngExportPolicies.AllowPlaintextArchiving;
            return (policy & ExportFlags) != 0;
        }
        catch (CryptographicException)
        {
            // Smart-card and TPM providers commonly forbid querying export policy;
            // hardware providers are treated as non-exportable.
            return !isHardware && key.IsEphemeral;
        }
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptGetProperty(
        SafeNCryptProviderHandle hObject,
        string pszProperty,
        out uint pbOutput,
        int cbOutput,
        out int pcbResult,
        int dwFlags);

    public static bool HasRevocationEndpoint(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        foreach (var ext in cert.Extensions)
        {
            string? oid = ext.Oid?.Value;
            if (oid == CrlDistributionPointsOid || oid == AuthorityInfoAccessOid)
                return true;
        }
        return false;
    }

    // Contacts the issuing CA's CRL/OCSP URL embedded in the certificate via
    // Windows X509Chain. Returns Revoked only when the CA explicitly reports
    // revocation; returns Unavailable when no revocation URL exists or when
    // offline/unreachable so offline local reading and operation continue.
    public static RevocationStatus CheckRevocation(X509Certificate2 cert, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(cert);
        if (!HasRevocationEndpoint(cert))
            return RevocationStatus.Unavailable;

        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.UrlRetrievalTimeout = timeout ?? TimeSpan.FromSeconds(5);
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.Build(cert);
            return ClassifyChainStatuses(EnumerateAllChainStatuses(chain));
        }
        catch (CryptographicException)
        {
            return RevocationStatus.Unavailable;
        }
    }

    internal static RevocationStatus ClassifyChainStatuses(IEnumerable<X509ChainStatusFlags> statuses)
    {
        bool unavailable = false;
        foreach (var status in statuses)
        {
            if ((status & X509ChainStatusFlags.Revoked) != 0)
                return RevocationStatus.Revoked;
            if ((status & (X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation)) != 0)
                unavailable = true;
        }
        return unavailable ? RevocationStatus.Unavailable : RevocationStatus.Good;
    }

    private static IEnumerable<X509ChainStatusFlags> EnumerateAllChainStatuses(X509Chain chain)
    {
        foreach (var s in chain.ChainStatus)
            yield return s.Status;
        foreach (var element in chain.ChainElements)
        {
            foreach (var s in element.ChainElementStatus)
                yield return s.Status;
        }
    }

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
            if (rsa is null || !VaultSignatures.IsSupportedRsaSize(rsa.KeySize))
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
