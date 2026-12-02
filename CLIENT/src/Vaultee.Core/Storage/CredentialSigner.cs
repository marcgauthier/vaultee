// Record authorship: RSA-PSS-SHA256 over SHA-256 of the signable
// bytes (inner JSON with the signature nulled and the remote version
// zeroed), matching the VaultSignatures digest discipline. The card
// signs at seal time only; verification needs the enrolled public
// key, never the card. Digests are cleared after use.
using System.Security.Cryptography;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public sealed class RecordSignatureException : Exception
{
    public RecordSignatureException(string message)
        : base(message)
    {
    }
}

// One enrolled verify key: the key id plus the SPKI DER it must hash
// to. Built from the identity (current plus retired keys).
public sealed record TrustedRecordSigner(string KeyId, byte[] Spki);

// One enrolled PQ verify key: the key id plus the raw FIPS 204
// public key it must hash to. Built from the identity (current
// plus retired PQ keys).
public sealed record TrustedPqSigner(string KeyId, byte[] PublicKey);

public static class CredentialSigner
{
    public static void Sign(CredentialFile file, RSA privateKey)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(privateKey);
        RequireRsaSize(privateKey.KeySize);
        byte[] spki;
        try
        {
            spki = privateKey.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException ex)
        {
            throw new RecordSignatureException("Signing key unreadable: " + ex.Message);
        }
        string keyId = Convert.ToHexString(SHA256.HashData(spki)).ToLowerInvariant();
        byte[] signable = CredentialStore.SignableJson(file);
        byte[] digest = SHA256.HashData(signable);
        CryptographicOperations.ZeroMemory(signable);
        byte[] sig;
        try
        {
            sig = privateKey.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException ex)
        {
            throw new RecordSignatureException("Signing failed: " + ex.Message);
        }
        finally
        {
            SecureClear.Bytes(digest);
        }
        file.Signature = new CredentialSignature
        {
            KeyId = keyId,
            Algorithm = CredentialSignature.AlgorithmRsaPssSha256,
            Sig = Convert.ToBase64String(sig),
        };
    }

    public static void SignDual(CredentialFile file, RSA rsaKey, MLDsa? pqKey)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(rsaKey);
        if (pqKey is not null && !pqKey.Algorithm.Equals(MLDsaAlgorithm.MLDsa65))
        {
            throw new RecordSignatureException("Unsupported PQ signing key.");
        }
        Sign(file, rsaKey);
        if (pqKey is null)
        {
            file.PqSignature = null;
            return;
        }
        byte[] signable = CredentialStore.SignableJson(file);
        try
        {
            byte[] sig = PqSignatures.Sign(pqKey, signable, PqSignatures.RecordContext);
            file.PqSignature = new CredentialSignature
            {
                KeyId = PqSignatures.SigningKeyIdForMLDsa(pqKey),
                Algorithm = PqSignatures.AlgorithmMLDsa65,
                Sig = Convert.ToBase64String(sig),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signable);
        }
    }

    public static void Verify(
        CredentialFile file,
        IReadOnlyList<TrustedRecordSigner> signers,
        IReadOnlyList<TrustedPqSigner> pqSigners,
        bool requirePq)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(signers);
        ArgumentNullException.ThrowIfNull(pqSigners);
        VerifyRsa(file, signers);
        if (file.PqSignature is null)
        {
            if (requirePq)
            {
                throw new RecordSignatureException("Record carries no PQ signature.");
            }
            return;
        }
        CredentialSignature pq = file.PqSignature;
        if (!pq.Algorithm.Equals(PqSignatures.AlgorithmMLDsa65, StringComparison.Ordinal))
        {
            throw new RecordSignatureException("Unsupported PQ signature algorithm.");
        }
        TrustedPqSigner? trusted = null;
        foreach (TrustedPqSigner candidate in pqSigners)
        {
            if (candidate.KeyId.Equals(pq.KeyId, StringComparison.Ordinal))
            {
                trusted = candidate;
                break;
            }
        }
        if (trusted is null)
        {
            throw new RecordSignatureException("Unknown PQ signing key.");
        }
        if (!Convert.ToHexString(SHA256.HashData(trusted.PublicKey)).ToLowerInvariant()
            .Equals(trusted.KeyId, StringComparison.Ordinal))
        {
            throw new RecordSignatureException("Mismatched PQ key id.");
        }
        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(pq.Sig);
        }
        catch (FormatException)
        {
            throw new RecordSignatureException("Bad PQ signature encoding.");
        }
        if (raw.Length != PqSignatures.SignatureSizeInBytes)
        {
            throw new RecordSignatureException("Bad PQ signature length.");
        }
        MLDsa key;
        try
        {
            key = PqSignatures.ImportPublicKey(trusted.PublicKey);
        }
        catch (VaultVerifyException ex)
        {
            throw new RecordSignatureException(ex.Message);
        }
        using var _ = key;
        byte[] signable = CredentialStore.SignableJson(file);
        bool ok;
        try
        {
            ok = PqSignatures.Verify(key, signable, raw, PqSignatures.RecordContext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signable);
        }
        if (!ok)
        {
            throw new RecordSignatureException("PQ signature verification failed.");
        }
    }

    private static void VerifyRsa(CredentialFile file, IReadOnlyList<TrustedRecordSigner> signers)
    {
        CredentialSignature sig = file.Signature ?? throw new RecordSignatureException("Record carries no signature.");
        if (!sig.Algorithm.Equals(CredentialSignature.AlgorithmRsaPssSha256, StringComparison.Ordinal))
        {
            throw new RecordSignatureException("Unsupported signature algorithm.");
        }
        TrustedRecordSigner? trusted = null;
        foreach (TrustedRecordSigner candidate in signers)
        {
            if (candidate.KeyId.Equals(sig.KeyId, StringComparison.Ordinal))
            {
                trusted = candidate;
                break;
            }
        }
        if (trusted is null)
        {
            throw new RecordSignatureException("Unknown signing key.");
        }
        if (!Convert.ToHexString(SHA256.HashData(trusted.Spki)).ToLowerInvariant()
            .Equals(trusted.KeyId, StringComparison.Ordinal))
        {
            throw new RecordSignatureException("Mismatched trusted key id.");
        }
        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(sig.Sig);
        }
        catch (FormatException)
        {
            throw new RecordSignatureException("Bad signature encoding.");
        }
        using RSA rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(trusted.Spki, out _);
        }
        catch (CryptographicException)
        {
            throw new RecordSignatureException("Bad trusted key material.");
        }
        RequireRsaSize(rsa.KeySize);
        if (raw.Length != rsa.KeySize / 8)
        {
            throw new RecordSignatureException("Bad signature length.");
        }
        byte[] signable = CredentialStore.SignableJson(file);
        byte[] digest = SHA256.HashData(signable);
        CryptographicOperations.ZeroMemory(signable);
        bool ok;
        try
        {
            ok = rsa.VerifyHash(digest, raw, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException)
        {
            ok = false;
        }
        finally
        {
            SecureClear.Bytes(digest);
        }
        if (!ok)
        {
            throw new RecordSignatureException("Signature verification failed.");
        }
    }

    private static void RequireRsaSize(int bits)
    {
        if (bits < 2048 || bits > 4096)
        {
            throw new RecordSignatureException("Signing RSA key must be 2048-4096 bits.");
        }
    }
}
