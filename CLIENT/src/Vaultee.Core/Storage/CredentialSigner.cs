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

    public static void Verify(CredentialFile file, IReadOnlyList<TrustedRecordSigner> signers)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(signers);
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
