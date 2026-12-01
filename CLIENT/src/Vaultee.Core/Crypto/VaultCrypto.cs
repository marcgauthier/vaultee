using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Models;

namespace Vaultee.Core.Crypto;

// Vault format or validation failure: malformed container, wrong user,
// unknown algorithm, bad field lengths.
public sealed class VaultFormatException : Exception
{
    public VaultFormatException(string message) : base(message) { }
}

// AES key unwrapping failure: neither the primary nor the recovery
// private key could unwrap the vault key.
public sealed class VaultKeyException : Exception
{
    public VaultKeyException(string message) : base(message) { }
}

// AES-GCM authentication failure: corrupted or tampered vault.
public sealed class VaultAuthException : Exception
{
    public VaultAuthException(string message, Exception inner) : base(message, inner) { }
}

// Record-PIN failure on a PIN-bound record: no supplied PIN opens
// it (wrong PIN, or corrupted/tampered data — the two are
// indistinguishable), or PIN entry was cancelled. Stays distinct
// from VaultAuthException, which remains reserved for legacy
// card-only records and post-open authentication.
public sealed class VaultPinException : Exception
{
    public VaultPinException(string message, bool cancelled) : base(message) { Cancelled = cancelled; }
    public bool Cancelled
    {
        get;
    }
}

// Raised when a record has reached its persistent per-record PIN failure
// limit and is temporarily locked out. Kept distinct from VaultPinException
// so callers do not catch it and re-prompt for a PIN during active lockout.
public sealed class VaultPinLockoutException : Exception
{
    public VaultPinLockoutException(string message, int failedAttempts, TimeSpan remainingLockout, DateTimeOffset lockedUntilUtc)
        : base(message)
    {
        FailedAttempts = failedAttempts;
        RemainingLockout = remainingLockout;
        LockedUntilUtc = lockedUntilUtc;
    }

    public int FailedAttempts { get; }
    public TimeSpan RemainingLockout { get; }
    public DateTimeOffset LockedUntilUtc { get; }
}

// Raised when an issuing CA's CRL/OCSP check confirms that a selected
// certificate has been revoked and cannot be used for new writes.
public sealed class VaultCertificateRevokedException : InvalidOperationException
{
    public VaultCertificateRevokedException(string message, IReadOnlyList<string> revokedRoles)
        : base(message)
    {
        RevokedRoles = revokedRoles;
    }

    public IReadOnlyList<string> RevokedRoles { get; }
}

// A vault-master-bound seal was opened without the enrolled master:
// the user must enter the recovery phrase first. Stays distinct from
// VaultPinException (wrong PIN) and VaultFormatException (bad seal).
public sealed class VaultMasterRequiredException : InvalidOperationException
{
    public VaultMasterRequiredException(string message) : base(message) { }
    public VaultMasterRequiredException(string message, Exception inner) : base(message, inner) { }
}

// AES-256-GCM vault encryption with RSA-OAEP-SHA256 key wrapping.
// Every encryption generates a fresh AES key and nonce; plaintext and
// key buffers are zeroized before return.
public static class VaultCrypto
{
    public const string Magic = "PWV1";
    public const int Version = 1;
    public const string WrapAlg = "RSA-OAEP-SHA256";
    public const int AesKeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int MinWrappedKey = 128;
    public const int MaxWrappedKey = 512;

    // Encrypts records into a vault container. wrapKey is the RSA public
    // key; an optional recovery public key receives a second wrapping of
    // the same AES key.
    public static byte[] EncryptVault(
        VaultData data,
        string userId,
        RSA wrapKey,
        string keyId,
        RSA? recoveryKey = null,
        string? recoveryKeyId = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentNullException.ThrowIfNull(wrapKey);
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        if ((recoveryKey is null) != (recoveryKeyId is null))
        {
            throw new ArgumentException("Recovery key and key ID must be provided together.");
        }

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(data, VaultJson.Options);
        try
        {
            byte[] aesKey = RandomNumberGenerator.GetBytes(AesKeySize);
            try
            {
                byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
                byte[] aad = BuildAad(userId, keyId);
                try
                {
                    byte[] ciphertext = new byte[plaintext.Length];
                    byte[] tag = new byte[TagSize];
                    using (var gcm = new AesGcm(aesKey, TagSize))
                    {
                        gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                    }

                    var container = new VaultContainer
                    {
                        Magic = Magic,
                        Version = Version,
                        UserId = userId,
                        KeyId = keyId,
                        WrapAlg = WrapAlg,
                        WrappedKey = Convert.ToBase64String(
                            wrapKey.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256)),
                        Nonce = Convert.ToBase64String(nonce),
                        Tag = Convert.ToBase64String(tag),
                        Ciphertext = Convert.ToBase64String(ciphertext),
                    };
                    if (recoveryKey is not null && recoveryKeyId is not null)
                    {
                        container.RecoveryKeyId = recoveryKeyId;
                        container.RecoveryWrappedKey = Convert.ToBase64String(
                            recoveryKey.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256));
                    }
                    SecureClear.Bytes(ciphertext);
                    SecureClear.Bytes(tag);
                    return JsonSerializer.SerializeToUtf8Bytes(container, VaultJson.Options);
                }
                finally
                {
                    SecureClear.Bytes(aad);
                }
            }
            finally
            {
                SecureClear.Bytes(aesKey);
            }
        }
        finally
        {
            SecureClear.Bytes(plaintext);
        }
    }

    // Decrypts a vault container. openPrivateKey resolves a certificate
    // thumbprint to an RSA private-key handle (disposed by this method);
    // it returns null when the certificate is unavailable. The recovery
    // key is tried when the primary unwrap fails.
    public static VaultData DecryptVault(
        byte[] containerJson,
        string userId,
        Func<string, RSA?> openPrivateKey)
    {
        ArgumentNullException.ThrowIfNull(containerJson);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentNullException.ThrowIfNull(openPrivateKey);

        VaultContainer? container;
        try
        {
            container = JsonSerializer.Deserialize<VaultContainer>(containerJson, VaultJson.Options);
        }
        catch (JsonException ex)
        {
            throw new VaultFormatException("Malformed vault container: " + ex.Message);
        }
        if (container is null)
        {
            throw new VaultFormatException("Malformed vault container.");
        }
        ValidateContainer(container, userId);

        byte[] wrapped = Convert.FromBase64String(container.WrappedKey);
        byte[] nonce = Convert.FromBase64String(container.Nonce);
        byte[] tag = Convert.FromBase64String(container.Tag);
        byte[] ciphertext = Convert.FromBase64String(container.Ciphertext);

        byte[]? aesKey = TryUnwrapWith(container.KeyId, wrapped, openPrivateKey);
        if (aesKey is null && container.RecoveryKeyId is not null && container.RecoveryWrappedKey is not null)
        {
            byte[] recoveryWrapped;
            try
            {
                recoveryWrapped = Convert.FromBase64String(container.RecoveryWrappedKey);
            }
            catch (FormatException ex)
            {
                throw new VaultFormatException("Bad recovery wrapped key: " + ex.Message);
            }
            aesKey = TryUnwrapWith(container.RecoveryKeyId, recoveryWrapped, openPrivateKey);
            SecureClear.Bytes(recoveryWrapped);
        }
        if (aesKey is null)
        {
            throw new VaultKeyException("No available private key could unwrap the vault key.");
        }

        try
        {
            byte[] aad = BuildAad(userId, container.KeyId);
            try
            {
                byte[] plaintext = new byte[ciphertext.Length];
                try
                {
                    using (var gcm = new AesGcm(aesKey, TagSize))
                    {
                        gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                    }
                    try
                    {
                        return JsonSerializer.Deserialize<VaultData>(plaintext, VaultJson.Options)
                            ?? throw new VaultFormatException("Vault holds no records.");
                    }
                    catch (JsonException ex)
                    {
                        throw new VaultFormatException("Vault records malformed: " + ex.Message);
                    }
                }
                catch (CryptographicException ex)
                {
                    throw new VaultAuthException("Vault authentication failed: data corrupted or tampered.", ex);
                }
                finally
                {
                    SecureClear.Bytes(plaintext);
                }
            }
            finally
            {
                SecureClear.Bytes(aad);
            }
        }
        finally
        {
            SecureClear.Bytes(aesKey);
        }
    }

    private static byte[]? TryUnwrapWith(string keyId, byte[] wrapped, Func<string, RSA?> openPrivateKey)
    {
        RSA? rsa = null;
        try
        {
            rsa = openPrivateKey(keyId);
            if (rsa is null)
            {
                return null;
            }
            return rsa.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            rsa?.Dispose();
        }
    }

    // Validates the container before any private-key use, so malformed
    // input never triggers a smart-card PIN prompt.
    private static void ValidateContainer(VaultContainer c, string userId)
    {
        if (c.Magic != Magic)
        {
            throw new VaultFormatException("Bad magic.");
        }
        if (c.Version != Version)
        {
            throw new VaultFormatException("Unsupported version.");
        }
        if (c.UserId != userId)
        {
            throw new VaultFormatException("Vault belongs to a different user.");
        }
        if (!IsThumbprint(c.KeyId))
        {
            throw new VaultFormatException("Bad key ID.");
        }
        if (c.WrapAlg != WrapAlg)
        {
            throw new VaultFormatException("Unknown key wrapping algorithm.");
        }
        byte[] wrapped = FromBase64(c.WrappedKey, "wrapped key");
        if (wrapped.Length < MinWrappedKey || wrapped.Length > MaxWrappedKey)
        {
            throw new VaultFormatException("Bad wrapped key length.");
        }
        if (FromBase64(c.Nonce, "nonce").Length != NonceSize)
        {
            throw new VaultFormatException("Bad nonce length.");
        }
        if (FromBase64(c.Tag, "tag").Length != TagSize)
        {
            throw new VaultFormatException("Bad tag length.");
        }
        if (FromBase64(c.Ciphertext, "ciphertext").Length == 0)
        {
            throw new VaultFormatException("Empty ciphertext.");
        }
        if ((c.RecoveryKeyId is null) != (c.RecoveryWrappedKey is null))
        {
            throw new VaultFormatException("Recovery key and key ID must appear together.");
        }
    }

    private static byte[] FromBase64(string value, string field)
    {
        try
        {
            return Convert.FromBase64String(value);
        }
        catch (FormatException ex)
        {
            throw new VaultFormatException($"Bad {field} encoding: " + ex.Message);
        }
    }

    private static bool IsThumbprint(string value)
    {
        if (value.Length != 40 && value.Length != 64)
        {
            return false;
        }
        foreach (char ch in value)
        {
            bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
            if (!hex)
            {
                return false;
            }
        }
        return true;
    }

    // AAD binds version, user and wrapping key to the ciphertext:
    // "PWV1" 0x00 "1" 0x00 userId 0x00 keyId (UTF-8).
    private static byte[] BuildAad(string userId, string keyId)
    {
        byte[] magic = Encoding.UTF8.GetBytes(Magic);
        byte[] version = Encoding.UTF8.GetBytes(Version.ToString());
        byte[] user = Encoding.UTF8.GetBytes(userId);
        byte[] key = Encoding.UTF8.GetBytes(keyId);
        byte[] aad = new byte[magic.Length + version.Length + user.Length + key.Length + 3];
        int pos = 0;
        foreach (byte[] part in new[] { magic, version, user, key })
        {
            Buffer.BlockCopy(part, 0, aad, pos, part.Length);
            pos += part.Length;
            if (pos < aad.Length)
            {
                aad[pos++] = 0;
            }
        }
        return aad;
    }
}
