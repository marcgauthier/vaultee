// Metadata-index seal/open: the encrypted index carries only vault
// identity, index version and bounded record references. Passwords,
// notes and record keys are forbidden here by the strict schema.
// Listing, searching, syncing and verifying open only this index;
// opening a password record is a separate leased operation.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Models;

namespace Vaultee.Core.Crypto;

public sealed class IndexOpenContext
{
    public string UserId { get; set; } = "";
    public string VaultId { get; set; } = "";
    public string EncryptionAlg { get; set; } = Pwv2Constants.EncryptionAlg;
    public string Compression { get; set; } = Pwv2Constants.Compression;
    public string WrapAlg { get; set; } = Pwv2Constants.WrapAlg;
}

public static class IndexCrypto
{
    private static readonly HashSet<string> IndexPlainFields = new(StringComparer.Ordinal)
    {
        "vaultId", "indexVersion", "records",
    };

    private static readonly HashSet<string> IndexEntryFields = new(StringComparer.Ordinal)
    {
        "recordId", "recordVersion", "name", "url", "username",
        "created", "passwordChanged", "modified",
    };

    // Seals the metadata index under its own fresh key/nonce. The index
    // key never derives or unwraps record keys.
    public static IndexComponent SealIndex(
        VaultIndex index,
        string userId,
        RSA wrapKey,
        string keyId,
        RSA? recoveryKey = null,
        string? recoveryKeyId = null)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentNullException.ThrowIfNull(wrapKey);
        RecordCrypto.RequireHexId(index.VaultId, 32, "vaultId");
        RecordCrypto.RequireHexId(keyId, 64, "keyId");
        if (index.IndexVersion == 0)
        {
            throw new VaultFormatException("Index version must be positive.");
        }
        if (index.Records.Count > Pwv2Limits.MaxRecords)
        {
            throw new VaultFormatException("Too many records.");
        }
        if ((recoveryKey is null) != (recoveryKeyId is null))
        {
            throw new ArgumentException("Recovery key and key ID must be provided together.");
        }
        if (recoveryKeyId is not null)
        {
            RecordCrypto.RequireHexId(recoveryKeyId, 64, "recoveryKeyId");
        }
        VaultSignatures.RequireRsaSize(wrapKey.KeySize);
        if (recoveryKey is not null)
        {
            VaultSignatures.RequireRsaSize(recoveryKey.KeySize);
        }

        byte[] plaintext = SerializeIndex(index);
        try
        {
            byte[] compressed = BoundedGzip.Compress(plaintext);
            try
            {
                using var aesKey = new SecretBuffer(Pwv2Constants.AesKeySize);
                RandomNumberGenerator.Fill(aesKey.Span);
                try
                {
                    byte[] nonce = RandomNumberGenerator.GetBytes(Pwv2Constants.NonceSize);
                    byte[] aad = VaultSignatures.IndexAad(
                        userId, StrictJson.DecodeHexBytes(index.VaultId),
                        index.IndexVersion,
                        Pwv2Constants.EncryptionAlg, Pwv2Constants.Compression,
                        Pwv2Constants.WrapAlg, keyId);
                    try
                    {
                        byte[] ciphertext = new byte[compressed.Length];
                        byte[] tag = new byte[Pwv2Constants.TagSize];
                        using (var gcm = new AesGcm(aesKey.Span, Pwv2Constants.TagSize))
                        {
                            gcm.Encrypt(nonce, compressed, ciphertext, tag, aad);
                        }
                        var component = new IndexComponent { IndexVersion = index.IndexVersion };
                        try
                        {
                            component.Sealed.KeyId = keyId;
                            component.Sealed.WrappedKey = wrapKey.Encrypt(aesKey.Span, RSAEncryptionPadding.OaepSHA256);
                            component.Sealed.Nonce = nonce;
                            nonce = Array.Empty<byte>();
                            component.Sealed.Tag = tag;
                            tag = Array.Empty<byte>();
                            component.Sealed.Ciphertext = ciphertext;
                            ciphertext = Array.Empty<byte>();
                            if (recoveryKey is not null && recoveryKeyId is not null)
                            {
                                component.Sealed.HasRecovery = true;
                                component.Sealed.RecoveryKeyId = recoveryKeyId;
                                component.Sealed.RecoveryKey = recoveryKey.Encrypt(aesKey.Span, RSAEncryptionPadding.OaepSHA256);
                            }
                            RecordCrypto.RequireWrappedSize(component.Sealed.WrappedKey, "wrappedKey");
                            if (component.Sealed.HasRecovery)
                            {
                                RecordCrypto.RequireWrappedSize(component.Sealed.RecoveryKey, "recoveryWrappedKey");
                            }
                            return component;
                        }
                        catch
                        {
                            component.Sealed.Clear();
                            throw;
                        }
                        finally
                        {
                            SecureClear.Bytes(ciphertext);
                            SecureClear.Bytes(tag);
                            SecureClear.Bytes(nonce);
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
            finally
            {
                SecureClear.Bytes(compressed);
            }
        }
        finally
        {
            SecureClear.Bytes(plaintext);
        }
    }

    // Opens only the metadata index. Needs no secret lease (metadata,
    // not passwords) but still counts as one index unwrap, never a
    // password unwrap.
    public static VaultIndex OpenIndex(
        IndexComponent component,
        IndexOpenContext context,
        Func<string, RSA?> openPrivateKey,
        bool allowRecovery)
    {
        ArgumentNullException.ThrowIfNull(component);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(openPrivateKey);

        SecretBuffer? aesKey = TryUnwrapWith(component.Sealed.KeyId, component.Sealed.WrappedKey, openPrivateKey);
        if (aesKey is null && allowRecovery && component.Sealed.HasRecovery)
        {
            aesKey = TryUnwrapWith(component.Sealed.RecoveryKeyId, component.Sealed.RecoveryKey, openPrivateKey);
        }
        if (aesKey is null)
        {
            throw new VaultKeyException("No available private key could unwrap the index key.");
        }
        try
        {
            if (aesKey.Length != Pwv2Constants.AesKeySize)
            {
                throw new VaultKeyException("Unwrapped index key has a bad length.");
            }
            byte[] aad = VaultSignatures.IndexAad(
                context.UserId, StrictJson.DecodeHexBytes(context.VaultId),
                component.IndexVersion,
                context.EncryptionAlg, context.Compression, context.WrapAlg,
                component.Sealed.KeyId);
            try
            {
                byte[] compressed = new byte[component.Sealed.Ciphertext.Length];
                try
                {
                    try
                    {
                        using (var gcm = new AesGcm(aesKey.Span, Pwv2Constants.TagSize))
                        {
                            gcm.Decrypt(component.Sealed.Nonce, component.Sealed.Ciphertext, component.Sealed.Tag, compressed, aad);
                        }
                    }
                    catch (CryptographicException ex)
                    {
                        throw new VaultAuthException("Index authentication failed: data corrupted or tampered.", ex);
                    }
                    byte[] plaintext = BoundedGzip.Decompress(compressed, Pwv2Limits.MaxIndexExpanded);
                    try
                    {
                        return ParseIndex(plaintext, context, component);
                    }
                    finally
                    {
                        SecureClear.Bytes(plaintext);
                    }
                }
                finally
                {
                    SecureClear.Bytes(compressed);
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

    // One-to-one agreement between the opened index and the signed
    // encrypted-record manifest: same membership, IDs and versions.
    public static void CheckIndexAgreement(VaultIndex index, Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(env);
        if (index.VaultId != env.VaultId)
        {
            throw new VaultFormatException("Index vault ID disagrees with the envelope.");
        }
        if (index.IndexVersion != env.Index.IndexVersion)
        {
            throw new VaultFormatException("Index version disagrees with the envelope.");
        }
        if (index.Records.Count != env.Records.Count)
        {
            throw new VaultFormatException("Index count disagrees with the envelope.");
        }
        var versions = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (var record in env.Records)
        {
            versions[record.RecordId] = record.RecordVersion;
        }
        foreach (var entry in index.Records)
        {
            if (!versions.TryGetValue(entry.RecordId, out ulong version) || version != entry.RecordVersion)
            {
                throw new VaultFormatException("Index entry disagrees with the envelope.");
            }
        }
    }

    private static SecretBuffer? TryUnwrapWith(string keyId, byte[] wrapped, Func<string, RSA?> openPrivateKey)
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
        catch (CryptographicException ex) when (ex is not SecretMemoryException)
        {
            return null;
        }
        finally
        {
            rsa?.Dispose();
        }
    }

    private static VaultIndex ParseIndex(byte[] plaintext, IndexOpenContext context, IndexComponent outer)
    {
        StrictValue root = StrictJson.ParseObject(plaintext, Pwv2Limits.MaxJsonDepth);
        StrictJson.EnsureKnown(root, IndexPlainFields, "index");
        foreach (string field in IndexPlainFields)
        {
            if (!root.TryGet(field, out _))
            {
                throw new VaultFormatException($"Index missing field {field}.");
            }
        }
        string vaultId = StrictJson.ReqLowerHex(root, "vaultId", 32);
        ulong indexVersion = StrictJson.ReqUint64(root, "indexVersion");
        StrictValue entries = StrictJson.ReqField(root, "records");
        if (entries.Kind != StrictKind.Array || entries.Array is null)
        {
            throw new VaultFormatException("Index records must be an array.");
        }
        if (entries.Array.Count > Pwv2Limits.MaxRecords)
        {
            throw new VaultFormatException("Too many records.");
        }
        var index = new VaultIndex { VaultId = vaultId, IndexVersion = indexVersion };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < entries.Array.Count; i++)
        {
            StrictValue entry = entries.Array[i];
            if (entry.Kind != StrictKind.Object)
            {
                throw new VaultFormatException($"Index entry {i} is not an object.");
            }
            StrictJson.EnsureKnown(entry, IndexEntryFields, $"index entry {i}");
            foreach (string field in IndexEntryFields)
            {
                if (!entry.TryGet(field, out _))
                {
                    throw new VaultFormatException($"Index entry {i} missing field {field}.");
                }
            }
            string recordId = StrictJson.ReqLowerHex(entry, "recordId", 32);
            if (!seen.Add(recordId))
            {
                throw new VaultFormatException("Duplicate index entry.");
            }
            var metadata = new RecordMetadata
            {
                RecordId = recordId,
                RecordVersion = StrictJson.ReqUint64(entry, "recordVersion"),
                Name = StrictJson.ReqString(entry, "name"),
                Url = StrictJson.ReqString(entry, "url"),
                Username = StrictJson.ReqString(entry, "username"),
                Created = RecordCrypto.ReqTimestamp(entry, "created"),
                PasswordChanged = RecordCrypto.ReqTimestamp(entry, "passwordChanged"),
                Modified = RecordCrypto.ReqTimestamp(entry, "modified"),
            };
            if (Encoding.UTF8.GetByteCount(metadata.Name) > Pwv2Limits.MaxNameField ||
                Encoding.UTF8.GetByteCount(metadata.Url) > Pwv2Limits.MaxNameField ||
                Encoding.UTF8.GetByteCount(metadata.Username) > Pwv2Limits.MaxNameField)
            {
                throw new VaultFormatException("Index field exceeds the size limit.");
            }
            index.Records.Add(metadata);
        }
        if (vaultId != context.VaultId)
        {
            throw new VaultFormatException("Index vault ID disagrees with the envelope.");
        }
        if (indexVersion != outer.IndexVersion)
        {
            throw new VaultFormatException("Index version disagrees with the envelope.");
        }
        return index;
    }

    internal static byte[] SerializeIndex(VaultIndex index)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("vaultId", index.VaultId);
            writer.WriteNumber("indexVersion", index.IndexVersion);
            writer.WriteStartArray("records");
            foreach (var entry in index.Records)
            {
                writer.WriteStartObject();
                writer.WriteString("recordId", entry.RecordId);
                writer.WriteNumber("recordVersion", entry.RecordVersion);
                writer.WriteString("name", entry.Name);
                writer.WriteString("url", entry.Url);
                writer.WriteString("username", entry.Username);
                writer.WriteString("created", RecordCrypto.ToRfc3339(entry.Created));
                writer.WriteString("passwordChanged", RecordCrypto.ToRfc3339(entry.PasswordChanged));
                writer.WriteString("modified", RecordCrypto.ToRfc3339(entry.Modified));
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        return stream.ToArray();
    }
}
