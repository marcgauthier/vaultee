// Selected-record seal/open: exactly one password record per call.
// Seal serializes only that record as bounded UTF-8 JSON, gzips it,
// encrypts with a fresh independent AES key/nonce under the
// record-specific AAD, and OAEP-wraps that key to the selected
// certificate (plus optional recovery). Open reverses one component
// under the caller's secret-operation lease and checks inner/outer
// identity plus metadata agreement with the verified index.
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Models;

namespace Vaultee.Core.Crypto;

public sealed class RecordOpenContext
{
    public string UserId { get; set; } = "";
    public string VaultId { get; set; } = "";
    public string EncryptionAlg { get; set; } = Pwv2Constants.EncryptionAlg;
    public string Compression { get; set; } = Pwv2Constants.Compression;
    public string WrapAlg { get; set; } = Pwv2Constants.WrapAlg;
    public RecordMetadata? ExpectedMetadata
    {
        get; set;
    }
}

public static class RecordCrypto
{
    private static readonly HashSet<string> RecordPlainFields = new(StringComparer.Ordinal)
    {
        "vaultId", "recordId", "recordVersion", "name", "url",
        "username", "password", "notes", "created", "passwordChanged", "modified",
    };

    // Seals one record input into an encrypted component. changedVersion
    // must already be the reserved next version (1 for new, base + 1 for
    // changed); this method never assigns versions. A non-empty input
    // PIN binds the seal: the wrapped card key stays random per seal
    // while the GCM key derives from card key + PIN; empty means a
    // legacy card-only seal.
    public static RecordComponent SealRecord(
        SecretInput input,
        string userId,
        string vaultId,
        RSA wrapKey,
        string keyId,
        RSA? recoveryKey = null,
        string? recoveryKeyId = null,
        SecretBuffer? vaultMaster = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentNullException.ThrowIfNull(wrapKey);
        RequireHexId(vaultId, 32, "vaultId");
        RequireHexId(input.RecordId, 32, "recordId");
        RequireHexId(keyId, 64, "keyId");
        if (input.RecordVersion == 0)
        {
            throw new VaultFormatException("Record version must be positive.");
        }
        if ((recoveryKey is null) != (recoveryKeyId is null))
        {
            throw new ArgumentException("Recovery key and key ID must be provided together.");
        }
        if (recoveryKeyId is not null)
        {
            RequireHexId(recoveryKeyId, 64, "recoveryKeyId");
        }
        VaultSignatures.RequireRsaSize(wrapKey.KeySize);
        if (recoveryKey is not null)
        {
            VaultSignatures.RequireRsaSize(recoveryKey.KeySize);
        }
        SecretActionContext.Check();
        CheckFieldSizes(input.Name, input.Url, input.Username, input.PasswordUtf8, input.NotesUtf8);
        if (input.PinUtf8.Length > 0)
        {
            RecordPin.ValidatePin(input.PinUtf8.Span);
        }

        SecretBuffer plaintext = SerializeRecord(input, vaultId);
        try
        {
            SecretBuffer compressed = SecretGzip.Compress(plaintext);
            try
            {
                using var aesKey = new SecretBuffer(Pwv2Constants.AesKeySize);
                RandomNumberGenerator.Fill(aesKey.Span);
                // PIN-bound seal: GCM runs under the derived key while
                // the random card key is what gets wrapped. Disposed
                // (zeroized) with the seal scope. Enrolled seals mix
                // the vault master; the KDF id travels on the
                // component so open dispatches correctly.
                string pinKdf = input.PinUtf8.Length == 0 ? ""
                    : vaultMaster is null ? RecordPin.KdfPbkdf2Sha256V1 : RecordPin.KdfVaultPbkdf2V1;
                using SecretBuffer? pinKey = input.PinUtf8.Length > 0
                    ? RecordPin.DeriveDataKey(aesKey, input.PinUtf8.Span, pinKdf, vaultMaster)
                    : null;
                try
                {
                    ReadOnlySpan<byte> dataKey = pinKey is null ? aesKey.Span : pinKey.Span;
                    byte[] nonce = RandomNumberGenerator.GetBytes(Pwv2Constants.NonceSize);
                    byte[] aad = VaultSignatures.RecordAad(
                        userId, StrictJson.DecodeHexBytes(vaultId),
                        input.RecordId, input.RecordVersion,
                        Pwv2Constants.EncryptionAlg, Pwv2Constants.Compression,
                        Pwv2Constants.WrapAlg, keyId);
                    try
                    {
                        byte[] ciphertext = new byte[compressed.Length];
                        byte[] tag = new byte[Pwv2Constants.TagSize];
                        using (var gcm = new AesGcm(dataKey, Pwv2Constants.TagSize))
                        {
                            gcm.Encrypt(nonce, compressed.Span, ciphertext, tag, aad);
                        }
                        var component = new RecordComponent
                        {
                            RecordId = input.RecordId,
                            RecordVersion = input.RecordVersion,
                        };
                        try
                        {
                            component.Sealed.KeyId = keyId;
                            component.Sealed.PinKdf = pinKdf;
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
                            RequireWrappedSize(component.Sealed.WrappedKey, "wrappedKey");
                            if (component.Sealed.HasRecovery)
                            {
                                RequireWrappedSize(component.Sealed.RecoveryKey, "recoveryWrappedKey");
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

    // Opens one selected encrypted record. lease proves the caller holds
    // the exclusive secret-operation lease; allowRecovery gates the
    // second wrapping. The verified index entry for this record must be
    // supplied so duplicated metadata is checked. pinCandidates carries
    // the cached PINs for a PIN-bound seal (tried in order, caller keeps
    // ownership); null alone means a legacy card-only seal, while an
    // empty list means a PIN-bound seal with zero candidates and throws
    // VaultPinException. A total PIN miss throws VaultPinException; the
    // winning PIN is returned on the record for re-seal without
    // re-prompting. An unknown PIN KDF id on the seal throws
    // VaultFormatException before any trial; a vault-bound seal
    // without its master throws VaultMasterRequiredException. The
    // rotation fallback is tried only after the primary misses.
    public static SecretRecord OpenRecord(
        RecordComponent component,
        RecordOpenContext context,
        Func<string, RSA?> openPrivateKey,
        bool allowRecovery,
        SecretOperationLease.Lease lease,
        IReadOnlyList<SecretBuffer>? pinCandidates = null,
        SecretBuffer? vaultMaster = null,
        SecretBuffer? fallbackVaultMaster = null)
    {
        ArgumentNullException.ThrowIfNull(component);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(openPrivateKey);
        ArgumentNullException.ThrowIfNull(lease);
        if (context.ExpectedMetadata is null)
        {
            throw new VaultFormatException("Open requires the verified index entry.");
        }
        if (context.ExpectedMetadata.RecordId != component.RecordId ||
            context.ExpectedMetadata.RecordVersion != component.RecordVersion)
        {
            throw new VaultFormatException("Index entry does not match the selected record.");
        }

        SecretActionContext.Check();
        SecretBuffer? aesKey = TryUnwrapWith(component.Sealed.KeyId, component.Sealed.WrappedKey, openPrivateKey);
        if (aesKey is null && allowRecovery && component.Sealed.HasRecovery)
        {
            aesKey = TryUnwrapWith(component.Sealed.RecoveryKeyId, component.Sealed.RecoveryKey, openPrivateKey);
        }
        if (aesKey is null)
        {
            throw new VaultKeyException("No available private key could unwrap the record key.");
        }
        try
        {
            return OpenRecordWithCardKey(component, context, lease, pinCandidates, vaultMaster, fallbackVaultMaster, aesKey);
        }
        finally
        {
            SecureClear.Bytes(aesKey);
        }
    }

    // Opens with an already-unwrapped card key. Portable import
    // supplies keys from the archive's authenticated export wraps
    // instead of an RSA unwrap; the caller retains ownership of
    // cardKey and must clear it. PIN, master, metadata, and
    // authentication behavior are identical to OpenRecord.
    public static SecretRecord OpenRecordWithCardKey(
        RecordComponent component,
        RecordOpenContext context,
        SecretOperationLease.Lease lease,
        IReadOnlyList<SecretBuffer>? pinCandidates,
        SecretBuffer? vaultMaster,
        SecretBuffer? fallbackVaultMaster,
        SecretBuffer cardKey)
    {
        ArgumentNullException.ThrowIfNull(component);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(cardKey);
        if (context.ExpectedMetadata is null)
        {
            throw new VaultFormatException("Open requires the verified index entry.");
        }
        if (context.ExpectedMetadata.RecordId != component.RecordId ||
            context.ExpectedMetadata.RecordVersion != component.RecordVersion)
        {
            throw new VaultFormatException("Index entry does not match the selected record.");
        }
        SecretActionContext.Check();
        if (cardKey.Length != Pwv2Constants.AesKeySize)
        {
            throw new VaultKeyException("Unwrapped record key has a bad length.");
        }
        byte[] aad = VaultSignatures.RecordAad(
            context.UserId, StrictJson.DecodeHexBytes(context.VaultId),
            component.RecordId, component.RecordVersion,
            context.EncryptionAlg, context.Compression, context.WrapAlg,
            component.Sealed.KeyId);
        try
        {
            SecretBuffer compressed = new(component.Sealed.Ciphertext.Length);
            try
            {
                SecretBuffer? pinUsed = null;
                try
                {
                    if (pinCandidates is null)
                    {
                        try
                        {
                            using (var gcm = new AesGcm(cardKey.Span, Pwv2Constants.TagSize))
                            {
                                gcm.Decrypt(component.Sealed.Nonce, component.Sealed.Ciphertext, component.Sealed.Tag, compressed.Span, aad);
                            }
                        }
                        catch (CryptographicException ex)
                        {
                            throw new VaultAuthException("Record authentication failed: data corrupted or tampered.", ex);
                        }
                    }
                    else
                    {
                        TryOpenWithPins(component.Sealed, compressed, aad, cardKey, pinCandidates, component.Sealed.PinKdf, vaultMaster, fallbackVaultMaster, out pinUsed);
                    }
                    SecretBuffer plaintext = SecretGzip.Decompress(compressed, Pwv2Limits.MaxRecordExpanded);
                    try
                    {
                        SecretRecord parsed = ParseRecord(plaintext, context, component);
                        if (pinUsed is not null)
                        {
                            parsed.PinUtf8 = pinUsed;
                            pinUsed = null;
                        }
                        return parsed;
                    }
                    finally
                    {
                        SecureClear.Bytes(plaintext);
                    }
                }
                finally
                {
                    pinUsed?.Dispose();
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

    // Tries every supplied PIN in order against one already-unwrapped
    // card key: exactly one card unwrap, then one KDF + GCM attempt per
    // PIN under the seal's KDF id. The first PIN whose derived key
    // verifies wins and is cloned to pinUsed; a total miss throws
    // VaultPinException. Wrong PIN and tampered data are
    // indistinguishable here — both fail the tag — so the message
    // names both. On a vault-bound seal a total miss under the primary
    // master retries once with the rotation fallback: mid-rotation
    // records may need either master, while a genuinely wrong PIN
    // fails under both and stays a PIN failure. A missing primary
    // still throws master-required without consulting the fallback.
    private static void TryOpenWithPins(
        SealedComponent sealed_,
        SecretBuffer compressed,
        byte[] aad,
        SecretBuffer cardKey,
        IReadOnlyList<SecretBuffer> pinCandidates,
        string pinKdf,
        SecretBuffer? vaultMaster,
        SecretBuffer? fallbackVaultMaster,
        out SecretBuffer? pinUsed)
    {
        RecordPin.RequireKnownKdf(pinKdf);
        if (TryEachPin(sealed_, compressed, aad, cardKey, pinCandidates, pinKdf, vaultMaster, out pinUsed))
        {
            return;
        }
        if (pinKdf.Equals(RecordPin.KdfVaultPbkdf2V1, StringComparison.Ordinal) &&
            fallbackVaultMaster is not null &&
            TryEachPin(sealed_, compressed, aad, cardKey, pinCandidates, pinKdf, fallbackVaultMaster, out pinUsed))
        {
            return;
        }
        pinUsed = null;
        throw new VaultPinException(
            "No supplied record PIN opens this record: wrong PIN, or data corrupted or tampered.",
            cancelled: false);
    }

    // One PIN sweep under one master. GCM tag failures move to the
    // next candidate; master-required and format errors propagate.
    private static bool TryEachPin(
        SealedComponent sealed_,
        SecretBuffer compressed,
        byte[] aad,
        SecretBuffer cardKey,
        IReadOnlyList<SecretBuffer> pinCandidates,
        string pinKdf,
        SecretBuffer? vaultMaster,
        out SecretBuffer? pinUsed)
    {
        foreach (SecretBuffer candidate in pinCandidates)
        {
            RecordPin.ValidatePin(candidate.Span);
            using SecretBuffer trial = RecordPin.DeriveDataKey(cardKey, candidate.Span, pinKdf, vaultMaster);
            try
            {
                using (var gcm = new AesGcm(trial.Span, Pwv2Constants.TagSize))
                {
                    gcm.Decrypt(sealed_.Nonce, sealed_.Ciphertext, sealed_.Tag, compressed.Span, aad);
                }
            }
            catch (CryptographicException)
            {
                continue;
            }
            pinUsed = candidate.Clone();
            return true;
        }
        pinUsed = null;
        return false;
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

    private static SecretRecord ParseRecord(SecretBuffer plaintext, RecordOpenContext context, RecordComponent outer)
    {
        var secret = new SecretRecord();
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(plaintext.Span);
            var reader = new Utf8JsonReader(plaintext.Span, new JsonReaderOptions { MaxDepth = Pwv2Limits.MaxJsonDepth });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                throw new VaultFormatException("Bad record object.");
            var fields = new List<KeyValuePair<string, StrictValue>>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                    throw new VaultFormatException("Bad record field.");
                string field = reader.GetString()!;
                if ((field != "mfa" && !RecordPlainFields.Contains(field)) || !seen.Add(field) || !reader.Read())
                    throw new VaultFormatException("Unknown or duplicate record field.");
                if (field == "mfa")
                {
                    ReadMfa(ref reader, secret.Mfa);
                }
                else if (field is "password" or "notes")
                {
                    if (reader.TokenType != JsonTokenType.String)
                        throw new VaultFormatException("Bad secret field.");
                    using var scratch = new SecretBuffer(reader.ValueSpan.Length);
                    int length = reader.CopyString(scratch.Span);
                    var value = SecretBuffer.Copy(scratch.Span[..length]);
                    if (field == "password")
                    {
                        secret.PasswordUtf8.Dispose();
                        secret.PasswordUtf8 = value;
                    }
                    else
                    {
                        secret.NotesUtf8.Dispose();
                        secret.NotesUtf8 = value;
                    }
                }
                else if (field == "recordVersion")
                {
                    if (reader.TokenType != JsonTokenType.Number)
                        throw new VaultFormatException("Bad record version.");
                    fields.Add(new(field, StrictValue.MakeScalar(StrictKind.Number, Encoding.UTF8.GetString(reader.ValueSpan))));
                }
                else
                {
                    if (reader.TokenType != JsonTokenType.String)
                        throw new VaultFormatException("Bad record metadata.");
                    fields.Add(new(field, StrictValue.MakeScalar(StrictKind.String, reader.GetString())));
                }
            }
            if (reader.TokenType != JsonTokenType.EndObject || reader.Read() ||
                seen.Count - (seen.Contains("mfa") ? 1 : 0) != RecordPlainFields.Count)
                throw new VaultFormatException("Incomplete record.");
            StrictValue root = StrictValue.MakeObject(fields);
            string vaultId = StrictJson.ReqLowerHex(root, "vaultId", 32);
            string recordId = StrictJson.ReqLowerHex(root, "recordId", 32);
            ulong recordVersion = StrictJson.ReqUint64(root, "recordVersion");
            string name = StrictJson.ReqString(root, "name");
            string url = StrictJson.ReqString(root, "url");
            string username = StrictJson.ReqString(root, "username");
            DateTimeOffset created = ReqTimestamp(root, "created");
            DateTimeOffset changed = ReqTimestamp(root, "passwordChanged");
            DateTimeOffset modified = ReqTimestamp(root, "modified");
            if (vaultId != context.VaultId || recordId != outer.RecordId || recordVersion != outer.RecordVersion)
            {
                throw new VaultFormatException("Record identity disagrees with the envelope.");
            }
            CheckFieldSizes(name, url, username, secret.PasswordUtf8, secret.NotesUtf8);
            RecordMetadata expected = context.ExpectedMetadata!;
            secret.Mfa.Validate(expected.IsSecureNote);
            if (expected.Name != name || expected.Url != url || expected.Username != username ||
                expected.Created.UtcTicks != created.UtcTicks ||
                expected.PasswordChanged.UtcTicks != changed.UtcTicks ||
                expected.Modified.UtcTicks != modified.UtcTicks)
            {
                throw new VaultFormatException("Record metadata disagrees with the verified index.");
            }
            secret.VaultId = vaultId;
            secret.RecordId = recordId;
            secret.RecordVersion = recordVersion;
            secret.Name = name;
            secret.Url = url;
            secret.Username = username;
            secret.Created = created;
            secret.PasswordChanged = changed;
            secret.Modified = modified;
            return secret;
        }
        catch (DecoderFallbackException)
        {
            secret.Dispose();
            throw new VaultFormatException("Invalid secret record encoding.");
        }
        catch (JsonException)
        {
            secret.Dispose();
            throw new VaultFormatException("Malformed secret record.");
        }
        catch
        {
            secret.Dispose();
            throw;
        }
    }

    internal static SecretBuffer SerializeRecord(SecretInput input, string vaultId)
    {
        input.Mfa.Validate(input.IsSecureNote);
        using var stream = new SecretStream(Pwv2Limits.MaxRecordExpanded);
        using (var writer = new Utf8JsonWriter((System.Buffers.IBufferWriter<byte>)stream))
        {
            writer.WriteStartObject();
            writer.WriteString("vaultId", vaultId);
            writer.WriteString("recordId", input.RecordId);
            writer.WriteNumber("recordVersion", input.RecordVersion);
            writer.WriteString("name", input.Name);
            writer.WriteString("url", input.Url);
            writer.WriteString("username", input.Username);
            writer.WriteString("password", input.PasswordUtf8.Span);
            writer.WriteString("notes", input.NotesUtf8.Span);
            if (input.Mfa.Status != MfaStatus.Unknown)
                WriteMfa(writer, input.Mfa);
            writer.WriteString("created", ToRfc3339(input.Created));
            writer.WriteString("passwordChanged", ToRfc3339(input.PasswordChanged));
            writer.WriteString("modified", ToRfc3339(input.Modified));
            writer.WriteEndObject();
        }
        return stream.CopyWritten();
    }

    internal static void ReadMfa(ref Utf8JsonReader reader, AccountMfa mfa)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new VaultFormatException("Bad MFA object.");
        bool hasStatus = false;
        bool hasMethods = false;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            string? field = reader.GetString();
            if (!reader.Read())
                throw new VaultFormatException("Incomplete MFA field.");
            switch (field)
            {
                case "status" when !hasStatus && reader.TokenType == JsonTokenType.String:
                    mfa.Status = reader.GetString() switch
                    {
                        "enabled" => MfaStatus.Enabled,
                        "notEnabled" => MfaStatus.NotEnabled,
                        _ => throw new VaultFormatException("Unknown MFA status.")
                    };
                    hasStatus = true;
                    break;
                case "methods" when !hasMethods:
                    ReadMfaMethods(ref reader, mfa);
                    hasMethods = true;
                    break;
                default:
                    throw new VaultFormatException("Unknown or duplicate MFA field.");
            }
        }
        if (reader.TokenType != JsonTokenType.EndObject || !hasStatus || !hasMethods)
            throw new VaultFormatException("Incomplete MFA object.");
        mfa.Validate(secureNote: false);
    }

    private static void ReadMfaMethods(ref Utf8JsonReader reader, AccountMfa mfa)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new VaultFormatException("Bad MFA methods.");
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            string? id = reader.GetString();
            if (!Enum.TryParse<MfaMethod>(id, out var method) || !Enum.IsDefined(method) ||
                id != method.ToString() || !reader.Read() || reader.TokenType != JsonTokenType.String ||
                reader.ValueSpan.Length > AccountMfa.MaxHintLength * 6)
                throw new VaultFormatException("Bad MFA method or hint.");
            using var scratch = new SecretBuffer(reader.ValueSpan.Length);
            int length = reader.CopyString(scratch.Span);
            try
            {
                mfa.Add(method, scratch.Span[..length]);
            }
            catch (ArgumentException)
            {
                throw new VaultFormatException("Bad or duplicate MFA method or hint.");
            }
        }
        if (reader.TokenType != JsonTokenType.EndObject)
            throw new VaultFormatException("Incomplete MFA methods.");
    }

    private static void WriteMfa(Utf8JsonWriter writer, AccountMfa mfa)
    {
        writer.WriteStartObject("mfa");
        writer.WriteString("status", mfa.Status == MfaStatus.Enabled ? "enabled" : "notEnabled");
        writer.WriteStartObject("methods");
        foreach (var method in mfa.Methods)
            writer.WriteString(method.ToString(), mfa.HintUtf8(method));
        writer.WriteEndObject();
        writer.WriteEndObject();
    }

    internal static string ToRfc3339(DateTimeOffset value)
    {
        return value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);
    }

    internal static DateTimeOffset ReqTimestamp(StrictValue obj, string field)
    {
        string text = StrictJson.ReqString(obj, field);
        if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsed))
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        return parsed;
    }

    internal static void CheckFieldSizes(string name, string url, string username, SecretBuffer passwordUtf8, SecretBuffer notesUtf8)
    {
        if (Encoding.UTF8.GetByteCount(name) > Pwv2Limits.MaxNameField ||
            Encoding.UTF8.GetByteCount(url) > Pwv2Limits.MaxNameField ||
            Encoding.UTF8.GetByteCount(username) > Pwv2Limits.MaxNameField)
        {
            throw new VaultFormatException("Name, URL or username exceeds the size limit.");
        }
        if (passwordUtf8.Length > Pwv2Limits.MaxPasswordField)
        {
            throw new VaultFormatException("Password exceeds the size limit.");
        }
        if (notesUtf8.Length > Pwv2Limits.MaxNotesField)
        {
            throw new VaultFormatException("Notes exceed the size limit.");
        }
    }

    internal static void RequireHexId(string value, int hexChars, string field)
    {
        if (!StrictJson.IsLowerHex(value, hexChars))
        {
            throw new VaultFormatException($"Bad {field}.");
        }
    }

    internal static void RequireWrappedSize(byte[] wrapped, string field)
    {
        if (wrapped.Length < Pwv2Constants.MinWrappedKey || wrapped.Length > Pwv2Constants.MaxWrappedKey)
        {
            throw new VaultFormatException($"Bad {field} length.");
        }
    }
}
