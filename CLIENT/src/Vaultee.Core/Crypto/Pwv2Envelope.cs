// Strict PWV2 envelope/index/record schemas per SECURITY.md section 8.
// One independently encrypted unit per component; the envelope commits to
// the complete sorted manifest. No bulk password plaintext exists here.
using System.Text.Json;

namespace Vaultee.Core.Crypto;

public static class Pwv2Constants
{
    public const string Magic = "PWV2";
    public const int Version = 2;
    public const string EncryptionAlg = "AES-256-GCM";
    public const string Compression = "gzip";
    public const string WrapAlg = "RSA-OAEP-SHA256";
    public const string SignatureAlg = "RSA-PSS-SHA256";

    public const string PayloadDomain = "PASSKEY/PAYLOAD/2";
    public const string ComponentDomain = "PASSKEY/COMPONENT/2";
    public const string SigDomain = "PASSKEY/VAULT-SIGNATURE/2";
    public const string IdDomain = "PASSKEY/VAULT-ID/2";
    public const string RecordAadDomain = "PASSKEY/RECORD-AAD/2";
    public const string IndexAadDomain = "PASSKEY/INDEX-AAD/2";
    public const string PinDomain = "PASSKEY/RECORD-PIN/1";
    public const string PinDomain2 = "PASSKEY/RECORD-PIN/2";
    public const string PinDomain3 = "PASSKEY/RECORD-PIN/3";

    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int AesKeySize = 32;
    public const int MinWrappedKey = 256;
    public const int MaxWrappedKey = 512;
    public const int MinSignature = 256;
    public const int MaxSignature = 512;

    public const string ChangeCreate = "create";
    public const string ChangeEdit = "edit";
    public const string ChangeRestore = "restore";
    public const string ChangeRekey = "rekey";
}

// One independently encrypted unit: shared crypto fields of the index or
// a single password record.
public sealed class SealedComponent
{
    public string KeyId { get; set; } = "";
    public byte[] WrappedKey { get; set; } = Array.Empty<byte>();
    public byte[] Nonce { get; set; } = Array.Empty<byte>();
    public byte[] Tag { get; set; } = Array.Empty<byte>();
    public byte[] Ciphertext { get; set; } = Array.Empty<byte>();
    public bool HasRecovery
    {
        get; set;
    }
    public string RecoveryKeyId { get; set; } = "";
    public byte[] RecoveryKey { get; set; } = Array.Empty<byte>();
    // Record PIN KDF id ("" = legacy HKDF, card-only seals always "").
    // Records only; the index never carries one.
    public string PinKdf { get; set; } = "";

    public void Clear()
    {
        SecureClear.Bytes(WrappedKey);
        SecureClear.Bytes(Nonce);
        SecureClear.Bytes(Tag);
        SecureClear.Bytes(Ciphertext);
        SecureClear.Bytes(RecoveryKey);
    }
}

public sealed class IndexComponent
{
    public ulong IndexVersion
    {
        get; set;
    }
    public SealedComponent Sealed { get; set; } = new();
}

public sealed class RecordComponent
{
    public string RecordId { get; set; } = "";
    public ulong RecordVersion
    {
        get; set;
    }
    public SealedComponent Sealed { get; set; } = new();
}

public sealed class Pwv2Envelope
{
    public string Magic { get; set; } = "";
    public int Version
    {
        get; set;
    }
    public string UserId { get; set; } = "";
    public string VaultId { get; set; } = "";
    public ulong Revision
    {
        get; set;
    }
    public string PreviousHash { get; set; } = "";
    public string ChangeType { get; set; } = "";
    public string SourceHash { get; set; } = "";
    public string EncryptionAlg { get; set; } = "";
    public string Compression { get; set; } = "";
    public string WrapAlg { get; set; } = "";
    public IndexComponent Index { get; set; } = new();
    public List<RecordComponent> Records { get; set; } = new();
    public string PayloadHash { get; set; } = "";
    public string SigningKeyId { get; set; } = "";
    public string SignatureAlg { get; set; } = "";
    public byte[] Signature { get; set; } = Array.Empty<byte>();

    public void Clear()
    {
        Index.Sealed.Clear();
        foreach (var rec in Records)
        {
            rec.Sealed.Clear();
        }
        SecureClear.Bytes(Signature);
    }
}

// Compact signed header: every field needed to reconstruct M plus the
// signature; encrypted components omitted.
public sealed class Pwv2HistoryRecord
{
    public string Magic { get; set; } = "";
    public int Version
    {
        get; set;
    }
    public string UserId { get; set; } = "";
    public string VaultId { get; set; } = "";
    public ulong Revision
    {
        get; set;
    }
    public string PreviousHash { get; set; } = "";
    public string ChangeType { get; set; } = "";
    public string SourceHash { get; set; } = "";
    public string PayloadHash { get; set; } = "";
    public string SigningKeyId { get; set; } = "";
    public string SignatureAlg { get; set; } = "";
    public byte[] Signature { get; set; } = Array.Empty<byte>();
}

public static class Pwv2Parser
{
    private static readonly HashSet<string> EnvelopeFields = new(StringComparer.Ordinal)
    {
        "magic", "version", "userId", "vaultId", "revision",
        "previousVaultHash", "changeType", "sourceVaultHash",
        "encryptionAlg", "compression", "wrapAlg", "index", "records",
        "payloadHash", "signingKeyId", "signatureAlg", "signature",
    };

    private static readonly HashSet<string> IndexFields = new(StringComparer.Ordinal)
    {
        "indexVersion", "keyId", "wrappedKey", "nonce", "tag",
        "ciphertext", "recoveryKeyId", "recoveryWrappedKey",
    };

    private static readonly HashSet<string> RecordFields = new(StringComparer.Ordinal)
    {
        "recordId", "recordVersion", "keyId", "wrappedKey", "nonce",
        "tag", "ciphertext", "recoveryKeyId", "recoveryWrappedKey",
        "pinKdf",
    };

    private static readonly HashSet<string> HistoryFields = new(StringComparer.Ordinal)
    {
        "magic", "version", "userId", "vaultId", "revision",
        "previousVaultHash", "changeType", "sourceVaultHash",
        "payloadHash", "signingKeyId", "signatureAlg", "signature",
    };

    private static readonly string[] EnvelopeRequired =
    {
        "magic", "version", "userId", "vaultId", "revision",
        "previousVaultHash", "changeType", "sourceVaultHash",
        "encryptionAlg", "compression", "wrapAlg", "index", "records",
        "payloadHash", "signingKeyId", "signatureAlg", "signature",
    };

    // Strictly parses envelope bytes: exact fields, canonical encodings,
    // ascending record IDs, bounded sizes and depth.
    public static Pwv2Envelope ParseEnvelope(byte[] raw, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (raw.Length == 0)
        {
            throw new VaultFormatException("Empty envelope.");
        }
        if (raw.Length > maxBytes)
        {
            throw new VaultFormatException("Envelope exceeds size limit.");
        }
        StrictValue root = StrictJson.ParseObject(raw, Pwv2Limits.MaxJsonDepth);
        StrictJson.EnsureKnown(root, EnvelopeFields, "envelope");
        foreach (string field in EnvelopeRequired)
        {
            if (!root.TryGet(field, out _))
            {
                throw new VaultFormatException($"Missing field {field}.");
            }
        }
        var env = new Pwv2Envelope();
        try
        {
            env.Magic = StrictJson.ReqString(root, "magic");
            if (env.Magic != Pwv2Constants.Magic)
            {
                throw new VaultFormatException("Bad magic.");
            }
            StrictJson.ReqVersion2(root, "version");
            env.Version = Pwv2Constants.Version;
            env.UserId = StrictJson.ReqString(root, "userId");
            if (env.UserId.Length == 0)
            {
                throw new VaultFormatException("Empty userId.");
            }
            env.VaultId = StrictJson.ReqLowerHex(root, "vaultId", 32);
            env.Revision = StrictJson.ReqUint64(root, "revision");
            env.PreviousHash = StrictJson.ReqOptHash(root, "previousVaultHash");
            env.ChangeType = StrictJson.ReqString(root, "changeType");
            switch (env.ChangeType)
            {
                case Pwv2Constants.ChangeCreate:
                case Pwv2Constants.ChangeEdit:
                case Pwv2Constants.ChangeRestore:
                case Pwv2Constants.ChangeRekey:
                    break;
                default:
                    throw new VaultFormatException("Unknown changeType.");
            }
            env.SourceHash = StrictJson.ReqOptHash(root, "sourceVaultHash");
            env.EncryptionAlg = StrictJson.ReqString(root, "encryptionAlg");
            if (env.EncryptionAlg != Pwv2Constants.EncryptionAlg)
            {
                throw new VaultFormatException("Unknown encryptionAlg.");
            }
            env.Compression = StrictJson.ReqString(root, "compression");
            if (env.Compression != Pwv2Constants.Compression)
            {
                throw new VaultFormatException("Unknown compression.");
            }
            env.WrapAlg = StrictJson.ReqString(root, "wrapAlg");
            if (env.WrapAlg != Pwv2Constants.WrapAlg)
            {
                throw new VaultFormatException("Unknown wrapAlg.");
            }
            env.Index = ParseIndex(StrictJson.ReqField(root, "index"), maxBytes);
            env.Records = ParseRecords(StrictJson.ReqField(root, "records"), maxBytes);
            env.PayloadHash = StrictJson.ReqLowerHex(root, "payloadHash", 64);
            env.SigningKeyId = StrictJson.ReqLowerHex(root, "signingKeyId", 64);
            env.SignatureAlg = StrictJson.ReqString(root, "signatureAlg");
            if (env.SignatureAlg != Pwv2Constants.SignatureAlg)
            {
                throw new VaultFormatException("Unknown signatureAlg.");
            }
            env.Signature = StrictJson.ReqBase64(root, "signature", Pwv2Constants.MinSignature, Pwv2Constants.MaxSignature);
            return env;
        }
        catch
        {
            env.Clear();
            throw;
        }
    }

    private static IndexComponent ParseIndex(StrictValue value, int maxBytes)
    {
        if (value.Kind != StrictKind.Object)
        {
            throw new VaultFormatException("Bad index: not an object.");
        }
        StrictJson.EnsureKnown(value, IndexFields, "index");
        foreach (string field in new[] { "indexVersion", "keyId", "wrappedKey", "nonce", "tag", "ciphertext" })
        {
            if (!value.TryGet(field, out _))
            {
                throw new VaultFormatException($"Bad index: missing field {field}.");
            }
        }
        var index = new IndexComponent();
        try
        {
            index.IndexVersion = StrictJson.ReqUint64(value, "indexVersion");
            index.Sealed = ParseSealed(value, maxBytes, "index");
            return index;
        }
        catch (VaultFormatException ex)
        {
            index.Sealed.Clear();
            throw new VaultFormatException("Bad index: " + ex.Message);
        }
    }

    private static List<RecordComponent> ParseRecords(StrictValue value, int maxBytes)
    {
        if (value.Kind != StrictKind.Array || value.Array is null)
        {
            throw new VaultFormatException("Records must be an array.");
        }
        var records = new List<RecordComponent>(Math.Min(value.Array.Count, 64));
        try
        {
            for (int i = 0; i < value.Array.Count; i++)
            {
                if (records.Count >= Pwv2Limits.MaxRecords)
                {
                    throw new VaultFormatException("Too many records.");
                }
                records.Add(ParseRecord(value.Array[i], maxBytes, i));
            }
            for (int i = 1; i < records.Count; i++)
            {
                if (string.CompareOrdinal(records[i].RecordId, records[i - 1].RecordId) <= 0)
                {
                    throw new VaultFormatException("Records not strictly ascending.");
                }
            }
            return records;
        }
        catch
        {
            foreach (var rec in records)
            {
                rec.Sealed.Clear();
            }
            throw;
        }
    }

    private static RecordComponent ParseRecord(StrictValue value, int maxBytes, int pos)
    {
        if (value.Kind != StrictKind.Object)
        {
            throw new VaultFormatException($"Bad record {pos}: not an object.");
        }
        StrictJson.EnsureKnown(value, RecordFields, $"record {pos}");
        foreach (string field in new[] { "recordId", "recordVersion", "keyId", "wrappedKey", "nonce", "tag", "ciphertext" })
        {
            if (!value.TryGet(field, out _))
            {
                throw new VaultFormatException($"Bad record {pos}: missing field {field}.");
            }
        }
        var record = new RecordComponent();
        try
        {
            record.RecordId = StrictJson.ReqLowerHex(value, "recordId", 32);
            record.RecordVersion = StrictJson.ReqUint64(value, "recordVersion");
            record.Sealed = ParseSealed(value, maxBytes, $"record {pos}");
            if (value.TryGet("pinKdf", out _))
            {
                record.Sealed.PinKdf = StrictJson.ReqString(value, "pinKdf");
                if (!RecordPin.IsKnownKdf(record.Sealed.PinKdf) || record.Sealed.PinKdf.Length == 0)
                {
                    throw new VaultFormatException($"Bad record {pos}: unknown pinKdf.");
                }
            }
            return record;
        }
        catch (VaultFormatException ex)
        {
            record.Sealed.Clear();
            throw new VaultFormatException($"Bad record {pos}: {ex.Message}");
        }
    }

    private static SealedComponent ParseSealed(StrictValue value, int maxBytes, string what)
    {
        var component = new SealedComponent();
        try
        {
            component.KeyId = StrictJson.ReqLowerHex(value, "keyId", 64);
            component.WrappedKey = StrictJson.ReqBase64(value, "wrappedKey", Pwv2Constants.MinWrappedKey, Pwv2Constants.MaxWrappedKey);
            component.Nonce = StrictJson.ReqBase64(value, "nonce", Pwv2Constants.NonceSize, Pwv2Constants.NonceSize);
            component.Tag = StrictJson.ReqBase64(value, "tag", Pwv2Constants.TagSize, Pwv2Constants.TagSize);
            component.Ciphertext = StrictJson.ReqBase64(value, "ciphertext", 1, maxBytes);
            bool hasRecId = value.TryGet("recoveryKeyId", out _);
            bool hasRecKey = value.TryGet("recoveryWrappedKey", out _);
            if (hasRecId != hasRecKey)
            {
                throw new VaultFormatException($"Bad {what}: recovery key and ID must appear together.");
            }
            if (hasRecId)
            {
                component.HasRecovery = true;
                component.RecoveryKeyId = StrictJson.ReqLowerHex(value, "recoveryKeyId", 64);
                component.RecoveryKey = StrictJson.ReqBase64(value, "recoveryWrappedKey", Pwv2Constants.MinWrappedKey, Pwv2Constants.MaxWrappedKey);
            }
            return component;
        }
        catch
        {
            component.Clear();
            throw;
        }
    }

    // Strictly parses one compact history record (8 KiB cap).
    public static Pwv2HistoryRecord ParseHistory(byte[] raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (raw.Length == 0 || raw.Length > Pwv2Limits.HistoryRecordBytes)
        {
            throw new VaultFormatException("Bad history size.");
        }
        StrictValue root = StrictJson.ParseObject(raw, Pwv2Limits.MaxJsonDepth);
        StrictJson.EnsureKnown(root, HistoryFields, "history");
        foreach (string field in HistoryFields)
        {
            if (!root.TryGet(field, out _))
            {
                throw new VaultFormatException($"History missing field {field}.");
            }
        }
        var history = new Pwv2HistoryRecord();
        try
        {
            history.Magic = StrictJson.ReqString(root, "magic");
            if (history.Magic != Pwv2Constants.Magic)
            {
                throw new VaultFormatException("History bad magic.");
            }
            StrictJson.ReqVersion2(root, "version");
            history.Version = Pwv2Constants.Version;
            history.UserId = StrictJson.ReqString(root, "userId");
            if (history.UserId.Length == 0)
            {
                throw new VaultFormatException("History empty userId.");
            }
            history.VaultId = StrictJson.ReqLowerHex(root, "vaultId", 32);
            history.Revision = StrictJson.ReqUint64(root, "revision");
            history.PreviousHash = StrictJson.ReqOptHash(root, "previousVaultHash");
            history.ChangeType = StrictJson.ReqString(root, "changeType");
            switch (history.ChangeType)
            {
                case Pwv2Constants.ChangeCreate:
                case Pwv2Constants.ChangeEdit:
                case Pwv2Constants.ChangeRestore:
                case Pwv2Constants.ChangeRekey:
                    break;
                default:
                    throw new VaultFormatException("History unknown changeType.");
            }
            history.SourceHash = StrictJson.ReqOptHash(root, "sourceVaultHash");
            history.PayloadHash = StrictJson.ReqLowerHex(root, "payloadHash", 64);
            history.SigningKeyId = StrictJson.ReqLowerHex(root, "signingKeyId", 64);
            history.SignatureAlg = StrictJson.ReqString(root, "signatureAlg");
            if (history.SignatureAlg != Pwv2Constants.SignatureAlg)
            {
                throw new VaultFormatException("History unknown signatureAlg.");
            }
            history.Signature = StrictJson.ReqBase64(root, "signature", Pwv2Constants.MinSignature, Pwv2Constants.MaxSignature);
            return history;
        }
        catch
        {
            SecureClear.Bytes(history.Signature);
            throw;
        }
    }

    public static Pwv2HistoryRecord HistoryFromEnvelope(Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(env);
        return new Pwv2HistoryRecord
        {
            Magic = env.Magic,
            Version = env.Version,
            UserId = env.UserId,
            VaultId = env.VaultId,
            Revision = env.Revision,
            PreviousHash = env.PreviousHash,
            ChangeType = env.ChangeType,
            SourceHash = env.SourceHash,
            PayloadHash = env.PayloadHash,
            SigningKeyId = env.SigningKeyId,
            SignatureAlg = env.SignatureAlg,
            Signature = (byte[])env.Signature.Clone(),
        };
    }

    // Serializes an envelope with a fixed property order. Signatures cover
    // framed bytes, not this JSON; callers must retain the exact returned
    // bytes for upload and retry recognition.
    public static byte[] SerializeEnvelope(Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(env);
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("magic", env.Magic);
            writer.WriteNumber("version", env.Version);
            writer.WriteString("userId", env.UserId);
            writer.WriteString("vaultId", env.VaultId);
            writer.WriteNumber("revision", env.Revision);
            writer.WriteString("previousVaultHash", env.PreviousHash);
            writer.WriteString("changeType", env.ChangeType);
            writer.WriteString("sourceVaultHash", env.SourceHash);
            writer.WriteString("encryptionAlg", env.EncryptionAlg);
            writer.WriteString("compression", env.Compression);
            writer.WriteString("wrapAlg", env.WrapAlg);
            writer.WriteStartObject("index");
            writer.WriteNumber("indexVersion", env.Index.IndexVersion);
            WriteSealed(writer, env.Index.Sealed);
            writer.WriteEndObject();
            writer.WriteStartArray("records");
            foreach (var record in env.Records)
            {
                writer.WriteStartObject();
                writer.WriteString("recordId", record.RecordId);
                writer.WriteNumber("recordVersion", record.RecordVersion);
                WriteSealed(writer, record.Sealed);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteString("payloadHash", env.PayloadHash);
            writer.WriteString("signingKeyId", env.SigningKeyId);
            writer.WriteString("signatureAlg", env.SignatureAlg);
            writer.WriteBase64String("signature", env.Signature);
            writer.WriteEndObject();
        }
        return stream.ToArray();
    }

    private static void WriteSealed(Utf8JsonWriter writer, SealedComponent sealed_)
    {
        writer.WriteString("keyId", sealed_.KeyId);
        writer.WriteBase64String("wrappedKey", sealed_.WrappedKey);
        writer.WriteBase64String("nonce", sealed_.Nonce);
        writer.WriteBase64String("tag", sealed_.Tag);
        writer.WriteBase64String("ciphertext", sealed_.Ciphertext);
        if (sealed_.HasRecovery)
        {
            writer.WriteString("recoveryKeyId", sealed_.RecoveryKeyId);
            writer.WriteBase64String("recoveryWrappedKey", sealed_.RecoveryKey);
        }
        if (sealed_.PinKdf.Length > 0)
        {
            writer.WriteString("pinKdf", sealed_.PinKdf);
        }
    }

    public static byte[] SerializeHistory(Pwv2HistoryRecord history)
    {
        ArgumentNullException.ThrowIfNull(history);
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("magic", history.Magic);
            writer.WriteNumber("version", history.Version);
            writer.WriteString("userId", history.UserId);
            writer.WriteString("vaultId", history.VaultId);
            writer.WriteNumber("revision", history.Revision);
            writer.WriteString("previousVaultHash", history.PreviousHash);
            writer.WriteString("changeType", history.ChangeType);
            writer.WriteString("sourceVaultHash", history.SourceHash);
            writer.WriteString("payloadHash", history.PayloadHash);
            writer.WriteString("signingKeyId", history.SigningKeyId);
            writer.WriteString("signatureAlg", history.SignatureAlg);
            writer.WriteBase64String("signature", history.Signature);
            writer.WriteEndObject();
        }
        return stream.ToArray();
    }
}
