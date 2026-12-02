// Per-credential local store. Layout under the store directory:
//   <recordId>.json   one DPAPI-protected file per credential: display
//                     metadata plus the portable sealed record bytes
//   identity.json     DPAPI-protected account identity (user/vault id)
// File names are 32 lowercase hex record ids only, so directory
// traversal is impossible. Whole-file DPAPI keeps both metadata and
// ciphertext opaque on disk; the application holds the metadata index
// in memory after unlock and decrypts sealed payloads on demand.
// Plaintext buffers are zeroized after protect/parse; recovered
// corrupt files throw CredentialStoreException, never defaults.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public sealed class CredentialStoreException : Exception
{
    public CredentialStoreException(string message)
        : base(message)
    {
    }
}

public sealed class SealedRecordDto
{
    public string KeyId { get; set; } = "";
    public string WrappedKey { get; set; } = "";
    public string Nonce { get; set; } = "";
    public string Tag { get; set; } = "";
    public string Ciphertext { get; set; } = "";
    public string? RecoveryKeyId
    {
        get; set;
    }
    public string? RecoveryWrappedKey
    {
        get; set;
    }
    // Record PIN KDF id, omitted when absent so legacy bytes are
    // untouched. Null means legacy HKDF (or card-only); v3 seals
    // carry the PBKDF2 id.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PinKdf
    {
        get; set;
    }

    // Single DTO/component mapping for every caller, so the KDF id
    // can never be dropped on one path and kept on another.
    public SealedComponent ToSealedComponent()
    {
        return new SealedComponent
        {
            KeyId = KeyId,
            WrappedKey = Convert.FromBase64String(WrappedKey),
            Nonce = Convert.FromBase64String(Nonce),
            Tag = Convert.FromBase64String(Tag),
            Ciphertext = Convert.FromBase64String(Ciphertext),
            HasRecovery = RecoveryKeyId is not null,
            RecoveryKeyId = RecoveryKeyId ?? "",
            RecoveryKey = RecoveryWrappedKey is null
                ? Array.Empty<byte>()
                : Convert.FromBase64String(RecoveryWrappedKey),
            PinKdf = PinKdf ?? "",
        };
    }

    public static SealedRecordDto FromSealedComponent(SealedComponent sealed_)
    {
        ArgumentNullException.ThrowIfNull(sealed_);
        return new SealedRecordDto
        {
            KeyId = sealed_.KeyId,
            WrappedKey = Convert.ToBase64String(sealed_.WrappedKey),
            Nonce = Convert.ToBase64String(sealed_.Nonce),
            Tag = Convert.ToBase64String(sealed_.Tag),
            Ciphertext = Convert.ToBase64String(sealed_.Ciphertext),
            RecoveryKeyId = sealed_.HasRecovery ? sealed_.RecoveryKeyId : null,
            RecoveryWrappedKey = sealed_.HasRecovery ? Convert.ToBase64String(sealed_.RecoveryKey) : null,
            PinKdf = sealed_.PinKdf.Length == 0 ? null : sealed_.PinKdf,
        };
    }
}

public sealed class CredentialMetadata
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecordType
    {
        get; set;
    }
    // camelCase wire name: the server requires top-level "recordId"
    // on record bodies, and the metadata copy matches it.
    [JsonPropertyName("recordId")]
    public string RecordId { get; set; } = "";
    public ulong RecordVersion
    {
        get; set;
    }
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string Username { get; set; } = "";
    public List<string> Tags { get; set; } = new();
    public string Created { get; set; } = "";
    public string Modified { get; set; } = "";
    public string PasswordChanged { get; set; } = "";
    // Per-credential age-reminder override (days): null inherits the
    // global policy, 0 exempts the record from age reminders, and
    // 1-3650 overrides the policy. Signed metadata like Tags; not
    // part of the sealed plaintext.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? PasswordMaxAgeDays { get; set; }
}

public sealed class CredentialSignature
{
    public const string AlgorithmRsaPssSha256 = "RSAPSS-SHA256";

    // Lowercase hex SHA-256 of the signer's SPKI DER (see
    // CertificateSelector.SigningKeyIdForCertificate).
    public string KeyId { get; set; } = "";
    public string Algorithm { get; set; } = "";
    public string Sig { get; set; } = "";
}

public sealed class CredentialFile
{
    public int Version { get; set; } = 1;
    [JsonPropertyName("recordId")]
    public string RecordId { get; set; } = "";
    public ulong RecordVersion
    {
        get; set;
    }
    public CredentialMetadata Metadata { get; set; } = new();
    public SealedRecordDto Sealed { get; set; } = new();
    public CredentialSignature? Signature
    {
        get; set;
    }
    // Post-quantum companion signature. Null on RSA-only records;
    // omitted from JSON then so those bytes stay stable.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public CredentialSignature? PqSignature
    {
        get; set;
    }
}

public sealed class RetiredSigningKey
{
    public string KeyId { get; set; } = "";
    public string PublicKey { get; set; } = "";
    public string RetiredAt { get; set; } = "";
}

public sealed class CredentialIdentity
{
    public const int MaxRetiredKeys = 8;

    public int Version { get; set; } = 1;
    public string UserId { get; set; } = "";
    public string VaultId { get; set; } = "";
    public string Created { get; set; } = "";
    // Enrolled authorship key: empty until a signing card enrolls.
    public string SigningKeyId { get; set; } = "";
    public string SigningPublicKey { get; set; } = "";
    public List<RetiredSigningKey> RetiredSigningKeys { get; set; } = new();
    public bool SigningRevocationsRequired
    {
        get; set;
    }
    // Enrolled post-quantum authorship key: raw FIPS 204 ML-DSA-65
    // public key, base64. Null on RSA-only vaults (older files and
    // vaults created where ML-DSA is unsupported); omitted from JSON
    // then so those saves stay byte-stable.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? PqSigningKeyId { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? PqSigningPublicKey { get; set; }
    public List<RetiredSigningKey> RetiredPqSigningKeys { get; set; } = new();

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsSigningEnrolled => SigningKeyId.Length > 0;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsPqEnrolled => PqSigningKeyId is { Length: > 0 };
}

public sealed partial class CredentialStore
{
    public const int FileVersion = 1;

    // Credential-file schema: v1 seals are card-only, v2 seals are
    // additionally bound to a 6-digit record PIN via legacy HKDF,
    // v3 seals bind the PIN via expensive PBKDF2 (with the KDF id on
    // the seal). Identity and sync-state files stay on FileVersion;
    // only credential files carry this.
    public const int CredentialFileVersion = 3;
    // First version whose seals take the PIN path on open (v2 legacy
    // HKDF and v3 PBKDF2 alike); v1 stays card-only.
    public const int PinFileVersion = 2;

    // Open dispatch by file version. v2 keeps the PIN path (with its
    // legacy KDF); only v1 opens card-only.
    public static bool RequiresPin(CredentialFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        return file.Version >= PinFileVersion;
    }
    private const string IdentityFileName = "identity.json";
    // Tag limits live on TagNames so every write path shares them;
    // the checks below stay at this boundary and trust no caller.
    private const int MaxStampChars = 64;

    // Case-insensitive reads keep pre-migration files (PascalCase
    // "RecordId") loadable after the wire rename; writes use the
    // declared camelCase names.
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        MaxDepth = Pwv2Limits.MaxJsonDepth,
        PropertyNameCaseInsensitive = true,
    };

    public static bool IsRecordId(string? value) => StrictJson.IsLowerHex(value ?? "", 32);
    internal static byte[] InnerToJson(CredentialFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        ValidateFile(file);
        return JsonSerializer.SerializeToUtf8Bytes(file, JsonOptions);
    }

    internal static CredentialFile InnerFromJson(byte[] inner, string what, string? expectedId = null)
    {
        CredentialFile? file;
        try
        {
            file = JsonSerializer.Deserialize<CredentialFile>(inner, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new CredentialStoreException(what + " corrupt: " + ex.Message);
        }
        if (file is null)
        {
            throw new CredentialStoreException(what + " holds no data.");
        }
        try
        {
            ValidateFile(file);
        }
        catch (ArgumentException ex)
        {
            throw new CredentialStoreException(what + " invalid: " + ex.Message);
        }
        if (expectedId is not null && !file.RecordId.Equals(expectedId, StringComparison.Ordinal))
        {
            throw new CredentialStoreException(what + " id mismatch.");
        }
        return file;
    }

    // Canonical bytes covered by the authorship signatures: the inner
    // payload with both signature slots nulled and the remote version
    // zeroed. Both the RSA and the PQ signature cover these same
    // bytes. No validation here; callers pass parsed or about-to-save
    // files.
    internal static byte[] SignableJson(CredentialFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        var snap = new CredentialFile
        {
            Version = file.Version,
            RecordId = file.RecordId,
            RecordVersion = file.RecordVersion,
            Metadata = file.Metadata,
            Sealed = file.Sealed,
            Signature = null,
            PqSignature = null,
        };
        return JsonSerializer.SerializeToUtf8Bytes(snap, JsonOptions);
    }

    private static void ValidateFile(CredentialFile file)
    {
        if (file.Version < FileVersion || file.Version > CredentialFileVersion)
        {
            throw new ArgumentException("Unsupported credential version.");
        }
        if (!IsRecordId(file.RecordId))
        {
            throw new ArgumentException("Bad record id.");
        }
        if (file.RecordVersion == 0)
        {
            throw new ArgumentException("Record version must be positive.");
        }
        CredentialMetadata m = file.Metadata ?? throw new ArgumentException("Missing metadata.");
        if (m.RecordType is not null && m.RecordType != "secure-note")
            throw new ArgumentException("Unsupported record type.");
        if (m.RecordType == "secure-note" && (m.Name != "Secure note" || m.Url != "" || m.Username != ""))
            throw new ArgumentException("Secure-note metadata must not contain its title or content.");
        if (!m.RecordId.Equals(file.RecordId, StringComparison.Ordinal))
        {
            throw new ArgumentException("Metadata record id mismatch.");
        }
        if (m.RecordVersion != file.RecordVersion)
        {
            throw new ArgumentException("Metadata version mismatch.");
        }
        RequireText(m.Name, Pwv2Limits.MaxNameField, "name");
        RequireText(m.Url, Pwv2Limits.MaxNameField, "url");
        RequireText(m.Username, Pwv2Limits.MaxNameField, "username");
        if (m.Tags is null || m.Tags.Count > TagNames.MaxTags)
        {
            throw new ArgumentException("Bad tags.");
        }
        foreach (string tag in m.Tags)
        {
            if (tag is null || tag.Length > TagNames.MaxTagChars)
            {
                throw new ArgumentException("Bad tag.");
            }
        }
        RequireStamp(m.Created);
        RequireStamp(m.Modified);
        RequireStamp(m.PasswordChanged);
        if (m.PasswordMaxAgeDays is < 0 or > 3650)
        {
            throw new ArgumentException("Bad password age limit.");
        }
        SealedRecordDto s = file.Sealed ?? throw new ArgumentException("Missing sealed payload.");
        if (!StrictJson.IsLowerHex(s.KeyId, 64))
        {
            throw new ArgumentException("Bad sealed key id.");
        }
        RequireBase64(s.WrappedKey, 256, 512, "wrapped key");
        RequireBase64(s.Nonce, 12, 12, "nonce");
        RequireBase64(s.Tag, 16, 16, "tag");
        RequireBase64(s.Ciphertext, 1, Pwv2Limits.EnvelopeBytes, "ciphertext");
        if ((s.RecoveryKeyId is null) != (s.RecoveryWrappedKey is null))
        {
            throw new ArgumentException("Recovery key and id must appear together.");
        }
        if (s.RecoveryKeyId is not null && !StrictJson.IsLowerHex(s.RecoveryKeyId, 64))
        {
            throw new ArgumentException("Bad recovery key id.");
        }
        if (s.RecoveryWrappedKey is not null)
        {
            RequireBase64(s.RecoveryWrappedKey, 256, 512, "recovery key");
        }
        // The KDF id must agree with the file version exactly: v3
        // requires the PBKDF2 id, older files must omit it. A wrong
        // KDF only ever fails the GCM tag (never a bypass), but
        // inconsistent files are rejected here instead of surfacing
        // as misleading PIN errors on open.
        if (file.Version >= CredentialFileVersion)
        {
            if (!RecordPin.KdfPbkdf2Sha256V1.Equals(s.PinKdf, StringComparison.Ordinal) &&
                !RecordPin.KdfVaultPbkdf2V1.Equals(s.PinKdf, StringComparison.Ordinal))
            {
                throw new ArgumentException("Bad PIN KDF id.");
            }
        }
        else if (s.PinKdf is not null)
        {
            throw new ArgumentException("PIN KDF id on a legacy seal.");
        }
        CredentialSignature sig = file.Signature ?? throw new ArgumentException("Missing authorship signature.");
        if (!StrictJson.IsLowerHex(sig.KeyId, 64))
        {
            throw new ArgumentException("Bad signature key id.");
        }
        if (!sig.Algorithm.Equals(CredentialSignature.AlgorithmRsaPssSha256, StringComparison.Ordinal))
        {
            throw new ArgumentException("Bad signature algorithm.");
        }
        RequireBase64(sig.Sig, 256, 512, "signature");
        if (file.PqSignature is { } pq)
        {
            if (!StrictJson.IsLowerHex(pq.KeyId, 64))
            {
                throw new ArgumentException("Bad PQ signature key id.");
            }
            if (!pq.Algorithm.Equals(PqSignatures.AlgorithmMLDsa65, StringComparison.Ordinal))
            {
                throw new ArgumentException("Bad PQ signature algorithm.");
            }
            RequireBase64(pq.Sig, PqSignatures.SignatureSizeInBytes, PqSignatures.SignatureSizeInBytes, "PQ signature");
        }
    }

    private static void RequireText(string value, int maxUtf8, string field)
    {
        if (value is null || Encoding.UTF8.GetByteCount(value) > maxUtf8)
        {
            throw new ArgumentException("Bad " + field + ".");
        }
    }

    private static void RequireStamp(string value)
    {
        if (value is null || value.Length == 0 || value.Length > MaxStampChars)
        {
            throw new ArgumentException("Bad timestamp.");
        }
    }

    private static void RequireBase64(string value, int minDecoded, int maxDecoded, string field)
    {
        if (value is null)
        {
            throw new ArgumentException("Bad " + field + ".");
        }
        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(value);
        }
        catch (FormatException)
        {
            throw new ArgumentException("Bad " + field + " encoding.");
        }
        if (raw.Length < minDecoded || raw.Length > maxDecoded)
        {
            throw new ArgumentException("Bad " + field + " length.");
        }
        if (!Convert.ToBase64String(raw).Equals(value, StringComparison.Ordinal))
        {
            throw new ArgumentException("Non-canonical " + field + " encoding.");
        }
    }
}
