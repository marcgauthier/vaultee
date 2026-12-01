using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vaultee.Core.Crypto;

// Encrypted vault container exchanged with the server.
// See SECURITY.md, section 8 (vault file format). Binary fields are Base64.
public sealed class VaultContainer
{
    [JsonPropertyName("magic")]
    public string Magic { get; set; } = "";

    [JsonPropertyName("version")]
    public int Version
    {
        get; set;
    }

    [JsonPropertyName("userId")]
    public string UserId { get; set; } = "";

    [JsonPropertyName("keyId")]
    public string KeyId { get; set; } = "";

    [JsonPropertyName("wrapAlg")]
    public string WrapAlg { get; set; } = "";

    [JsonPropertyName("wrappedKey")]
    public string WrappedKey { get; set; } = "";

    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = "";

    [JsonPropertyName("tag")]
    public string Tag { get; set; } = "";

    [JsonPropertyName("ciphertext")]
    public string Ciphertext { get; set; } = "";

    // Optional second wrapping of the same AES key for a recovery
    // certificate. Omitted when unused. The server stores these fields
    // opaquely and validates the primary fields only.
    [JsonPropertyName("recoveryKeyId")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecoveryKeyId
    {
        get; set;
    }

    [JsonPropertyName("recoveryWrappedKey")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecoveryWrappedKey
    {
        get; set;
    }
}

// Shared serializer settings for vault JSON.
public static class VaultJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}
