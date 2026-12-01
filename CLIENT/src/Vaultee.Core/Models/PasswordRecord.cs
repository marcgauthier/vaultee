using System.Text.Json.Serialization;

namespace Vaultee.Core.Models;

// One decrypted password entry. Lives in memory only transiently: vault
// bytes on disk and on the network are always encrypted.
public sealed class PasswordRecord
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("url")]
    public string Url { get; set; } = "";

    [JsonPropertyName("username")]
    public string Username { get; set; } = "";

    [JsonPropertyName("password")]
    public string Password { get; set; } = "";

    [JsonPropertyName("notes")]
    public string Notes { get; set; } = "";

    [JsonPropertyName("created")]
    public DateTimeOffset Created
    {
        get; set;
    }

    [JsonPropertyName("passwordChanged")]
    public DateTimeOffset PasswordChanged
    {
        get; set;
    }

    [JsonPropertyName("modified")]
    public DateTimeOffset Modified
    {
        get; set;
    }

    public int PasswordAgeDays => (int)(DateTimeOffset.UtcNow - PasswordChanged).TotalDays;
}

// The decrypted vault: every record. Serialize only into buffers that
// are encrypted and then zeroized.
public sealed class VaultData
{
    [JsonPropertyName("records")]
    public List<PasswordRecord> Records { get; set; } = new();
}
