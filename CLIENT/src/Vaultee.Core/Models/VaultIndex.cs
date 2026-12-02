// Display metadata for one vault entry: the sanitized index view used
// for listing, searching and age warnings. Carries no password, notes
// or key material.
namespace Vaultee.Core.Models;

public sealed class RecordMetadata
{
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsSecureNote
    {
        get; set;
    }
    public string RecordId { get; set; } = "";
    public ulong RecordVersion
    {
        get; set;
    }
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string Username { get; set; } = "";
    public List<string> Tags { get; set; } = new();
    public DateTimeOffset Created
    {
        get; set;
    }
    public DateTimeOffset PasswordChanged
    {
        get; set;
    }
    public DateTimeOffset Modified
    {
        get; set;
    }

    public int PasswordAgeDays => (int)(DateTimeOffset.UtcNow - PasswordChanged).TotalDays;
}

// The decrypted metadata index: vault identity, index version and the
// bounded reference list. Passwords, notes and record keys are forbidden
// here by construction (no such properties exist).
public sealed class VaultIndex
{
    public string VaultId { get; set; } = "";
    public ulong IndexVersion
    {
        get; set;
    }
    public List<RecordMetadata> Records { get; set; } = new();
}
