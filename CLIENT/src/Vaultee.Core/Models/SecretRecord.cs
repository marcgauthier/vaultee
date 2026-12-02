// Disposable selected-record secret state: exactly one opened password
// record. Password and notes live in owned page-locked native UTF-8 buffers;
// Dispose/close paths must zero them. There is deliberately no
// collection of these in normal paths and no bulk-open API.
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Models;

public sealed class SecretRecord : IDisposable
{
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsSecureNote
    {
        get; set;
    }
    private bool _disposed;
    public AccountMfa Mfa { get; } = new();

    public string VaultId { get; set; } = "";
    public string RecordId { get; set; } = "";
    public ulong RecordVersion
    {
        get; set;
    }
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string Username { get; set; } = "";
    // Credential tags (groups) copied from the signature-verified
    // file metadata on open. Tags are never sealed; like
    // Name/Url/Username this managed copy is never logged.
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
    // Per-credential age-reminder override copied from the
    // signature-verified file metadata on open. Null inherits the
    // global policy, 0 exempts the record, 1-3650 overrides it.
    public int? PasswordMaxAgeDays
    {
        get; set;
    }

    // Owned native secret buffers (UTF-8). Cleared and freed on Dispose.
    private SecretBuffer _password = new(0);
    public SecretBuffer PasswordUtf8
    {
        get => _password; set
        {
            if (!ReferenceEquals(_password, value))
                _password.Dispose();
            _password = value;
        }
    }
    private SecretBuffer _notes = new(0);
    public SecretBuffer NotesUtf8
    {
        get => _notes; set
        {
            if (!ReferenceEquals(_notes, value))
                _notes.Dispose();
            _notes = value;
        }
    }

    // The record PIN that opened this record (empty for legacy
    // card-only records). Lets edit/renewal re-seal under the same
    // PIN without re-prompting; cleared and freed on Dispose.
    private SecretBuffer _pin = new(0);
    public SecretBuffer PinUtf8
    {
        get => _pin; set
        {
            if (!ReferenceEquals(_pin, value))
                _pin.Dispose();
            _pin = value;
        }
    }

    public RecordMetadata Metadata()
    {
        ThrowIfDisposed();
        return new RecordMetadata
        {
            RecordId = RecordId,
            RecordVersion = RecordVersion,
            Name = Name,
            Url = Url,
            Username = Username,
            Tags = new List<string>(Tags),
            Created = Created,
            PasswordChanged = PasswordChanged,
            Modified = Modified,
        };
    }

    // Boundary copies for UI/clipboard use. The returned immutable
    // strings cannot be reliably erased; callers clear app-owned state
    // promptly and never log these values.
    public string PasswordString()
    {
        ThrowIfDisposed();
        return System.Text.Encoding.UTF8.GetString(PasswordUtf8.Span);
    }

    public string NotesString()
    {
        ThrowIfDisposed();
        return System.Text.Encoding.UTF8.GetString(NotesUtf8.Span);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        Mfa.Dispose();
        SecureClear.Bytes(PasswordUtf8);
        SecureClear.Bytes(NotesUtf8);
        SecureClear.Bytes(PinUtf8);
        PasswordUtf8 = Array.Empty<byte>();
        NotesUtf8 = Array.Empty<byte>();
        PinUtf8 = Array.Empty<byte>();
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}

// One record's input for sealing: the new or edited secret plus its
// identity. Plaintext buffers are caller-owned; SealRecord copies what
// it needs and clears its own working buffers.
public sealed class SecretInput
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
    // Replacement tags for the save, or null to keep the stored
    // tags. StageSave normalizes a copy; the managed strings stay
    // uncleared like Name/Url/Username.
    public List<string>? Tags { get; set; }
    public AccountMfa Mfa { get; } = new();
    private SecretBuffer _password = new(0);
    public SecretBuffer PasswordUtf8
    {
        get => _password; set
        {
            if (!ReferenceEquals(_password, value))
                _password.Dispose();
            _password = value;
        }
    }
    private SecretBuffer _notes = new(0);
    public SecretBuffer NotesUtf8
    {
        get => _notes; set
        {
            if (!ReferenceEquals(_notes, value))
                _notes.Dispose();
            _notes = value;
        }
    }

    // Record PIN for the new seal (6 digits). Empty means a legacy
    // card-only seal; callers clear input promptly after sealing and
    // sealed output never aliases these buffers.
    private SecretBuffer _pin = new(0);
    public SecretBuffer PinUtf8
    {
        get => _pin; set
        {
            if (!ReferenceEquals(_pin, value))
                _pin.Dispose();
            _pin = value;
        }
    }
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
    // Per-credential age-reminder override for the save: null
    // inherits the global policy, 0 exempts the record, 1-3650
    // overrides it. Ignored for secure notes (their stored value,
    // if any, is preserved).
    public int? PasswordMaxAgeDays
    {
        get; set;
    }

    // Zeroes the owned secret buffers. Callers clear input promptly after
    // sealing; sealed output never aliases these buffers.
    public void Clear()
    {
        Mfa.Dispose();
        SecureClear.Bytes(PasswordUtf8);
        SecureClear.Bytes(NotesUtf8);
        SecureClear.Bytes(PinUtf8);
        PasswordUtf8 = Array.Empty<byte>();
        NotesUtf8 = Array.Empty<byte>();
        PinUtf8 = Array.Empty<byte>();
    }
}
