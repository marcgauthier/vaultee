using System.Text;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Models;

public enum MfaStatus { Unknown, NotEnabled, Enabled }

public enum MfaMethod { Sms, PhoneCall, Email, AuthenticatorApp, SecurityKey, Other }

// Owned by a single opened record or pending save.
public sealed class AccountMfa : IDisposable
{
    public const int MaxHintLength = 80;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly Dictionary<MfaMethod, SecretBuffer> hints = new();

    public MfaStatus Status { get; set; }
    public IEnumerable<MfaMethod> Methods => hints.Keys;

    public ReadOnlySpan<byte> HintUtf8(MfaMethod method) => hints[method].Span;

    public void Add(MfaMethod method, ReadOnlySpan<byte> hint)
    {
        if (!Enum.IsDefined(method) || hints.ContainsKey(method) ||
            StrictUtf8.GetCharCount(hint) > MaxHintLength)
            throw new ArgumentException("Invalid MFA method or hint.");
        hints.Add(method, SecretBuffer.Copy(hint));
    }

    public void CopyTo(AccountMfa destination)
    {
        destination.Status = Status;
        foreach (var (method, hint) in hints)
            destination.Add(method, hint.Span);
    }

    internal void Validate(bool secureNote)
    {
        if (!Enum.IsDefined(Status) || (Status != MfaStatus.Enabled && hints.Count != 0) ||
            (secureNote && Status != MfaStatus.Unknown))
            throw new VaultFormatException("Invalid account MFA details.");
    }

    public void Dispose()
    {
        foreach (var hint in hints.Values)
            hint.Dispose();
        hints.Clear();
        Status = MfaStatus.Unknown;
    }
}
