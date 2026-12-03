using Vaultee.Core.Crypto;
using System.Text;

namespace Vaultee.Services;

public sealed partial class AppController
{
    internal static BrowserLoginSelection CreateBrowserSelection(string pairedVaultId, CancellationToken connection) =>
        new(pairedVaultId, SessionSecurity.OperationToken, connection: connection);

    internal IReadOnlyList<BrowserLoginChoice> FindBrowserLogins(BrowserLoginSelection selection, BrowserLoginContext context)
    {
        using var guard = SessionSecurity.BeginOperation(out var session);
        selection.RequireSession(session);
        context.RequireValid();
        var matches = selection.Find(Store.Load(), context);
        SecretActionContext.Check();
        selection.RequireSession(session);
        return matches;
    }

    internal void ValidateBrowserSelection(BrowserLoginSelection selection, string handle, BrowserLoginContext context)
    {
        using var guard = SessionSecurity.BeginOperation(out var session);
        selection.RequireSession(session);
        var binding = selection.Peek(handle, context);
        binding.RequireCurrent(Store.Load());
        SecretActionContext.Check();
        selection.RequireSession(session);
        // No record opening or PIN authorization until the protocol and release
        // path have passed their independent security review. The handle stays
        // live for the future reviewed dispatcher, which consumes it exactly
        // once; connection exit invalidates it regardless.
    }

    // Prepared for the reviewed fill dispatcher. There is deliberately no
    // browser-command route to this method. The UI owner must hold the process
    // secret-operation lease through encryption and cleanup, and marshal this
    // synchronous confirmation/PIN flow onto the desktop UI thread.
    internal BrowserLoginMaterial AuthorizeBrowserLogin(BrowserLoginSelection selection, string handle,
        BrowserLoginContext context, SecretOperationLease.Lease lease,
        Func<BrowserLoginApproval, bool> confirm, Action requirePeerAuthorization)
    {
        ArgumentNullException.ThrowIfNull(confirm);
        ArgumentNullException.ThrowIfNull(requirePeerAuthorization);
        using var guard = SessionSecurity.BeginOperation(out var session);
        void Recheck()
        {
            selection.RequireSession(session);
            requirePeerAuthorization();
            SecretActionContext.Check();
            selection.RequireSession(session);
        }

        Recheck();
        var binding = selection.Consume(handle, context);
        var candidate = binding.RequireCurrent(Store.Load());
        Recheck();
        if (!confirm(new BrowserLoginApproval(context.Origin, candidate.Metadata.Name, candidate.Metadata.Username)))
            throw new OperationCanceledException("The browser fill was declined.");
        Recheck();

        // Approval cannot authorize a record edited while its dialog was open.
        var vault = Store.Load();
        candidate = binding.RequireCurrent(vault);
        using var master = Store.Master(vault);
        ApplyPinCacheLifetime();
        Recheck();
        using var opened = OpenAuthorizedRecord(vault, candidate, master, lease, session, afterPinAuthorization: Recheck);
        Recheck();
        binding.RequireCurrent(Store.Load());
        if (opened.IsSecureNote || opened.PasswordUtf8.Length is 0 or > 16 * 1024 ||
            Encoding.UTF8.GetByteCount(opened.Username) > 1024)
            throw new InvalidOperationException("The selected credential cannot be filled by this browser version.");
        // Validate UTF-8 without producing an immutable password string.
        new UTF8Encoding(false, true).GetCharCount(opened.PasswordUtf8.Span);
        var material = new BrowserLoginMaterial(opened.Username, SecretBuffer.Copy(opened.PasswordUtf8.Span), binding);
        try
        {
            Recheck();
            return material;
        }
        catch { material.Dispose(); throw; }
    }
}

internal sealed record BrowserLoginApproval(string ClaimedOrigin, string Name, string Username);

// Contains only fields needed for one fill. No notes, MFA data or record PIN.
// The owner must revalidate Binding at the eventual guarded release point.
internal sealed class BrowserLoginMaterial(string username, SecretBuffer password, BrowserLoginBinding binding) : IDisposable
{
    internal string Username { get; } = username;
    internal SecretBuffer Password { get; } = password;
    internal BrowserLoginBinding Binding { get; } = binding;
    public void Dispose() => Password.Dispose();
}
