using System.Security.Cryptography;
using System.Text;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

internal sealed record BrowserLoginContext(int TabId, int FrameId, string DocumentId, string Origin)
{
    internal void RequireValid()
    {
        if (TabId < 0 || FrameId != 0 || DocumentId is not { Length: > 0 and <= 64 } ||
            DocumentId.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-') ||
            Origin is null || !string.Equals(BrowserOrigin.FromUrl(Origin), Origin, StringComparison.Ordinal))
            throw new InvalidDataException("Invalid browser login context.");
    }
}

internal sealed record BrowserLoginChoice(string Handle, string Name, string Username);

// A fresh instance belongs to one authenticated peer and channel. Only the
// channel owner should retain it. It operates on verified Store.Load snapshots.
internal sealed class BrowserLoginSelection(string pairedVaultId, CancellationToken session, TimeProvider? clock = null,
    CancellationToken connection = default)
{
    private const int MaxChoices = 20;
    private static readonly TimeSpan HandleLifetime = TimeSpan.FromSeconds(60);
    private readonly object gate = new();
    private readonly TimeProvider clock = clock ?? TimeProvider.System;
    private readonly Dictionary<string, BrowserLoginBinding> handles = new(StringComparer.Ordinal);
    private BrowserLoginContext? context;
    private long issued;

    internal void RequireSession(CancellationToken expected)
    {
        if (session != expected) throw new InvalidOperationException("The browser login selection belongs to a different session.");
        session.ThrowIfCancellationRequested();
        connection.ThrowIfCancellationRequested();
    }

    internal IReadOnlyList<BrowserLoginChoice> Find(LocalVaultSnapshot vault, BrowserLoginContext request)
    {
        request.RequireValid();
        lock (gate)
        {
            handles.Clear();
            context = null;
            RequireSession(session);
            if (vault.Identity.VaultId != pairedVaultId)
                throw new InvalidOperationException("The paired vault is no longer open.");
            var matching = vault.Records.Where(record => IsEligible(vault, record, request.Origin))
                .OrderBy(record => record.Metadata.Name, StringComparer.Ordinal)
                .ThenBy(record => record.RecordId, StringComparer.Ordinal)
                .Take(MaxChoices);
            var choices = new List<BrowserLoginChoice>(MaxChoices);
            foreach (var record in matching)
            {
                RequireSession(session);
                string handle = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                handles.Add(handle, new BrowserLoginBinding(vault.Identity.VaultId, record.RecordId, record.RecordVersion,
                    LocalVaultStore.CopyHash(record), request, session, connection));
                choices.Add(new BrowserLoginChoice(handle, record.Metadata.Name, record.Metadata.Username));
            }
            RequireSession(session);
            issued = clock.GetTimestamp();
            context = request;
            return choices;
        }
    }

    internal BrowserLoginBinding Consume(string handle, BrowserLoginContext request)
    {
        request.RequireValid();
        lock (gate)
        {
            RequireSession(session);
            if (handle is not { Length: 32 } || context != request || clock.GetElapsedTime(issued) >= HandleLifetime ||
                !handles.Remove(handle, out var binding))
                throw new InvalidOperationException("The browser login selection expired or is no longer valid.");

            // A lookup authorizes selecting at most one specific record.
            handles.Clear();
            context = null;
            return binding;
        }
    }

    // Validates without consuming, for the review-gate selection path. The
    // future reviewed dispatcher consumes the handle exactly once when it
    // authorizes the fill; peeking here avoids consume-then-authorize
    // double handling. The connection still invalidates all handles on exit.
    internal BrowserLoginBinding Peek(string handle, BrowserLoginContext request)
    {
        request.RequireValid();
        lock (gate)
        {
            RequireSession(session);
            if (handle is not { Length: 32 } || context != request || clock.GetElapsedTime(issued) >= HandleLifetime ||
                !handles.TryGetValue(handle, out var binding))
                throw new InvalidOperationException("The browser login selection expired or is no longer valid.");
            return binding;
        }
    }

    internal void Invalidate()
    {
        lock (gate)
        {
            handles.Clear();
            context = null;
        }
    }

    internal static bool IsEligible(LocalVaultSnapshot vault, CredentialFile record, string origin) =>
        record.Metadata.RecordType is null && record.Signature is { } signature && !vault.RevokedKeys.Contains(signature.KeyId) &&
        Encoding.UTF8.GetByteCount(record.Metadata.Name) <= 256 && Encoding.UTF8.GetByteCount(record.Metadata.Username) <= 1024 &&
        !record.Metadata.Name.Any(char.IsControl) && !record.Metadata.Username.Any(char.IsControl) &&
        string.Equals(BrowserOrigin.FromUrl(record.Metadata.Url), origin, StringComparison.Ordinal);
}

internal sealed record BrowserLoginBinding(string VaultId, string RecordId, ulong RecordVersion, string Seal,
    BrowserLoginContext Context, CancellationToken Session, CancellationToken Connection)
{
    internal CredentialFile RequireCurrent(LocalVaultSnapshot vault)
    {
        Session.ThrowIfCancellationRequested();
        Connection.ThrowIfCancellationRequested();
        if (vault.Identity.VaultId != VaultId || vault.Records.SingleOrDefault(record => record.RecordId == RecordId) is not { } candidate ||
            candidate.RecordVersion != RecordVersion || !BrowserLoginSelection.IsEligible(vault, candidate, Context.Origin) ||
            LocalVaultStore.CopyHash(candidate) != Seal)
            throw new InvalidOperationException("The selected browser login changed. Look up the site again.");
        Session.ThrowIfCancellationRequested();
        Connection.ThrowIfCancellationRequested();
        return candidate;
    }
}
