using System.Security.Cryptography;
using System.Text;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

public sealed partial class AppController
{
    // Prepared Phase 3 authorizers. There is deliberately no browser-command
    // route to these methods: the product responder opts into no Phase 3
    // command until the independent protocol and release-path reviews pass.
    // The UI owner must hold the process secret-operation lease through
    // encryption and cleanup, and marshal confirmation/review/PIN work onto
    // the desktop UI thread. Only synthetic tests call these directly.

    internal SecretBuffer AuthorizeBrowserGenerate(BrowserGenerateRequest request,
        SecretOperationLease.Lease lease, BrowserPasswordStaging staging,
        Func<BrowserGenerateApproval, bool> confirm, Action requirePeerAuthorization,
        CancellationToken authorization)
    {
        ArgumentNullException.ThrowIfNull(confirm);
        ArgumentNullException.ThrowIfNull(requirePeerAuthorization);
        request.Context.RequireValid();
        using var guard = SessionSecurity.BeginOperation(out var session);
        void Recheck()
        {
            session.ThrowIfCancellationRequested();
            requirePeerAuthorization();
            SecretActionContext.Check();
            session.ThrowIfCancellationRequested();
        }
        Recheck();
        if (request.Length is < 12 or > 128 || (request.ClassMask & 0b1111) == 0 || (request.ClassMask & 0b11110000) != 0)
            throw new InvalidDataException("Invalid browser generation policy.");
        if (!confirm(new BrowserGenerateApproval(request.Context.Origin, request.Length, request.ClassMask)))
            throw new OperationCanceledException("The browser generation was declined.");
        Recheck();
        // The existing desktop generator returns a managed string; the copy
        // below is the owned buffer, with the same GC-lifetime exposure as
        // the desktop Generate button today. No vault access or record PIN.
        string generated = PasswordGenerator.Generate(new GeneratorOptions(request.Length,
            (request.ClassMask & 1) != 0, (request.ClassMask & 2) != 0,
            (request.ClassMask & 4) != 0, (request.ClassMask & 8) != 0));
        byte[] utf8 = Encoding.UTF8.GetBytes(generated);
        try
        {
            var material = SecretBuffer.Copy(utf8);
            try
            {
                string vaultId = Store.Load().Identity.VaultId;
                Recheck();
                var binding = new BrowserStagingBinding(vaultId, request.Context.Origin,
                    request.Context.TabId, request.Context.DocumentId, null, 0, null,
                    session, authorization);
                if (!staging.TryStage(material, binding))
                    throw new InvalidOperationException("A generated password is already staged.");
                Recheck();
                return material;
            }
            catch { material.Dispose(); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(utf8); }
    }

    // Returns 0 saved, 1 duplicate (run lookup to reselect for update), or 2
    // refused after review. Decline, lock, and peer loss throw and close.
    internal byte AuthorizeBrowserSave(BrowserSaveRequest request,
        SecretOperationLease.Lease lease, Func<BrowserSaveProposal, SecretInput?> review,
        Action requirePeerAuthorization)
    {
        ArgumentNullException.ThrowIfNull(review);
        ArgumentNullException.ThrowIfNull(requirePeerAuthorization);
        request.Context.RequireValid();
        using var guard = SessionSecurity.BeginOperation(out var session);
        void Recheck()
        {
            session.ThrowIfCancellationRequested();
            requirePeerAuthorization();
            SecretActionContext.Check();
            session.ThrowIfCancellationRequested();
        }
        Recheck();
        var proposal = new BrowserSaveProposal(request.Context.Origin, request.Name, request.Username);
        SecretInput? input = review(proposal);
        if (input is null) throw new OperationCanceledException("The browser save was declined.");
        try
        {
            Recheck();
            if (input.IsSecureNote || string.IsNullOrWhiteSpace(input.Name) ||
                Encoding.UTF8.GetByteCount(input.Name) > 256 ||
                Encoding.UTF8.GetByteCount(input.Username) > 1024 ||
                input.Name.Any(char.IsControl) || input.Username.Any(char.IsControl) ||
                !string.Equals(BrowserOrigin.FromUrl(input.Url), input.Url, StringComparison.Ordinal) ||
                input.PasswordUtf8.Span.Length is 0 or > 16 * 1024)
                return 2;
            var vault = Store.Load();
            bool duplicate = vault.Records.Any(record => record.Metadata.RecordType is null &&
                string.Equals(BrowserOrigin.FromUrl(record.Metadata.Url), input.Url, StringComparison.Ordinal) &&
                string.Equals(record.Metadata.Username, input.Username, StringComparison.Ordinal));
            if (duplicate) return 1;
            Recheck();
            StageSave(input);
            Recheck();
            return 0;
        }
        finally { input.Clear(); }
    }

    // Returns 0 updated, 1 stale (reselect), or 2 refused after review.
    // Decline, lock, and peer loss throw and close. Retried request IDs
    // within the live session succeed idempotently without a second write.
    // The opaque lookup handle is consumed exactly once; its desktop-side
    // binding supplies the vault/record/version/seal for every check.
    internal byte AuthorizeBrowserUpdate(BrowserLoginSelection selection, BrowserUpdateRequest request,
        SecretOperationLease.Lease lease, BrowserCompletedUpdates completed,
        Func<BrowserUpdateProposal, SecretInput?> review, Action requirePeerAuthorization)
    {
        ArgumentNullException.ThrowIfNull(review);
        ArgumentNullException.ThrowIfNull(requirePeerAuthorization);
        request.Context.RequireValid();
        var loginContext = new BrowserLoginContext(request.Context.TabId, 0,
            request.Context.DocumentId, request.Context.Origin);
        string idHex = Convert.ToHexString(request.Id).ToLowerInvariant();
        using var guard = SessionSecurity.BeginOperation(out var session);
        void Recheck()
        {
            selection.RequireSession(session);
            requirePeerAuthorization();
            SecretActionContext.Check();
            selection.RequireSession(session);
        }
        Recheck();
        if (completed.Contains(idHex)) return 0;
        selection.RequireSession(session);
        BrowserLoginBinding binding;
        try
        {
            binding = selection.Consume(request.Handle, loginContext);
        }
        catch (InvalidOperationException) { return 1; }
        CredentialFile candidate;
        try
        {
            candidate = binding.RequireCurrent(Store.Load());
        }
        catch (InvalidOperationException) { return 1; }
        Recheck();
        var proposal = new BrowserUpdateProposal(request.Context.Origin, candidate.Metadata.Name,
            candidate.Metadata.Username, candidate.RecordId, candidate.RecordVersion);
        SecretInput? input = review(proposal);
        if (input is null) throw new OperationCanceledException("The browser update was declined.");
        try
        {
            Recheck();
            if (input.IsSecureNote || input.RecordId != binding.RecordId ||
                Encoding.UTF8.GetByteCount(input.Username) > 1024 ||
                input.Username.Any(char.IsControl) ||
                input.PasswordUtf8.Span.Length is 0 or > 16 * 1024 ||
                input.PinUtf8.Span.Length == 0)
                return 2;
            // Approval cannot authorize a record edited while its dialog was open.
            try
            {
                candidate = binding.RequireCurrent(Store.Load());
            }
            catch (InvalidOperationException) { return 1; }
            using var master = Store.Master(Store.Load());
            ApplyPinCacheLifetime();
            Recheck();
            using var opened = OpenAuthorizedRecord(Store.Load(), candidate, master, lease, session, afterPinAuthorization: Recheck);
            opened.Dispose();
            Recheck();
            try
            {
                StageSave(input, expectedRecordSeal: binding.Seal);
            }
            catch (InvalidOperationException)
            {
                // Distinguish a lost compare-and-swap race from other storage
                // failures by re-verifying the seal on a fresh snapshot.
                try
                {
                    binding.RequireCurrent(Store.Load());
                }
                catch (InvalidOperationException) { return 1; }
                throw;
            }
            Recheck();
            completed.TryComplete(idHex);
            return 0;
        }
        finally { input.Clear(); }
    }
}

internal sealed record BrowserGenerateApproval(string ClaimedOrigin, int Length, byte ClassMask);
internal sealed record BrowserSaveProposal(string ClaimedOrigin, string Name, string Username);
internal sealed record BrowserUpdateProposal(string ClaimedOrigin, string Name, string Username, string RecordId, ulong RecordVersion);
