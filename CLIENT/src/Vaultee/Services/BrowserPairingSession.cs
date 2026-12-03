using System.Security.Cryptography;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

/// <summary>Runs one explicitly started Windows browser pairing ceremony.</summary>
internal static class BrowserPairingSession
{
    private static int pairingInProgress;

    internal static async Task RunAsync(BrowserDesktopIdentity identity, BrowserPairingStore trust,
        IReadOnlySet<string> allowedExtensionIds, bool development, Action<string> displayCode,
        Func<BrowserHello, CancellationToken, ValueTask<string?>> approve, CancellationToken cancellationToken,
        Action? requirePolicy = null)
    {
        if (allowedExtensionIds.Count == 0)
            throw new InvalidOperationException("No browser extension is authorized for this build.");
        if (Interlocked.CompareExchange(ref pairingInProgress, 1, 0) != 0)
            throw new InvalidOperationException("Another browser pairing is in progress.");

        try
        {
            CancellationToken ceremony = default;
            using var operation = SessionSecurity.BeginOperation(out CancellationToken session, publish =>
            {
                ceremony.ThrowIfCancellationRequested();
                requirePolicy?.Invoke();
                publish();
            });
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, session);
            lifetime.CancelAfter(TimeSpan.FromMinutes(2));
            ceremony = lifetime.Token;
            ceremony.ThrowIfCancellationRequested();

            using var secret = new SecretBuffer(16);
            RandomNumberGenerator.Fill(secret.Span);
            using var pipe = WindowsStatusPipe.CreateForCurrentSession(development);
            displayCode(PairingCode.Format(secret.Span));
            bool pending = false;
            try
            {
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    await pipe.WaitForConnectionAsync(ceremony).ConfigureAwait(false);
                    bool confirmed = false;
                    try
                    {
                        WindowsStatusPipe.RequireClientSession(pipe);
                        await StatusChannel.RespondAsync(pipe, identity.ExportPublicPoint(), hash => identity.SignResponderProof(hash), hello =>
                        {
                            if (!hello.IsPairing || !allowedExtensionIds.Contains(hello.ExtensionId))
                                return null;
                            requirePolicy?.Invoke();
                            return new BrowserAdmission(null, secret.Span.ToArray(), async (authenticated, token) =>
                            {
                                string? label = await approve(authenticated, token).ConfigureAwait(false);
                                if (label is null) return false;
                                token.ThrowIfCancellationRequested();
                                string profile = Hex(authenticated.ProfileId);
                                trust.BeginPairing(authenticated.ExtensionId, profile, Hex(authenticated.PublicPoint), label);
                                pending = true;
                                return true;
                            }, (authenticated, token) =>
                            {
                                token.ThrowIfCancellationRequested();
                                trust.CommitPairing(Hex(authenticated.ProfileId));
                                pending = false;
                            }, () =>
                            {
                                // A code cannot be used again after key confirmation.
                                secret.Span.Clear();
                                confirmed = true;
                            });
                        }, ceremony).ConfigureAwait(false);
                        return;
                    }
                    catch (Exception error) when (!ceremony.IsCancellationRequested && !confirmed &&
                        error is (IOException or InvalidDataException or CryptographicException or OperationCanceledException))
                    {
                        // No approval or peer state exists at this point.
                        if (!pipe.IsConnected) throw;
                        pipe.Disconnect();
                    }
                }
                throw new InvalidOperationException("Browser pairing attempts were exhausted.");
            }
            finally
            {
                if (pending) trust.CancelPairing();
            }
        }
        finally { Volatile.Write(ref pairingInProgress, 0); }
    }

    private static string Hex(byte[] value) => Convert.ToHexString(value).ToLowerInvariant();

    internal static async Task ServeStatusAsync(BrowserDesktopIdentity identity, BrowserPairingStore trust,
        IReadOnlySet<string> allowedExtensionIds, bool development, CancellationToken cancellationToken,
        Action? requirePolicy = null, AppController? controller = null, string? pairedVaultId = null,
        Func<string, bool>? tryAdmitPeer = null)
    {
        if (controller is not null && pairedVaultId is null)
            throw new ArgumentException("The paired vault is required for browser lookup.", nameof(pairedVaultId));
        using var operation = SessionSecurity.BeginOperation(out CancellationToken session);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, session);
        lifetime.CancelAfter(TimeSpan.FromMinutes(2));
        using var pipe = WindowsStatusPipe.CreateForCurrentSession(development);
        await pipe.WaitForConnectionAsync(lifetime.Token).ConfigureAwait(false);
        WindowsStatusPipe.RequireClientSession(pipe);
        BrowserLoginSelection? selection = null;
        BrowserPeerAuthorization? authorization = null;
        try
        {
            await StatusChannel.RespondAsync(pipe, identity.ExportPublicPoint(), hash => identity.SignResponderProof(hash), hello =>
            {
                if (hello.IsPairing || !allowedExtensionIds.Contains(hello.ExtensionId))
                    return null;
                requirePolicy?.Invoke();
                var peer = trust.FindAuthorized(hello.ExtensionId, Hex(hello.ProfileId));
                if (peer is null) return null;
                if (tryAdmitPeer is not null && !tryAdmitPeer(peer.ProfileId)) return null;
                authorization = trust.AcquireAuthorization(peer.ExtensionId, peer.ProfileId, peer.PublicKey);
                selection = controller is null ? null : AppController.CreateBrowserSelection(pairedVaultId!, lifetime.Token);
                void RequirePeer(CancellationToken token)
                {
                    token.ThrowIfCancellationRequested();
                    authorization.RequireActive();
                    requirePolicy?.Invoke();
                    if (trust.FindAuthorized(hello.ExtensionId, Hex(hello.ProfileId))?.PublicKey != peer.PublicKey)
                        throw new InvalidOperationException("The browser authorization changed.");
                }
                return new BrowserAdmission(Convert.FromHexString(peer.PublicKey), null, LookupLogins: selection is null ? null :
                    (request, token) =>
                    {
                        RequirePeer(token);
                        var context = new BrowserLoginContext(request.TabId, 0, request.DocumentId, request.Origin);
                        var matches = controller!.FindBrowserLogins(selection, context);
                        RequirePeer(token);
                        return ValueTask.FromResult<IReadOnlyList<LoginLookupChoice>>(matches.Select(match =>
                            new LoginLookupChoice(match.Handle, match.Name, match.Username)).ToArray());
                    }, SelectLogin: selection is null ? null : (request, token) =>
                    {
                        RequirePeer(token);
                        var context = new BrowserLoginContext(request.Context.TabId, 0,
                            request.Context.DocumentId, request.Context.Origin);
                        controller!.ValidateBrowserSelection(selection, request.Handle, context);
                        RequirePeer(token);
                        return ValueTask.CompletedTask;
                    }, AuthorizationLifetime: authorization.Token);
            }, lifetime.Token).ConfigureAwait(false);
        }
        finally { selection?.Invalidate(); authorization?.Dispose(); }
    }

}
