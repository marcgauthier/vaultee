using Vaultee.BrowserProtocol;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

// Prepared pipeline, called only by synthetic tests until independent review.
// The public channel responder still unconditionally returns REVIEW_REQUIRED.
internal static class BrowserFillDispatcher
{
    internal static async Task RunAsync(AppController controller, BrowserPairingStore trust,
        BrowserPeerAuthorization authorization, BrowserLoginSelection selection, LoginSelectionRequest request,
        BrowserResponseProtector protector, BrowserUiDispatcher ui,
        Func<BrowserLoginApproval, CancellationToken, bool> confirm, Action requirePolicy,
        Stream transport, CancellationToken connection)
    {
        try
        {
            using var operation = SessionSecurity.BeginOperation(out var session);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(session, connection, authorization.Token);
            lifetime.CancelAfter(TimeSpan.FromMinutes(2));
            var token = lifetime.Token;
            void Check()
            {
                session.ThrowIfCancellationRequested();
                connection.ThrowIfCancellationRequested();
                authorization.RequireActive();
                token.ThrowIfCancellationRequested();
                requirePolicy();
            }
            void CheckPeer() => trust.WithAuthorization(authorization, _ => { Check(); return true; });
            CheckPeer();
            var context = new BrowserLoginContext(request.Context.TabId, 0, request.Context.DocumentId, request.Context.Origin);
            context.RequireValid();
            using var lease = await controller.Lease.AcquireAsync(token).ConfigureAwait(false);
            BrowserLoginBinding binding;
            BrowserEncryptedFrame frame;
            using (var material = await ui.InvokeAsync(uiToken => controller.AuthorizeBrowserLogin(selection,
                request.Handle, context, lease, approval => confirm(approval, uiToken), CheckPeer), token).ConfigureAwait(false))
            {
                CheckPeer();
                binding = material.Binding;
                using var payload = new SecretBuffer(LoginFillWire.EncodedLength(material.Username, material.Password.Span));
                LoginFillWire.EncodeResponse(request, material.Username, material.Password.Span, payload.Span);
                frame = protector.Protect(payload.Span);
            }
            using (frame)
            using (var delivery = new BrowserSecretDelivery(session, connection, authorization: authorization.Token))
            {
                // Trust -> vault storage -> session gate. Never load storage or
                // reenter the trust store from the admission predicate.
                bool admitted = trust.WithAuthorization(authorization, _ => controller.Store.WithVerifiedSnapshot(snapshot =>
                    delivery.TryAdmit(frame, () => { Check(); binding.RequireCurrent(snapshot); Check(); })));
                if (!admitted) throw new OperationCanceledException("The browser fill context ended.");
                await delivery.WriteOnceAsync(transport).ConfigureAwait(false);
            }
        }
        catch
        {
            transport.Dispose();
            throw;
        }
    }
}
