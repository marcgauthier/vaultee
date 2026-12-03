using System.Runtime.Versioning;
using System.Security.Cryptography;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class BrowserPairingStoreTests
{
    private const string Vault = "9234567890abcdef1234567890abcdef";
    private static readonly string Installation = new('a', 64);
    private const string Peer = "1234567890abcdef1234567890abcdef";
    private const string Extension = "abcdefghijklmnopabcdefghijklmnop";

    internal static void Register()
    {
        if (!OperatingSystem.IsWindows()) return;
        Add("dpapi-authorized-and-revoked-across-restart", Persistence);
        Add("pending-across-restart-has-no-approval", InterruptedPairing);
        Add("approval-requires-current-session", SessionApproval);
        Add("canceled-approval-can-be-replaced", CancelApproval);
        Add("pending-approval-expires-at-publication", ExpiredApproval);
        Add("malformed-or-wrong-scope-fails-closed", InvalidState);
        Add("failed-revocation-disables-live-and-reopened-store", FailedRevocation);
        Add("failed-revocation-intent-still-blocks-reopen", FailedRevocationIntent);
        Add("unclean-close-refuses-previous-authorized-peers", UncleanClose);
        Add("explicit-reset-clears-failed-revocation-and-all-peers", ResetTrust);
        Add("second-owner-cannot-open-store", ExclusiveOwnership);
        Add("reject-existing-unrestricted-directory", UnrestrictedDirectory);
        Add("revoke-all-discards-outstanding-approval", RevokeAll);
        Add("bound-live-authorization-count-and-identity", LiveAuthorizations);
        Add("individual-revocation-and-session-cancel", LiveRevocation);
        Add("callback-fault-cannot-prevent-durable-revocation", AuthorizationCallbackFault);
        Add("failed-revocation-invalidates-all-live-sessions", FailedLiveRevocation);
        Add("store-close-invalidates-live-authorization", StoreCloseAuthorization);
    }

    private static void Add(string name, Action<string> test) => TestRunner.Add("browser-trust/" + name, () => InDirectory(test));

    private static void InDirectory(Action<string> run)
    {
        string root = Path.Combine(Path.GetTempPath(), "vaultee-browser-trust-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try { run(Path.Combine(root, "browser-integration")); }
        finally { Directory.Delete(root, recursive: true); }
    }

    private static string PublicKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECPoint point = key.ExportParameters(false).Q;
        return Convert.ToHexString([4, .. point.X!, .. point.Y!]).ToLowerInvariant();
    }

    private static SecretActionContext Guard(CancellationToken token) => new(token, action =>
    {
        token.ThrowIfCancellationRequested();
        action();
    });

    [SupportedOSPlatform("windows")]
    private static void Authorize(BrowserPairingStore store, string pin)
    {
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        store.BeginPairing(Extension, Peer, pin, "Synthetic browser");
        store.CommitPairing(Peer);
    }

    [SupportedOSPlatform("windows")]
    private static void Persistence(string path)
    {
        string pin = PublicKey();
        using (var store = new BrowserPairingStore(path, Vault, Installation))
        {
            Assert.Null(store.FindAuthorized(Extension, Peer));
            Authorize(store, pin);
            Assert.Equal(pin, store.FindAuthorized(Extension, Peer)?.PublicKey);
            Assert.Null(store.FindAuthorized(new string('p', 32), Peer));
        }
        using (var reopened = new BrowserPairingStore(path, Vault, Installation))
        {
            Assert.Equal(BrowserPeerStatus.Authorized, reopened.FindAuthorized(Extension, Peer)?.Status);
            reopened.Revoke(Peer);
        }
        using var revoked = new BrowserPairingStore(path, Vault, Installation);
        Assert.Null(revoked.FindAuthorized(Extension, Peer));
        Assert.Equal(BrowserPeerStatus.Revoked, revoked.GetPeers().Single().Status);
        Assert.False(File.Exists(Path.Combine(path, "peers.dat.previous")), "A rollback snapshot was created.");
    }

    [SupportedOSPlatform("windows")]
    private static void InterruptedPairing(string path)
    {
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        string pin = PublicKey();
        using (var first = new BrowserPairingStore(path, Vault, Installation))
        {
            first.BeginPairing(Extension, Peer, pin, "Pending profile");
            Assert.Null(first.FindAuthorized(Extension, Peer));
            Assert.Throws<InvalidOperationException>(() => first.BeginPairing(Extension, Peer, pin, "Second request"));
        }
        using var reopened = new BrowserPairingStore(path, Vault, Installation);
        Assert.Equal(BrowserPeerStatus.Pending, reopened.GetPeers().Single().Status);
        Assert.Null(reopened.FindAuthorized(Extension, Peer));
        Assert.Throws<InvalidOperationException>(() => reopened.CommitPairing(Peer));
        reopened.BeginPairing(Extension, Peer, pin, "Explicit re-pairing");
        reopened.CommitPairing(Peer);
        Assert.Equal(pin, reopened.FindAuthorized(Extension, Peer)?.PublicKey);
    }

    [SupportedOSPlatform("windows")]
    private static void SessionApproval(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        string pin = PublicKey();
        Assert.Throws<InvalidOperationException>(() => store.BeginPairing(Extension, Peer, pin, "No guard"));
        using (var oldSession = new CancellationTokenSource())
        using (Guard(oldSession.Token))
        {
            store.BeginPairing(Extension, Peer, pin, "Before lock");
            oldSession.Cancel();
            Assert.Throws<OperationCanceledException>(() => store.CommitPairing(Peer));
        }
        using var nextSession = new CancellationTokenSource();
        using var scope = Guard(nextSession.Token);
        Assert.Throws<InvalidOperationException>(() => store.CommitPairing(Peer));
        Assert.Null(store.FindAuthorized(Extension, Peer));
    }

    [SupportedOSPlatform("windows")]
    private static void CancelApproval(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        string pin = PublicKey();
        store.BeginPairing(Extension, Peer, pin, "Before cancellation");
        store.CancelPairing();
        Assert.Equal(0, store.GetPeers().Count);
        Assert.Throws<InvalidOperationException>(() => store.CommitPairing(Peer));
        store.BeginPairing(Extension, Peer, pin, "New approval");
        store.CommitPairing(Peer);
        Assert.Equal(pin, store.FindAuthorized(Extension, Peer)?.PublicKey);
    }

    [SupportedOSPlatform("windows")]
    private static void InvalidState(string path)
    {
        using (var store = new BrowserPairingStore(path, Vault, Installation)) Authorize(store, PublicKey());
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Peer, Installation));
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Vault, new string('b', 64)));
        using (var store = new BrowserPairingStore(path, Vault, Installation))
            Assert.NotNull(store.FindAuthorized(Extension, Peer));
        File.WriteAllBytes(Path.Combine(path, "peers.dat"), [1, 2, 3]);
        Assert.Throws<CryptographicException>(() => new BrowserPairingStore(path, Vault, Installation));
    }

    [SupportedOSPlatform("windows")]
    private static void FailedRevocation(string path)
    {
        using (var store = new BrowserPairingStore(path, Vault, Installation))
        {
            Authorize(store, PublicKey());
            int publications = 0;
            LocalVaultStore.PublicationFaultForTests = stage =>
            {
                if (stage == "publish" && ++publications == 2) throw new IOException("Synthetic commit failure.");
            };
            try { Assert.Throws<IOException>(() => store.Revoke(Peer)); }
            finally { LocalVaultStore.PublicationFaultForTests = null; }
            Assert.Throws<InvalidOperationException>(() => store.FindAuthorized(Extension, Peer));
        }
        Assert.True(File.Exists(Path.Combine(path, "revocation.incomplete")), "Revocation intent was not persisted.");
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Vault, Installation));
    }

    [SupportedOSPlatform("windows")]
    private static void FailedRevocationIntent(string path)
    {
        using (var store = new BrowserPairingStore(path, Vault, Installation))
        {
            Authorize(store, PublicKey());
            LocalVaultStore.PublicationFaultForTests = stage =>
            {
                if (stage == "write") throw new IOException("Synthetic unavailable storage.");
            };
            try { Assert.Throws<IOException>(() => store.Revoke(Peer)); }
            finally { LocalVaultStore.PublicationFaultForTests = null; }
            Assert.Throws<InvalidOperationException>(() => store.FindAuthorized(Extension, Peer));
        }
        Assert.False(File.Exists(Path.Combine(path, "revocation.incomplete")), "The fault did not prevent intent publication.");
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Vault, Installation));
    }

    [SupportedOSPlatform("windows")]
    private static void UncleanClose(string path)
    {
        using (var store = new BrowserPairingStore(path, Vault, Installation)) Authorize(store, PublicKey());
        File.WriteAllBytes(Path.Combine(path, "owner.lock"), [1]);
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Vault, Installation));
    }

    [SupportedOSPlatform("windows")]
    private static void ResetTrust(string path)
    {
        using (var store = new BrowserPairingStore(path, Vault, Installation))
        {
            Authorize(store, PublicKey());
            LocalVaultStore.PublicationFaultForTests = stage =>
            {
                if (stage == "write") throw new IOException("Synthetic unavailable storage.");
            };
            try { Assert.Throws<IOException>(() => store.Revoke(Peer)); }
            finally { LocalVaultStore.PublicationFaultForTests = null; }
        }
        Assert.Throws<InvalidOperationException>(() => BrowserPairingStore.Reset(path, Vault, Installation));
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        string rotatedIdentity = new('b', 64);
        BrowserPairingStore.Reset(path, Vault, rotatedIdentity);
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Vault, Installation));
        using var reopened = new BrowserPairingStore(path, Vault, rotatedIdentity);
        Assert.Equal(0, reopened.GetPeers().Count);
    }

    [SupportedOSPlatform("windows")]
    private static void ExclusiveOwnership(string path)
    {
        using var first = new BrowserPairingStore(path, Vault, Installation);
        Assert.Throws<IOException>(() => new BrowserPairingStore(path, Vault, Installation));
    }

    [SupportedOSPlatform("windows")]
    private static void UnrestrictedDirectory(string path)
    {
        Directory.CreateDirectory(path);
        Assert.Throws<InvalidDataException>(() => new BrowserPairingStore(path, Vault, Installation));
    }

    [SupportedOSPlatform("windows")]
    private static void ExpiredApproval(string path)
    {
        var clock = new ManualTime();
        using var store = new BrowserPairingStore(path, Vault, Installation, new WindowsDpapiProtector(), clock);
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        string pin = PublicKey();
        store.BeginPairing(Extension, Peer, pin, "Expiring approval");
        LocalVaultStore.PublicationFaultForTests = stage =>
        {
            if (stage == "publish") clock.Advance(TimeSpan.FromMinutes(2));
        };
        try { Assert.Throws<InvalidOperationException>(() => store.CommitPairing(Peer)); }
        finally { LocalVaultStore.PublicationFaultForTests = null; }
        Assert.Null(store.FindAuthorized(Extension, Peer));
        store.BeginPairing(Extension, Peer, pin, "Fresh approval");
        store.CommitPairing(Peer);
        Assert.NotNull(store.FindAuthorized(Extension, Peer));
    }

    [SupportedOSPlatform("windows")]
    private static void RevokeAll(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        Authorize(store, PublicKey());
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        store.BeginPairing(Extension, Vault, PublicKey(), "Other browser");
        store.RevokeAll();
        Assert.Null(store.FindAuthorized(Extension, Peer));
        Assert.Equal(BrowserPeerStatus.Revoked, store.GetPeers().Single().Status);
        Assert.Throws<InvalidOperationException>(() => store.CommitPairing(Vault));
    }

    [SupportedOSPlatform("windows")]
    private static void LiveAuthorizations(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        string pin = PublicKey();
        Authorize(store, pin);
        Assert.Throws<InvalidOperationException>(() => store.AcquireAuthorization(Extension, Peer, pin));
        using var session = new CancellationTokenSource();
        using var guard = Guard(session.Token);
        Assert.Throws<InvalidOperationException>(() => store.AcquireAuthorization(Extension, Peer, PublicKey()));
        var scopes = new List<BrowserPeerAuthorization>();
        try
        {
            for (int i = 0; i < 8; i++) scopes.Add(store.AcquireAuthorization(Extension, Peer, pin));
            Assert.Throws<InvalidOperationException>(() => store.AcquireAuthorization(Extension, Peer, pin));
            Assert.True(store.WithAuthorization(scopes[0], peer => peer.PublicKey == pin), "The pinned authorization was not available.");
            scopes[0].Dispose();
            scopes.Add(store.AcquireAuthorization(Extension, Peer, pin));
        }
        finally { foreach (var scope in scopes) scope.Dispose(); }
    }

    [SupportedOSPlatform("windows")]
    private static void LiveRevocation(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        string first = PublicKey(), second = PublicKey(), profile = new('b', 32);
        Authorize(store, first);
        using var session = new CancellationTokenSource();
        using var guard = Guard(session.Token);
        store.BeginPairing(Extension, profile, second, "Second browser");
        store.CommitPairing(profile);
        using var a = store.AcquireAuthorization(Extension, Peer, first);
        using var b = store.AcquireAuthorization(Extension, profile, second);
        store.Revoke(Peer);
        Assert.True(a.Token.IsCancellationRequested, "Revocation left its browser session live.");
        Assert.False(b.Token.IsCancellationRequested, "Individual revocation canceled another browser.");
        Assert.Throws<OperationCanceledException>(() => store.WithAuthorization(a, _ => true));
        Assert.True(store.WithAuthorization(b, _ => true), "Another paired browser lost authorization.");
        session.Cancel();
        Assert.True(b.Token.IsCancellationRequested, "Session cancellation did not invalidate browser authority.");
        Assert.Throws<OperationCanceledException>(b.RequireActive);
    }

    [SupportedOSPlatform("windows")]
    private static void AuthorizationCallbackFault(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        string pin = PublicKey();
        Authorize(store, pin);
        using var session = new CancellationTokenSource();
        using var guard = Guard(session.Token);
        using var first = store.AcquireAuthorization(Extension, Peer, pin);
        using var second = store.AcquireAuthorization(Extension, Peer, pin);
        bool denied = false;
        using var callback = first.Token.Register(() =>
        {
            try { using var unexpected = store.AcquireAuthorization(Extension, Peer, pin); }
            catch (InvalidOperationException) { denied = true; }
            second.Dispose();
            throw new InvalidOperationException("Synthetic callback failure.");
        });
        store.Revoke(Peer);
        Assert.True(denied, "A callback acquired fresh authority during revocation.");
        Assert.True(first.Token.IsCancellationRequested && second.Token.IsCancellationRequested, "A callback prevented cancellation.");
        Assert.Null(store.FindAuthorized(Extension, Peer));
        Assert.Equal(BrowserPeerStatus.Revoked, store.GetPeers().Single().Status);
    }

    [SupportedOSPlatform("windows")]
    private static void FailedLiveRevocation(string path)
    {
        using var store = new BrowserPairingStore(path, Vault, Installation);
        string first = PublicKey(), second = PublicKey(), profile = new('b', 32);
        Authorize(store, first);
        using var session = new CancellationTokenSource();
        using var guard = Guard(session.Token);
        store.BeginPairing(Extension, profile, second, "Second browser");
        store.CommitPairing(profile);
        using var a = store.AcquireAuthorization(Extension, Peer, first);
        using var b = store.AcquireAuthorization(Extension, profile, second);
        LocalVaultStore.PublicationFaultForTests = stage => { if (stage == "write") throw new IOException("Synthetic storage failure."); };
        try { Assert.Throws<IOException>(() => store.Revoke(Peer)); }
        finally { LocalVaultStore.PublicationFaultForTests = null; }
        Assert.True(a.Token.IsCancellationRequested && b.Token.IsCancellationRequested, "A failed revocation left live browser authority.");
        Assert.Throws<InvalidOperationException>(() => store.WithAuthorization(b, _ => true));
    }

    [SupportedOSPlatform("windows")]
    private static void StoreCloseAuthorization(string path)
    {
        var store = new BrowserPairingStore(path, Vault, Installation);
        string pin = PublicKey();
        Authorize(store, pin);
        using var session = new CancellationTokenSource();
        using var guard = Guard(session.Token);
        using var authorization = store.AcquireAuthorization(Extension, Peer, pin);
        store.Dispose();
        Assert.True(authorization.Token.IsCancellationRequested, "Closing the trust store left authority live.");
        Assert.Throws<ObjectDisposedException>(() => store.WithAuthorization(authorization, _ => true));
    }

    private sealed class ManualTime : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(ticks);
        internal void Advance(TimeSpan delta) => ticks += delta.Ticks;
    }
}
