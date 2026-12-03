using System.IO.Pipes;
using System.Numerics;
using System.Security.Cryptography;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserPairingSessionTests
{
    private const string Vault = "9234567890abcdef1234567890abcdef";
    private const string Profile = "1234567890abcdef1234567890abcdef";
    private const string Extension = "abcdefghijklmnopabcdefghijklmnop";

    internal static void Register()
    {
        TestRunner.Add("browser-trust/desktop-lock-wins-pairing-publication", DesktopLockWins);
        TestRunner.Add("browser-trust/complete-desktop-pairing-over-local-pipe", () => PairOverPipe(decline: false));
        TestRunner.Add("browser-trust/desktop-decline-never-publishes-peer", () => PairOverPipe(decline: true));
        TestRunner.Add("browser-trust/desktop-lock-closes-browser-listener", LockClosesListener);
        TestRunner.Add("browser-trust/paired-encrypted-lookup-uses-verified-vault", () => EncryptedLookup());
        TestRunner.Add("browser-trust/revoke-after-lookup-denies-selection", () => EncryptedLookup("revoke"));
        TestRunner.Add("browser-trust/lock-after-lookup-denies-selection", () => EncryptedLookup("lock"));
    }

    private static void EncryptedLookup(string? transition = null)
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("The desktop lookup test requires an interactive Windows session.");
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        fixture.Add("Demo");
        fixture.Controller.PinPrompt = _ => throw new InvalidOperationException("Lookup requested a record PIN.");
        using var operation = SessionSecurity.BeginOperation();
        string directory = Path.Combine(fixture.DirectoryPath, "browser-integration");
        string vaultId = fixture.Controller.Store.Load().Identity.VaultId;
        using var identity = BrowserDesktopIdentity.CreateSoftware(directory, softwarePermitted: true);
        using var trust = identity.OpenTrust(vaultId);
        using var browserKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] point = StatusChannel.EncodePoint(browserKey.ExportParameters(false));
        trust.BeginPairing(Extension, Profile, Convert.ToHexString(point).ToLowerInvariant(), "Synthetic browser");
        trust.CommitPairing(Profile);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task server = BrowserPairingSession.ServeStatusAsync(identity, trust, new HashSet<string> { Extension },
            development: true, deadline.Token, controller: fixture.Controller, pairedVaultId: vaultId);
        using var pipe = new NamedPipeClientStream(".", WindowsStatusPipe.CurrentName(development: true),
            PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        pipe.Connect(3000);
        byte[] request = [2, .. new byte[16], 0, 0, 0, 7, 3, .. "abc"u8, 0, 20, .. "https://example.test"u8];
        byte[] selection = [.. request, .. new byte[16]];
        selection[0] = 3;
        selection[1] = 1;
        byte[] selectionResponse = [131, .. selection.AsSpan(1, 16), 1];
        byte[] completionAck = [4, .. selection.AsSpan(1, 16), 1];
        Task client = Task.Run(() => StatusChannel.RunAsync(pipe, pipe, false, browserKey,
            new StatusPeer(Extension, Convert.FromHexString(Profile), identity.ExportPublicPoint()), deadline.Token,
            testExchange: (request, []), testResponse: response =>
            {
                Assert.Equal(130, (int)response[0]);
                Assert.True(response.AsSpan(1, 16).SequenceEqual(new byte[16]), "Lookup response ID changed.");
                Assert.Equal(1, (int)response[17]);
                byte[] expected = [0, 4, .. "Demo"u8, 0, 14, .. "synthetic-user"u8];
                Assert.True(response.AsSpan(34).SequenceEqual(expected), "Lookup returned unexpected account metadata.");
                response.AsSpan(18, 16).CopyTo(selection.AsSpan(selection.Length - 16));
                if (transition == "revoke") trust.Revoke(Profile);
                if (transition == "lock") SessionSecurity.Lock();
            }, testSelection: (selection, selectionResponse, 1), testCompletionAck: completionAck));
        try
        {
            if (transition is null) Task.WhenAll(server, client).GetAwaiter().GetResult();
            else
            {
                Assert.Throws<OperationCanceledException>(() => server.GetAwaiter().GetResult());
                try { client.GetAwaiter().GetResult(); }
                catch (Exception error) when (error is IOException or InvalidDataException or OperationCanceledException) { return; }
                throw new InvalidOperationException("The invalidated browser received a selection confirmation.");
            }
        }
        finally { if (transition == "lock") SessionSecurity.Unlock(() => { }); }
    }

    private static void PairOverPipe(bool decline)
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("The desktop pairing test requires an interactive Windows session.");

        string root = Path.Combine(Path.GetTempPath(), "vaultee-browser-ceremony-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            SessionSecurity.Unlock(() => { });
            using var scope = SessionSecurity.BeginOperation();
            using var desktop = BrowserDesktopIdentity.CreateSoftware(Path.Combine(root, "trust"), softwarePermitted: true);
            using var trust = desktop.OpenTrust(Vault);
            using var browserKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            byte[] profile = Convert.FromHexString(Profile);
            string? code = null;
            bool approved = false;
            Task server = BrowserPairingSession.RunAsync(desktop, trust, new HashSet<string>(StringComparer.Ordinal) { Extension },
                development: true, displayed => code = displayed, (hello, _) =>
                {
                    Assert.True(profile.SequenceEqual(hello.ProfileId), "The desktop displayed an unexpected peer.");
                    Assert.Null(trust.FindAuthorized(Extension, Profile));
                    approved = true;
                    return ValueTask.FromResult(decline ? null : "Synthetic browser");
                }, deadline.Token);

            using var client = new NamedPipeClientStream(".", WindowsStatusPipe.CurrentName(development: true),
                PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            client.Connect(3000);
            byte[] secret = DecodeCode(code ?? throw new InvalidOperationException("The desktop did not display a pairing code."));
            try
            {
                Task browser = Task.Run(() => StatusChannel.RunAsync(client, client, server: false, browserKey,
                    new StatusPeer(Extension, profile, []), deadline.Token, secret, completeTestPairing: true));
                if (decline)
                {
                    Assert.Throws<InvalidDataException>(() => server.GetAwaiter().GetResult());
                    Assert.Throws<InvalidDataException>(() => browser.GetAwaiter().GetResult());
                    Assert.Null(trust.FindAuthorized(Extension, Profile));
                }
                else
                {
                    Task.WhenAll(server, browser).GetAwaiter().GetResult();
                    Assert.Equal(BrowserPeerStatus.Authorized, trust.FindAuthorized(Extension, Profile)?.Status);
                    client.Dispose();
                    CheckStatus(desktop, trust, browserKey, profile, deadline.Token, allowed: true);
                    trust.Revoke(Profile);
                    CheckStatus(desktop, trust, browserKey, profile, deadline.Token, allowed: false);
                }
                Assert.True(approved, "The authenticated peer did not reach trusted desktop approval.");
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    private static void CheckStatus(BrowserDesktopIdentity desktop, BrowserPairingStore trust, ECDsa browserKey,
        byte[] profile, CancellationToken token, bool allowed)
    {
        Task server = BrowserPairingSession.ServeStatusAsync(desktop, trust, new HashSet<string> { Extension },
            development: true, token);
        using var client = new NamedPipeClientStream(".", WindowsStatusPipe.CurrentName(development: true),
            PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        client.Connect(3000);
        Task browser = Task.Run(() => StatusChannel.RunAsync(client, client, server: false, browserKey,
            new StatusPeer(Extension, profile, desktop.ExportPublicPoint()), token));
        if (allowed) Task.WhenAll(server, browser).GetAwaiter().GetResult();
        else
        {
            Assert.Throws<InvalidDataException>(() => server.GetAwaiter().GetResult());
            Assert.Throws<InvalidDataException>(() => browser.GetAwaiter().GetResult());
        }
    }

    private static void LockClosesListener()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("The desktop lock test requires an interactive Windows session.");

        string root = Path.Combine(Path.GetTempPath(), "vaultee-browser-listener-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            SessionSecurity.Unlock(() => { });
            using var operation = SessionSecurity.BeginOperation();
            using var desktop = BrowserDesktopIdentity.CreateSoftware(Path.Combine(root, "trust"), softwarePermitted: true);
            using var trust = desktop.OpenTrust(Vault);
            Task server = BrowserPairingSession.ServeStatusAsync(desktop, trust, new HashSet<string> { Extension },
                development: true, CancellationToken.None);
            SessionSecurity.Lock();
            Assert.Throws<OperationCanceledException>(() => server.WaitAsync(TimeSpan.FromSeconds(4)).GetAwaiter().GetResult());
            using var vacant = WindowsStatusPipe.CreateForCurrentSession(development: true);
        }
        finally
        {
            try { SessionSecurity.Unlock(() => { }); }
            finally { Directory.Delete(root, recursive: true); }
        }
    }

    private static byte[] DecodeCode(string code)
    {
        const string alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        Assert.Equal(26, code.Length);
        BigInteger value = BigInteger.Zero;
        foreach (char ch in code) value = (value << 5) | alphabet.IndexOf(ch);
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        try
        {
            byte[] result = new byte[16];
            bytes.CopyTo(result.AsSpan(16 - bytes.Length));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static void DesktopLockWins()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("The desktop lock test requires an interactive Windows session.");

        string root = Path.Combine(Path.GetTempPath(), "vaultee-browser-lock-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            SessionSecurity.Unlock(() => { });
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECPoint point = key.ExportParameters(false).Q;
            string pin = Convert.ToHexString([4, .. point.X!, .. point.Y!]).ToLowerInvariant();
            using var store = new BrowserPairingStore(Path.Combine(root, "trust"), Vault, new string('a', 64));
            using (SessionSecurity.BeginOperation())
            {
                store.BeginPairing(Extension, Profile, pin, "Synthetic browser");
                LocalVaultStore.PublicationFaultForTests = stage =>
                {
                    if (stage == "publish") SessionSecurity.Lock();
                };
                try { Assert.Throws<OperationCanceledException>(() => store.CommitPairing(Profile)); }
                finally { LocalVaultStore.PublicationFaultForTests = null; }
            }
            Assert.Null(store.FindAuthorized(Extension, Profile));

            SessionSecurity.Unlock(() => { });
            using var newOperation = SessionSecurity.BeginOperation();
            Assert.Throws<InvalidOperationException>(() => store.CommitPairing(Profile));
            Assert.Null(store.FindAuthorized(Extension, Profile));
        }
        finally
        {
            try { SessionSecurity.Unlock(() => { }); }
            finally { Directory.Delete(root, recursive: true); }
        }
    }
}
