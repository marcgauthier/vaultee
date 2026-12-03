using System.Runtime.Versioning;
using System.Security.Cryptography;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class BrowserDesktopIdentityTests
{
    private const string Vault = "9234567890abcdef1234567890abcdef";
    private const string Peer = "1234567890abcdef1234567890abcdef";
    private const string Extension = "abcdefghijklmnopabcdefghijklmnop";

    internal static void Register()
    {
        if (!OperatingSystem.IsWindows()) return;
        Add("persist-and-verify-responder-proof", Persistence);
        Add("software-policy-and-session-are-required", Policy);
        Add("bind-trust-to-the-actual-desktop-key", TrustBinding);
        Add("corrupt-or-substituted-identity-refuses-to-open", InvalidIdentity);
        Add("session-cancellation-blocks-enrollment-publication", InterruptedEnrollment);
        Add("unlock-requires-a-new-identity-handle", SessionLifetime);
        Add("tpm-enroll-and-reopen", TpmIdentity);
    }

    private static void Add(string name, Action<string> test) => TestRunner.Add("browser-identity/" + name, () =>
    {
        string root = Path.Combine(Path.GetTempPath(), "vaultee-browser-identity-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try { test(Path.Combine(root, "browser-integration")); }
        finally { Directory.Delete(root, recursive: true); }
    });

    private static SecretActionContext Guard(CancellationToken token) => new(token, action =>
    {
        token.ThrowIfCancellationRequested();
        action();
    });

    [SupportedOSPlatform("windows")]
    private static void Persistence(string path)
    {
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        byte[] point;
        string fingerprint;
        using (var identity = BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true))
        {
            point = identity.ExportPublicPoint();
            fingerprint = identity.Fingerprint;
            Assert.Equal(Convert.ToHexString(SHA256.HashData(point)).ToLowerInvariant(), fingerprint);
        }
        using var reopened = BrowserDesktopIdentity.Open(path, softwarePermitted: true);
        Assert.Equal(BrowserIdentityProtection.CurrentUserDpapi, reopened.Protection);
        Assert.Equal(fingerprint, reopened.Fingerprint);
        Assert.True(point.AsSpan().SequenceEqual(reopened.ExportPublicPoint()), "Enrollment public point changed after reopen.");
        byte[] hash = RandomNumberGenerator.GetBytes(32);
        byte[] proof = reopened.SignResponderProof(hash);
        using var verifier = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = point[1..33], Y = point[33..65] },
        });
        byte[] signed = [.. "Vaultee Browser v1/identity proof\0"u8, 2, .. hash];
        Assert.Equal(64, proof.Length);
        Assert.True(verifier.VerifyData(signed, proof, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
            "Reopened identity did not sign the responder transcript.");
        signed["Vaultee Browser v1/identity proof\0"u8.Length] = 1;
        Assert.False(verifier.VerifyData(signed, proof, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
            "Responder signature was valid for the initiator role.");
    }

    [SupportedOSPlatform("windows")]
    private static void Policy(string path)
    {
        Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true));
        Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.CreateTpm(path));
        using var session = new CancellationTokenSource();
        BrowserDesktopIdentity identity;
        using (Guard(session.Token))
        {
            Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: false));
            Assert.False(Directory.Exists(path), "Denied enrollment created an identity directory.");
            identity = BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true);
        }
        using (identity)
        {
            Assert.Throws<InvalidOperationException>(() => identity.SignResponderProof(new byte[32]));
            Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.Open(path, softwarePermitted: true));
            using var scope = Guard(session.Token);
            Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.Open(path, softwarePermitted: false));
            Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true));
            session.Cancel();
            Assert.Throws<OperationCanceledException>(() => identity.SignResponderProof(new byte[32]));
        }
    }

    [SupportedOSPlatform("windows")]
    private static void TrustBinding(string path)
    {
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        using var browserKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECPoint point = browserKey.ExportParameters(false).Q;
        string pin = Convert.ToHexString([4, .. point.X!, .. point.Y!]).ToLowerInvariant();
        using (var desktop = BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true))
        using (var trust = desktop.OpenTrust(Vault))
        {
            trust.BeginPairing(Extension, Peer, pin, "Synthetic browser identity");
            trust.CommitPairing(Peer);
        }
        using (var desktop = BrowserDesktopIdentity.Open(path, softwarePermitted: true))
        using (var trust = desktop.OpenTrust(Vault)) Assert.Equal(pin, trust.FindAuthorized(Extension, Peer)?.PublicKey);
        File.Delete(Path.Combine(path, "identity.dat"));
        Assert.Throws<FileNotFoundException>(() => BrowserDesktopIdentity.Open(path, softwarePermitted: true));
        Assert.Throws<InvalidOperationException>(() => BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true));
    }

    [SupportedOSPlatform("windows")]
    private static void InvalidIdentity(string path)
    {
        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        using (BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true)) { }
        string file = Path.Combine(path, "identity.dat");
        var protector = new WindowsDpapiProtector();
        byte[] plain = protector.Unprotect(File.ReadAllBytes(file));
        try
        {
            plain["VAULTEE-BROWSER-IDENTITY\u0001"u8.Length + 2] ^= 0x40;
            File.WriteAllBytes(file, protector.Protect(plain));
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
        Assert.Throws<CryptographicException>(() => BrowserDesktopIdentity.Open(path, softwarePermitted: true));
        File.WriteAllBytes(file, [1, 2, 3]);
        Assert.Throws<CryptographicException>(() => BrowserDesktopIdentity.Open(path, softwarePermitted: true));
    }

    [SupportedOSPlatform("windows")]
    private static void InterruptedEnrollment(string path)
    {
        using var session = new CancellationTokenSource();
        using (Guard(session.Token))
        {
            LocalVaultStore.PublicationFaultForTests = stage =>
            {
                if (stage == "publish") session.Cancel();
            };
            try { Assert.Throws<OperationCanceledException>(() => BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true)); }
            finally { LocalVaultStore.PublicationFaultForTests = null; }
        }
        Assert.False(File.Exists(Path.Combine(path, "identity.dat")), "Canceled enrollment wrote a durable identity.");
    }

    [SupportedOSPlatform("windows")]
    private static void SessionLifetime(string path)
    {
        using var previous = new CancellationTokenSource();
        BrowserDesktopIdentity oldHandle;
        using (Guard(previous.Token))
            oldHandle = BrowserDesktopIdentity.CreateSoftware(path, softwarePermitted: true);
        using (oldHandle)
        using (var next = new CancellationTokenSource())
        using (Guard(next.Token))
        {
            Assert.Throws<InvalidOperationException>(() => oldHandle.SignResponderProof(new byte[32]));
            Assert.Throws<InvalidOperationException>(() => oldHandle.OpenTrust(Vault));
            previous.Cancel();
            Assert.Throws<OperationCanceledException>(() => oldHandle.SignResponderProof(new byte[32]));
            using var reopened = BrowserDesktopIdentity.Open(path, softwarePermitted: true);
            Assert.Equal(oldHandle.Fingerprint, reopened.Fingerprint);
            Assert.Equal(64, reopened.SignResponderProof(new byte[32]).Length);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void TpmIdentity(string path)
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_BROWSER_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_BROWSER_TPM=1 on a Windows TPM test machine.");

        using var session = new CancellationTokenSource();
        using var scope = Guard(session.Token);
        string? container = null;
        try
        {
            string fingerprint;
            using (var identity = BrowserDesktopIdentity.CreateTpm(path))
            {
                byte[] plain = new WindowsDpapiProtector().Unprotect(File.ReadAllBytes(Path.Combine(path, "identity.dat")));
                try { container = "Vaultee.Browser.Identity." + Convert.ToHexString(plain.AsSpan(^16)); }
                finally { CryptographicOperations.ZeroMemory(plain); }
                fingerprint = identity.Fingerprint;
                Assert.Equal(BrowserIdentityProtection.Tpm, identity.Protection);
            }
            using var reopened = BrowserDesktopIdentity.Open(path, softwarePermitted: false);
            Assert.Equal(fingerprint, reopened.Fingerprint);
            Assert.Equal(64, reopened.SignResponderProof(RandomNumberGenerator.GetBytes(32)).Length);
        }
        finally
        {
            if (container is not null)
            {
                using var key = CngKey.Open(container, new CngProvider("Microsoft Platform Crypto Provider"), CngKeyOpenOptions.Silent);
                key.Delete();
            }
        }
    }
}
