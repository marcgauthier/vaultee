using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public enum BrowserIdentityProtection : byte { Tpm = 1, CurrentUserDpapi = 2 }

/// <summary>The desktop's P-256 browser transport identity. This key is separate from vault keys.</summary>
[SupportedOSPlatform("windows")]
public sealed class BrowserDesktopIdentity : IDisposable
{
    private static ReadOnlySpan<byte> Format => "VAULTEE-BROWSER-IDENTITY\u0001"u8;
    private static readonly CngProvider PlatformProvider = new("Microsoft Platform Crypto Provider");
    private const int PointSize = 65;
    private const int KeyNameBytes = 16;
    private const int MaxFileBytes = 4096;
    private const uint HardwareProviderFlag = 1;
    private const string P256Oid = "1.2.840.10045.3.1.7";

    private readonly object gate = new();
    private readonly string directory;
    private readonly byte[] publicPoint;
    private readonly CancellationToken session;
    private readonly CancellationTokenRegistration onLock;
    private ECDsa? key;

    public BrowserIdentityProtection Protection { get; }
    public string Fingerprint { get; }

    private BrowserDesktopIdentity(string directory, BrowserIdentityProtection protection, ECDsa key, byte[] publicPoint,
        CancellationToken session)
    {
        this.directory = directory;
        this.key = key;
        this.publicPoint = publicPoint;
        this.session = session;
        Protection = protection;
        Fingerprint = Convert.ToHexString(SHA256.HashData(publicPoint)).ToLowerInvariant();
        // Lock cancels while holding the desktop gate. Dispose on a worker so a
        // provider call cannot keep that gate held. The canceled token denies use immediately.
        onLock = session.UnsafeRegister(static (state, _) =>
            ThreadPool.UnsafeQueueUserWorkItem(static identity => identity.Dispose(), (BrowserDesktopIdentity)state!, preferLocal: false), this);
    }

    /// <summary>Attempt explicitly approved TPM enrollment without substituting a software key.</summary>
    public static BrowserDesktopIdentity CreateTpm(string directory)
    {
        var session = SecretActionContext.RequireGuardedSession();
        var (folder, user) = PrepareEnrollment(directory);
        byte[] id = RandomNumberGenerator.GetBytes(KeyNameBytes);
        using var persisted = CngKey.Create(CngAlgorithm.ECDsaP256, ContainerName(id), new CngKeyCreationParameters
        {
            Provider = PlatformProvider,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
        });
        try
        {
            RequireTpm(persisted);
            return Enroll(folder, user, BrowserIdentityProtection.Tpm, new ECDsaCng(persisted), id, session);
        }
        catch (Exception enrollmentError)
        {
            try { persisted.Delete(); }
            catch (Exception cleanupError) { throw new AggregateException(enrollmentError, cleanupError); }
            throw;
        }
    }

    /// <summary>Enroll software key protection only after explicit choice and effective policy evaluation.</summary>
    public static BrowserDesktopIdentity CreateSoftware(string directory, bool softwarePermitted)
    {
        if (!softwarePermitted) throw new InvalidOperationException("Policy requires a TPM browser identity.");
        var session = SecretActionContext.RequireGuardedSession();
        var (folder, user) = PrepareEnrollment(directory);
        ECDsa signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[]? pkcs8 = null;
        try
        {
            pkcs8 = signingKey.ExportPkcs8PrivateKey();
            return Enroll(folder, user, BrowserIdentityProtection.CurrentUserDpapi, signingKey, pkcs8, session);
        }
        catch { signingKey.Dispose(); throw; }
        finally { if (pkcs8 is not null) CryptographicOperations.ZeroMemory(pkcs8); }
    }

    public static BrowserDesktopIdentity Open(string directory, bool softwarePermitted)
    {
        var session = SecretActionContext.RequireGuardedSession();
        var (folder, user) = BrowserPairingStore.OpenPrivateDirectory(directory, create: false);
        string path = Path.Combine(folder, "identity.dat");
        BrowserPairingStore.RequirePrivateFile(path, user);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > MaxFileBytes) throw InvalidIdentity();
        byte[] blob = new byte[(int)file.Length];
        file.ReadExactly(blob);
        if (file.ReadByte() != -1) throw InvalidIdentity();
        byte[] plain = new WindowsDpapiProtector().Unprotect(blob);
        try { return OpenIdentity(folder, plain, softwarePermitted, session); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public byte[] ExportPublicPoint() => (byte[])publicPoint.Clone();

    public BrowserPairingStore OpenTrust(string vaultId)
    {
        lock (gate)
        {
            RequireCurrentSession();
            ObjectDisposedException.ThrowIf(key is null, this);
            var trust = new BrowserPairingStore(directory, vaultId, Fingerprint);
            try { session.ThrowIfCancellationRequested(); return trust; }
            catch { trust.Dispose(); throw; }
        }
    }

    public byte[] SignResponderProof(ReadOnlySpan<byte> helloHash)
    {
        if (helloHash.Length != 32) throw new ArgumentException("A SHA-256 hello transcript hash is required.", nameof(helloHash));
        lock (gate)
        {
            RequireCurrentSession();
            ObjectDisposedException.ThrowIf(key is null, this);
            byte[] proof = key.SignData([.. "Vaultee Browser v1/identity proof\0"u8, 2, .. helloHash],
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            SecretActionContext.Check();
            return proof;
        }
    }

    private void RequireCurrentSession()
    {
        session.ThrowIfCancellationRequested();
        if (SecretActionContext.RequireGuardedSession() != session)
            throw new InvalidOperationException("The desktop browser identity belongs to a different session.");
    }

    private static (string Folder, SecurityIdentifier User) PrepareEnrollment(string directory)
    {
        var (folder, user) = BrowserPairingStore.OpenPrivateDirectory(directory);
        RequireNoEnrollment(folder);
        return (folder, user);
    }

    private static void RequireNoEnrollment(string folder)
    {
        if (BrowserPairingStore.Exists(Path.Combine(folder, "identity.dat")) ||
            BrowserPairingStore.Exists(Path.Combine(folder, "peers.dat")) ||
            BrowserPairingStore.Exists(Path.Combine(folder, "revocation.incomplete")))
            throw new InvalidOperationException("Existing browser identity or trust requires explicit recovery.");
    }

    private static BrowserDesktopIdentity Enroll(string folder, SecurityIdentifier user, BrowserIdentityProtection protection,
        ECDsa signingKey, ReadOnlySpan<byte> payload, CancellationToken session)
    {
        BrowserDesktopIdentity? identity = null;
        try
        {
            byte[] point = CheckSigningKey(signingKey);
            identity = new BrowserDesktopIdentity(folder, protection, signingKey, point, session);
            byte[] plain = [.. Format, (byte)protection, .. point, .. payload];
            try
            {
                byte[] blob = new WindowsDpapiProtector().Protect(plain);
                if (blob.Length > MaxFileBytes) throw InvalidIdentity();
                LocalVaultStore.Publish(Path.Combine(folder, "identity.dat"), blob,
                    new BrowserPairingStore.PairingFiles(user, beforeCommit: () => RequireNoEnrollment(folder), replace: false));
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
            return identity;
        }
        catch
        {
            if (identity is null) signingKey.Dispose();
            else identity.Dispose();
            throw;
        }
    }

    private static BrowserDesktopIdentity OpenIdentity(string folder, ReadOnlySpan<byte> plain, bool softwarePermitted,
        CancellationToken session)
    {
        if (plain.Length <= Format.Length + 1 + PointSize || plain.Length > MaxFileBytes || !plain.StartsWith(Format))
            throw InvalidIdentity();

        var protection = (BrowserIdentityProtection)plain[Format.Length];
        var point = plain.Slice(Format.Length + 1, PointSize);
        var payload = plain[(Format.Length + 1 + PointSize)..];
        ECDsa signingKey = protection switch
        {
            BrowserIdentityProtection.Tpm => OpenTpm(payload),
            BrowserIdentityProtection.CurrentUserDpapi when softwarePermitted => ImportSoftware(payload),
            BrowserIdentityProtection.CurrentUserDpapi => throw new InvalidOperationException("Policy requires a TPM browser identity."),
            _ => throw InvalidIdentity(),
        };
        try
        {
            byte[] actual = CheckSigningKey(signingKey);
            if (!point.SequenceEqual(actual)) throw InvalidIdentity();
            session.ThrowIfCancellationRequested();
            return new BrowserDesktopIdentity(folder, protection, signingKey, actual, session);
        }
        catch { signingKey.Dispose(); throw; }
    }

    private static ECDsa ImportSoftware(ReadOnlySpan<byte> payload)
    {
        ECDsa signingKey = ECDsa.Create();
        try
        {
            signingKey.ImportPkcs8PrivateKey(payload, out int consumed);
            if (consumed != payload.Length) throw InvalidIdentity();
            return signingKey;
        }
        catch { signingKey.Dispose(); throw; }
    }

    private static ECDsa OpenTpm(ReadOnlySpan<byte> id)
    {
        if (id.Length != KeyNameBytes) throw InvalidIdentity();
        using var persisted = CngKey.Open(ContainerName(id), PlatformProvider, CngKeyOpenOptions.Silent);
        RequireTpm(persisted);
        return new ECDsaCng(persisted);
    }

    private static string ContainerName(ReadOnlySpan<byte> id) => "Vaultee.Browser.Identity." + Convert.ToHexString(id);

    private static void RequireTpm(CngKey key)
    {
        if (key.IsMachineKey || key.IsEphemeral || key.Provider != PlatformProvider || key.AlgorithmGroup != CngAlgorithmGroup.ECDsa ||
            key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing)
            throw InvalidIdentity();
        using SafeNCryptProviderHandle provider = key.ProviderHandle;
        if (NCryptGetProperty(provider, "Impl Type", out uint flags, sizeof(uint), out uint size, 0) != 0 ||
            size != sizeof(uint) || (flags & HardwareProviderFlag) == 0)
            throw InvalidIdentity();
    }

    private static byte[] CheckSigningKey(ECDsa signingKey)
    {
        ECParameters parameters = signingKey.ExportParameters(false);
        // The Platform Crypto Provider can report only the Windows curve name.
        var oid = parameters.Curve.Oid;
        bool p256 = oid.Value == P256Oid ||
            (string.IsNullOrEmpty(oid.Value) && string.Equals(oid.FriendlyName, "nistP256", StringComparison.Ordinal));
        if (!p256 || parameters.Q.X is not { Length: 32 } x ||
            parameters.Q.Y is not { Length: 32 } y) throw InvalidIdentity();
        using var verifier = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = parameters.Q });
        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        byte[] signature = signingKey.SignData(challenge, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (!verifier.VerifyData(challenge, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw InvalidIdentity();
        return [4, .. x, .. y];
    }

    public void Dispose()
    {
        onLock.Unregister();
        lock (gate)
        {
            key?.Dispose();
            key = null;
        }
    }

    private static CryptographicException InvalidIdentity() => new("The desktop browser identity is invalid or unavailable.");

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptGetProperty(SafeNCryptProviderHandle provider, string property, out uint value,
        uint length, out uint resultLength, uint flags);
}
