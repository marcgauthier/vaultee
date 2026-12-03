using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

namespace Vaultee.Services;
internal sealed class RecoveryCertificateUnavailableException() : InvalidOperationException(
    "The configured recovery certificate is unavailable. Restore it or explicitly change Recovery in Settings.");
internal sealed class RevocationCheckPendingException() : InvalidOperationException(
    "Certificate revocation check in progress. Try again when it finishes.");

public sealed partial class AppController : IDisposable
{
    public string AppDirectory { get; }
    public AppSettings Settings { get; }
    internal BrowserIntegrationService BrowserService { get; }
    public LocalVaultStore Store { get; }
    public PinLockoutStore PinLockout { get; }
    private readonly Func<EnterprisePolicy> policyProvider;
    private volatile EnterprisePolicy policy = EnterprisePolicy.Default;
    // Current administrative snapshot. Swapped atomically on reload; test
    // controllers start with (and by default keep) the empty snapshot.
    public EnterprisePolicy Policy
    {
        get => policy;
        set => policy = value ?? EnterprisePolicy.Default;
    }
    internal PqSeedStore PqSeeds { get; }
    private readonly BackupStatusStore backups;
    public SecretOperationLease Lease => SecretOperationLease.Process;
    public X509Certificate2? EncCert { get; private set; }
    public X509Certificate2? SignCert { get; private set; }
    public X509Certificate2? RecoveryCert { get; private set; }
    public Func<string, SecretBuffer?>? PinPrompt { get; set; }
    internal Func<X509Certificate2, CertificateSelector.RevocationStatus> RevocationChecker { get; set; } = DefaultRevocationCheck;
    private static CertificateSelector.RevocationStatus DefaultRevocationCheck(X509Certificate2 cert) => CertificateSelector.CheckRevocation(cert);

    private readonly PinCache pins = new();
    private readonly SmartCardMonitor? cardMonitor;
    private readonly bool ownsCardMonitor;
    private readonly object tpmGate = new();
    private CngKey? tpmKey;
    private string? tpmThumbprint;
    private readonly object pqGate = new();
    private MLDsa? pqKey;
    private readonly PkiCertificateReminders pkiReminders;
    private VaultHardwareBinding? reminderBinding;
    internal bool RequiresHardwareEnrollment { get; }
    internal VaultHardwareBinding? ReadHardwareBinding() => Store.Exists ? Store.Load().Hardware : null;
    private void RequireUsbCard() => SessionSecurity.RequireCardMonitoring(
        cardMonitor ?? throw new SmartCardMonitoringException(), requireUsb: true);
    internal Func<X509Certificate2, bool> IsVerifiedNonCardKey { get; set; } = CertificateSelector.IsVerifiedNonCardKey;
    private readonly object revocationGate = new();
    private readonly Dictionary<string, CertificateSelector.RevocationStatus> revocationByThumbprint = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> pendingRevocation = new(StringComparer.OrdinalIgnoreCase);
    private long revocationGeneration;
    private long certificateSelectionRevision;
    private volatile bool disposed;
    internal Task ActiveRevocationCheckTask { get; private set; } = Task.CompletedTask;
    public AppController() : this(AppSettings.DefaultDirectory)
    {
    }

    private readonly Func<X509Certificate2Collection> certificateSource;
    internal X509Certificate2Collection AvailableCertificates() => certificateSource();
    public AppController(string directory) : this(directory, new WindowsDpapiProtector(), ReadWindowsCertificates,
        requireHardware: true, policyProvider: () => EnterprisePolicy.Load(WindowsPolicyReader.Machine, WindowsPolicyReader.User))
    {
        cardMonitor = new SmartCardMonitor(SessionSecurity.SmartCardMonitoringInterrupted);
        ownsCardMonitor = true;
    }

    internal AppController(string directory, IDataProtector protector, Func<X509Certificate2Collection> certificateSource,
        Func<DateTimeOffset>? clock = null, SmartCardMonitor? cardMonitor = null, bool requireHardware = false,
        Func<EnterprisePolicy>? policyProvider = null)
    {
        this.cardMonitor = cardMonitor;
        RequiresHardwareEnrollment = requireHardware;
        this.certificateSource = certificateSource;
        this.policyProvider = policyProvider ?? (() => EnterprisePolicy.Default);
        AppDirectory = directory;
        Settings = AppSettings.Load(Path.Combine(directory, "local-settings.json"));
        Store = new LocalVaultStore(Path.Combine(directory, "vault.vlt"), protector, requireHardware);
        pkiReminders = new(directory);
        PinLockout = new PinLockoutStore(Path.Combine(directory, "pin-lockout.dat"), protector, clock);
        PqSeeds = new PqSeedStore(Path.Combine(directory, "pq-seed.dat"), protector);
        backups = new BackupStatusStore(directory, protector);
        BrowserService = new BrowserIntegrationService(this);
        Policy = this.policyProvider();
        ApplyPolicyRestrictions();
        SessionSecurity.ClearingSecrets += pins.Clear;
        SessionSecurity.ClearingSecrets += ClearTpmKey;
        SessionSecurity.ClearingSecrets += ClearPqKey;
    }

    // Re-reads the administrative layers and applies restrictions that live
    // outside per-operation gates (cache lifetime, lockout threshold, vault
    // backup switch). Called at startup, on unlock, and on registry change.
    public void RefreshPolicy()
    {
        Policy = policyProvider();
        ApplyPolicyRestrictions();
    }

    internal void ApplyPolicyRestrictions()
    {
        ApplyPinCacheLifetime();
        PinLockout.MaxAttempts = Policy.FailedUnlockThreshold;
        Store.AllowLocalBackup = Policy.LocalBackupAllowed;
    }

    public int EffectiveIdleLockMinutes() => Policy.EffectiveIdleLockMinutes(Settings.IdleLockMinutes);
    public int EffectivePinCacheMinutes() => Policy.EffectivePinCacheMinutes(Settings.PinCacheMinutes);
    public int? EffectiveMaxSessionSeconds() =>
        Policy.MaxSessionSeconds is { } cap ? (int)Math.Min(cap, int.MaxValue) : null;

    public void SaveSettings()
    {
        ApplyPinCacheLifetime();
        Settings.Save(Path.Combine(AppDirectory, "local-settings.json"));
    }
    public void ReloadCertificates()
    {
        var binding = ReadHardwareBinding();
        reminderBinding = binding;
        if (binding is not null)
        {
            Settings.EncThumbprint = binding.Encryption;
            Settings.SignThumbprint = binding.Signing;
            Settings.RecoveryThumbprint = binding.Recovery;
            if (binding.Mode == VaultHardwareBinding.Tpm)
                lock (tpmGate) tpmThumbprint = binding.Signing;
        }
        var certificates = AvailableCertificates();
        try
        {
            if (binding?.Mode == VaultHardwareBinding.Card)
                pkiReminders.Observe(binding, certificates);
            lock (revocationGate)
            {
                certificateSelectionRevision++;
                EncCert?.Dispose();
                SignCert?.Dispose();
                RecoveryCert?.Dispose();
                EncCert = Settings.EncThumbprint is null ? null : CertificateSelector.FindByThumbprint(certificates, Settings.EncThumbprint);
                SignCert = Settings.SignThumbprint is null ? null : CertificateSelector.FindByThumbprint(certificates, Settings.SignThumbprint);
                RecoveryCert = Settings.RecoveryThumbprint is null ? null : CertificateSelector.FindByThumbprint(certificates, Settings.RecoveryThumbprint);
                BeginBackgroundRevocationCheck();
            }
        }
        finally
        {
            foreach (var cert in certificates)
                if (!ReferenceEquals(cert, EncCert) && !ReferenceEquals(cert, SignCert) && !ReferenceEquals(cert, RecoveryCert))
                    cert.Dispose();
        }
    }

    internal void CheckPkiCertificateReminders(DateTimeOffset now, Action<IReadOnlyList<PkiCertificateNotice>> notify)
    {
        var binding = reminderBinding ??= ReadHardwareBinding();
        if (binding?.Mode != VaultHardwareBinding.Card)
            return;

        X509Certificate2Collection certificates;
        try
        {
            certificates = AvailableCertificates();
        }
        catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException or IOException)
        {
            // The card's public certificate may be temporarily unavailable.
            pkiReminders.Check(binding, now, notify);
            return;
        }
        try
        {
            pkiReminders.Observe(binding, certificates);
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
        pkiReminders.Check(binding, now, notify);
    }

    public Task BeginBackgroundRevocationCheck()
    {
        if (disposed)
            return Task.CompletedTask;

        // Snapshot public DER bytes only so the background thread never touches
        // private keys or disposed X509Certificate2 instances.
        var targets = new List<(string Thumbprint, byte[] RawData)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddCert(X509Certificate2? cert)
        {
            if (cert is null || (RevocationChecker == DefaultRevocationCheck && !CertificateSelector.HasRevocationEndpoint(cert))) return;
            string tp = CertificateSelector.NormalizeThumbprint(cert.Thumbprint);
            if (seen.Add(tp))
                targets.Add((tp, cert.RawData));
        }
        AddCert(EncCert);
        AddCert(SignCert);
        AddCert(RecoveryCert);

        long generation;
        lock (revocationGate)
        {
            generation = ++revocationGeneration;
            pendingRevocation.Clear();
            foreach (var (thumbprint, _) in targets)
                pendingRevocation.Add(thumbprint);
        }
        if (targets.Count == 0)
        {
            ActiveRevocationCheckTask = Task.CompletedTask;
            return Task.CompletedTask;
        }

        var checker = RevocationChecker;
        var task = Task.Run(() =>
        {
            foreach (var (thumbprint, raw) in targets)
            {
                if (disposed) return;
                CertificateSelector.RevocationStatus status;
                try
                {
                    using var publicCert = CertificateSelector.LoadPublicCertificate(raw);
                    status = checker(publicCert);
                }
                catch
                {
                    // Unable to confirm revocation: assume certificate is still valid.
                    status = CertificateSelector.RevocationStatus.Unavailable;
                }
                lock (revocationGate)
                {
                    if (disposed)
                        return;
                    if (status == CertificateSelector.RevocationStatus.Revoked)
                        revocationByThumbprint[thumbprint] = status;
                    if (generation == revocationGeneration)
                        pendingRevocation.Remove(thumbprint);
                }
            }
        });
        ActiveRevocationCheckTask = task;
        return task;
    }

    private static X509Certificate2Collection ReadWindowsCertificates()
    {
        using var store = CertificateSelector.OpenStore(StoreName.My, StoreLocation.CurrentUser);
        return store.Certificates;
    }

    public bool CertificatesReady => EncCert is not null && SignCert is not null && CertificateSelector.IsEncryptionCandidate(EncCert) && CertificateSelector.IsSigningCandidate(SignCert);

    private RSA? OpenConfiguredRecoveryPublicKey()
    {
        if (Settings.RecoveryThumbprint is null && RecoveryCert is null)
            return null;
        if (RecoveryCert is null || Settings.RecoveryThumbprint is null ||
            !string.Equals(RecoveryCert.Thumbprint, CertificateSelector.NormalizeThumbprint(Settings.RecoveryThumbprint), StringComparison.OrdinalIgnoreCase) ||
            !CertificateSelector.IsEncryptionCandidate(RecoveryCert))
            throw new RecoveryCertificateUnavailableException();
        return RecoveryCert.GetRSAPublicKey() ?? throw new CryptographicException("Recovery public key unavailable.");
    }

    internal void RequireSelectedKeyMonitoring(CancellationToken? unlockAttempt = null)
    {
        RequireKeyMonitoring(EncCert, unlockAttempt);
        RequireKeyMonitoring(SignCert, unlockAttempt);
        if (!RequiresHardwareEnrollment)
            RequireKeyMonitoring(RecoveryCert, unlockAttempt);
    }

    private void RequireKeyMonitoring(X509Certificate2? certificate, CancellationToken? unlockAttempt = null)
    {
        if (cardMonitor is not null && certificate is not null && !IsVerifiedNonCardKey(certificate))
            SessionSecurity.RequireCardMonitoring(cardMonitor, unlockAttempt);
    }

    internal void VerifyUnlock(Func<SecretBuffer?>? readRecoveryPhrase = null, CancellationToken? unlockAttempt = null)
    {
        if (!CertificatesReady)
        {
            var expired = pkiReminders.Expired(reminderBinding, DateTimeOffset.UtcNow);
            if (expired.Count != 0)
                throw new PkiCertificateExpiredException(expired);
            throw new InvalidOperationException("Select usable smart-card or TPM encryption and signing certificates.");
        }
        RequireSelectedKeyMonitoring(unlockAttempt);
        var vault = Store.Load();
        if (vault.Hardware is { } binding)
        {
            if (binding.Mode != VaultHardwareBinding.Card)
                throw new InvalidOperationException("Enter your TPM vault PIN.");
            RequireCardKeys();
            SessionSecurity.RequireCardMonitoring(cardMonitor!, unlockAttempt, requireUsb: true);
            if (vault.RevokedKeys.Contains(vault.Identity.SigningKeyId) ||
                CertificateSelector.SigningKeyIdForCertificate(SignCert!) != vault.Identity.SigningKeyId ||
                !CertificateSelector.TestRsaPssSha256(SignCert!, OpenUsbCardKey) ||
                !CertificateSelector.TestRsaOaepSha256(EncCert!, OpenUsbCardKey))
                throw new CryptographicException("Insert the enrolled PKI card.");
            return;
        }
        if (ProveActiveSigner(vault, SignCert!, unlockAttempt))
            return;
        VerifyRecoveryAuthority(vault, readRecoveryPhrase);
    }

    private bool ProveActiveSigner(LocalVaultSnapshot vault, X509Certificate2 cert, CancellationToken? unlockAttempt = null)
    {
        if (vault.RevokedKeys.Contains(vault.Identity.SigningKeyId) ||
            !CertificateSelector.IsSigningCandidate(cert) ||
            CertificateSelector.SigningKeyIdForCertificate(cert) != vault.Identity.SigningKeyId)
            return false;
        RequireKeyMonitoring(cert, unlockAttempt);
        return CertificateSelector.TestRsaPssSha256(cert);
    }

    private void VerifyRecoveryAuthority(LocalVaultSnapshot vault, Func<SecretBuffer?>? readRecoveryPhrase)
    {
        if (readRecoveryPhrase is null)
            throw new CryptographicException("Proof from the enrolled vault authority is required.");
        // An empty vault has no record recipient to bind. Its independently entered
        // 128-bit phrase still proves knowledge of the protected vault master.
        bool Eligible(X509Certificate2? cert)
        {
            if (cert is null || !CertificateSelector.IsEncryptionCandidate(cert) ||
                vault.RevokedKeys.Contains(CertificateSelector.SigningKeyIdForCertificate(cert)))
                return false;
            var id = CertificateSelector.KeyIdForCertificate(cert);
            return vault.Records.Count == 0 || vault.Records.Any(r => r.Sealed.KeyId == id || r.Sealed.RecoveryKeyId == id);
        }
        bool ProveRecipient(X509Certificate2? cert) =>
            Eligible(cert) && CertificateSelector.TestRsaOaepSha256(cert!);
        if (!ProveRecipient(EncCert) && !ProveRecipient(RecoveryCert))
            throw new CryptographicException("Select a usable vault encryption or recovery key.");
        using var master = readRecoveryPhrase() ?? throw new OperationCanceledException();
        if (master.Length != VaultMnemonic.EntropyBytes ||
            !CryptographicOperations.FixedTimeEquals(LocalVaultStore.Verifier(master.Span, vault.Identity.VaultId), vault.MasterVerifier))
            throw new CryptographicException("Incorrect vault recovery phrase.");
    }


    private (string Role, string? Thumbprint)[] PublicationCertificates(bool signingOnly) =>
        signingOnly ? [("Signing", SignCert?.Thumbprint)] :
        [("Encryption", EncCert?.Thumbprint), ("Signing", SignCert?.Thumbprint), ("Recovery", RecoveryCert?.Thumbprint)];

    private IReadOnlyList<string> RevokedRoles((string Role, string? Thumbprint)[] certificates) =>
        certificates.Where(c => c.Thumbprint is not null && revocationByThumbprint.ContainsKey(c.Thumbprint))
            .Select(c => c.Role).ToArray();

    public IReadOnlyList<string> GetRevokedSelectedCertificateRoles()
    {
        lock (revocationGate)
            return RevokedRoles(PublicationCertificates(false));
    }

    private void CheckPublicationCertificates((string Role, string? Thumbprint)[] certificates)
    {
        var revoked = RevokedRoles(certificates);
        if (revoked.Count != 0)
            throw new VaultCertificateRevokedException(
                "The issuing CA revoked a selected certificate. Choose a replacement to save or export.", revoked);
        if (certificates.Any(c => c.Thumbprint is not null && pendingRevocation.Contains(c.Thumbprint)))
            throw new RevocationCheckPendingException();
    }

    public void EnsureSelectedCertificatesNotRevokedForWrite()
    {
        lock (revocationGate)
            CheckPublicationCertificates(PublicationCertificates(false));
    }

    private SecretActionContext BeginCertificateWrite(bool signingOnly = false) => BeginCertificateWrite(out _, signingOnly);

    private SecretActionContext BeginCertificateWrite(out CancellationToken session, bool signingOnly = false)
    {
        RequireSelectedKeyMonitoring();
        (string Role, string? Thumbprint)[] certificates;
        long selectionRevision;
        lock (revocationGate)
        {
            selectionRevision = certificateSelectionRevision;
            certificates = PublicationCertificates(signingOnly);
            CheckPublicationCertificates(certificates);
        }

        return SessionSecurity.BeginOperation(out session, commit =>
        {
            lock (revocationGate)
            {
                if (selectionRevision != certificateSelectionRevision)
                    throw new InvalidOperationException("Certificate selections changed during the operation.");
                CheckPublicationCertificates(certificates);
                commit();
            }
        });
    }

    public string CreateVault() => CreateVault(null);

    private string CreateVault(VaultHardwareBinding? hardware)
    {
        if (RequiresHardwareEnrollment && hardware is null)
            throw new InvalidOperationException("Enroll a PKI card or TPM key before creating a vault.");
        using var operation = BeginCertificateWrite();
        if (Store.Exists)
            throw new InvalidOperationException("Vault already exists.");
        if (!CertificatesReady)
            throw new InvalidOperationException("Select usable smart-card or TPM certificates.");
        using var recovery = OpenConfiguredRecoveryPublicKey();
        using RSA pub = SignCert!.GetRSAPublicKey()!;
        var entropy = RandomNumberGenerator.GetBytes(16);
        try
        {
            var v = new LocalVaultSnapshot
            {
                Version = hardware is null ? 1 : 2,
                Hardware = hardware,
                Identity = new CredentialIdentity
                {
                    UserId = Guid.NewGuid().ToString("N"),
                    VaultId = Guid.NewGuid().ToString("N"),
                    Created = DateTimeOffset.UtcNow.ToString("O"),
                    SigningKeyId = CertificateSelector.SigningKeyIdForRsa(pub),
                    SigningPublicKey = Convert.ToBase64String(pub.ExportSubjectPublicKeyInfo())
                }
            };
            v.MasterVerifier = LocalVaultStore.Verifier(entropy, v.Identity.VaultId);
            Store.SetMaster(v, entropy);
            if (PqSignatures.IsSupported)
            {
                MLDsa? fresh = EnsurePqEnrollmentKey();
                try
                {
                    PersistPqEnrollment(v.Identity.VaultId);
                    v.Identity.PqSigningKeyId = PqSignatures.SigningKeyIdForMLDsa(fresh);
                    v.Identity.PqSigningPublicKey = Convert.ToBase64String(fresh.ExportMLDsaPublicKey());
                }
                catch
                {
                    ClearPqKey();
                    throw;
                }
            }
            string phrase = VaultMnemonic.ToPhrase(entropy);
            Store.Save(v);
            return phrase;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(entropy);
        }
    }

    internal static bool IsCardCertificate(X509Certificate2 cert)
    {
        try
        {
            using RSA? key = cert.GetRSAPrivateKey();
            if (key is RSACryptoServiceProvider csp)
                return csp.CspKeyContainerInfo is { HardwareDevice: true, Removable: true };
            if (key is not RSACng cng)
                return false;
            using var cngKey = cng.Key;
            return cngKey.Provider?.Provider == "Microsoft Smart Card Key Storage Provider";
        }
        catch (CryptographicException) { return false; }
    }

    private void RequireCardKeys()
    {
        if (cardMonitor is null || EncCert is null || SignCert is null ||
            !IsCardCertificate(EncCert) || !IsCardCertificate(SignCert))
            throw new InvalidOperationException("Select the encryption and signing certificates from your PKI card.");
    }

    private RSA? OpenUsbCardKey(X509Certificate2 cert)
    {
        string reader = cardMonitor?.Status.SoleUsbReader ?? throw new SmartCardMonitoringException();
        string Qualify(string container) => @"\\.\" + reader + "\\" + container;
        using RSA? registered = cert.GetRSAPrivateKey();
        if (registered is RSACng cng)
        {
            using var registeredKey = cng.Key;
            if (registeredKey.Provider?.Provider != "Microsoft Smart Card Key Storage Provider" ||
                string.IsNullOrEmpty(registeredKey.KeyName))
                return null;
            using var readerKey = CngKey.Open(Qualify(registeredKey.KeyName), registeredKey.Provider);
            return new RSACng(readerKey);
        }
        if (registered is RSACryptoServiceProvider csp &&
            csp.CspKeyContainerInfo is { HardwareDevice: true, Removable: true, KeyContainerName: { Length: > 0 } container } info)
            return new RSACryptoServiceProvider(new CspParameters(info.ProviderType, info.ProviderName, Qualify(container))
            {
                Flags = CspProviderFlags.UseExistingKey,
                KeyNumber = (int)info.KeyNumber
            });
        return null;
    }

    internal string CreateCardVault() => CreateVault(RequireCardEnrollment());

    internal VaultHardwareBinding RequireCardEnrollment()
    {
        RequireCardKeys();
        RequireUsbCard();
        if (!CertificateSelector.TestRsaOaepSha256(EncCert!, OpenUsbCardKey) ||
            !CertificateSelector.TestRsaPssSha256(SignCert!, OpenUsbCardKey))
            throw new CryptographicException("The card could not perform both required key operations.");
        if (RecoveryCert is not null && (!IsCardCertificate(RecoveryCert) ||
            CertificateSelector.SigningKeyIdForCertificate(RecoveryCert) == CertificateSelector.SigningKeyIdForCertificate(EncCert!) ||
            CertificateSelector.SigningKeyIdForCertificate(RecoveryCert) == CertificateSelector.SigningKeyIdForCertificate(SignCert!)))
            throw new InvalidOperationException("Select an independent PKI recovery certificate.");
        return new(VaultHardwareBinding.Card, EncCert!.Thumbprint, SignCert!.Thumbprint, Settings.RecoveryThumbprint, null);
    }

    internal string CreateTpmVault(SecretBuffer pin)
    {
        var binding = PrepareTpmEnrollment(pin);
        try
        {
            return CreateVault(binding);
        }
        catch
        {
            DiscardTpmEnrollment(binding);
            throw;
        }
    }

    internal VaultHardwareBinding PrepareTpmEnrollment(SecretBuffer pin)
    {
        using var operation = SessionSecurity.BeginOperation(out var session);
        if (Store.Exists)
            throw new InvalidOperationException("Vault already exists.");
        if (Settings.RecoveryThumbprint is not null && (RecoveryCert is null || !IsCardCertificate(RecoveryCert)))
            throw new InvalidOperationException("Select an available PKI recovery certificate.");
        string name = "Vaultee-" + Guid.NewGuid().ToString("N");
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        X509Certificate2? certificate = null;
        try
        {
            using var key = TpmVaultKey.Create(name, pin);
            certificate = TpmVaultKey.IssueCertificate(key);
            TpmVaultKey.Verify(key, certificate);
            store.Add(certificate);
            Settings.EncThumbprint = Settings.SignThumbprint = certificate.Thumbprint;
            ReloadCertificates();
            if (!SessionSecurity.TryRunWhileCurrent(session, () => SetTpmKey(key, certificate.Thumbprint)))
                throw new OperationCanceledException();
            return new(VaultHardwareBinding.Tpm, certificate.Thumbprint, certificate.Thumbprint, Settings.RecoveryThumbprint, name);
        }
        catch
        {
            ClearTpmKey();
            if (!Store.Exists)
            {
                try
                {
                    if (certificate is not null)
                        store.Remove(certificate);
                }
                finally { TpmVaultKey.DeleteOwnedKey(name); }
            }
            throw;
        }
        finally { certificate?.Dispose(); }
    }

    internal void DiscardTpmEnrollment(VaultHardwareBinding binding)
    {
        if (binding.Mode != VaultHardwareBinding.Tpm || Store.Exists)
            throw new InvalidOperationException("No pending TPM enrollment to discard.");
        ClearTpmKey();
        using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadWrite);
            using var doomed = store.Certificates.Find(X509FindType.FindByThumbprint, binding.Signing, false)
                .OfType<X509Certificate2>().FirstOrDefault();
            if (doomed is not null)
                store.Remove(doomed);
        }
        if (binding.TpmKeyName is not null)
            TpmVaultKey.DeleteOwnedKey(binding.TpmKeyName);
        Settings.EncThumbprint = null;
        Settings.SignThumbprint = null;
        ReloadCertificates();
    }

    internal void VerifyTpmUnlock(SecretBuffer pin, CancellationToken attempt)
    {
        var snapshot = Store.Load();
        var binding = snapshot.Hardware;
        if (binding?.Mode != VaultHardwareBinding.Tpm || SignCert is null || SignCert.Thumbprint != binding.Signing ||
            snapshot.RevokedKeys.Contains(snapshot.Identity.SigningKeyId) ||
            CertificateSelector.SigningKeyIdForCertificate(SignCert) != snapshot.Identity.SigningKeyId)
            throw new CryptographicException("The enrolled TPM certificate is unavailable.");
        using var key = TpmVaultKey.Open(binding.TpmKeyName!, pin);
        TpmVaultKey.Verify(key, SignCert);
        if (!SessionSecurity.TryRunDuringUnlock(attempt, () =>
            {
                SetTpmKey(key, binding.Signing);
                attempt.Register(ClearTpmKey);
            }))
            throw new OperationCanceledException();
    }

    // Fresh TPM authentication without touching session state: opens the
    // enrolled key with a newly entered PIN and verifies it against the
    // enrolled certificate. Used for export re-authentication.
    internal void VerifyTpmPin(SecretBuffer pin)
    {
        SessionSecurity.RequireUnlocked();
        var snapshot = Store.Load();
        var binding = snapshot.Hardware;
        if (binding?.Mode != VaultHardwareBinding.Tpm || SignCert is null || SignCert.Thumbprint != binding.Signing ||
            snapshot.RevokedKeys.Contains(snapshot.Identity.SigningKeyId) ||
            CertificateSelector.SigningKeyIdForCertificate(SignCert) != snapshot.Identity.SigningKeyId)
            throw new CryptographicException("The enrolled TPM certificate is unavailable.");
        using var key = TpmVaultKey.Open(binding.TpmKeyName!, pin);
        TpmVaultKey.Verify(key, SignCert);
    }

    // Re-proves hardware possession immediately before an export when the
    // RequireReauthOnExport policy is set. Card vaults perform fresh
    // private-key operations (Windows may prompt for the card PIN); TPM
    // vaults require the vault PIN again through readTpmPin. A missing TPM
    // PIN reader fails closed: the export cannot proceed.
    internal void RequireFreshExportAuthentication(Func<SecretBuffer?>? readTpmPin)
    {
        if (!Policy.ReauthOnExportRequired)
            return;
        SessionSecurity.RequireUnlocked();
        var binding = Store.Exists ? Store.Load().Hardware : null;
        if (binding?.Mode == VaultHardwareBinding.Tpm)
        {
            if (readTpmPin is null)
                throw new InvalidOperationException("Export re-authentication is required by administrative policy.");
            using var pin = readTpmPin() ?? throw new OperationCanceledException();
            VerifyTpmPin(pin);
            return;
        }
        if (EncCert is null || SignCert is null)
            throw new InvalidOperationException("Select usable encryption and signing certificates.");
        Func<X509Certificate2, RSA?> openKey = cardMonitor is null
            ? static cert => cert.GetRSAPrivateKey()
            : OpenUsbCardKey;
        if (!CertificateSelector.TestRsaPssSha256(SignCert, openKey) ||
            !CertificateSelector.TestRsaOaepSha256(EncCert, openKey))
            throw new CryptographicException("Fresh hardware authentication failed. Reconnect the enrolled key and try again.");
    }

    private void SetTpmKey(CngKey key, string thumbprint)
    {
        using var handle = key.Handle;
        var replacement = CngKey.Open(handle, CngKeyHandleOpenOptions.None);
        lock (tpmGate)
        {
            tpmKey?.Dispose();
            tpmKey = replacement;
            tpmThumbprint = thumbprint;
        }
    }

    private void ClearTpmKey()
    {
        lock (tpmGate)
        {
            tpmKey?.Dispose();
            tpmKey = null;
        }
    }

    private void ClearPqKey()
    {
        lock (pqGate)
        {
            pqKey?.Dispose();
            pqKey = null;
        }
    }

    // The vault's enrolled PQ signing key, loading the DPAPI-bound
    // seed on first use. Vaults without PQ enrollment fail here;
    // callers check the identity first when RSA-only is acceptable.
    internal MLDsa PqSigningKey()
    {
        PqSignatures.RequireSupported();
        lock (pqGate)
        {
            if (pqKey is not null)
                return pqKey;
            var vault = Store.Load();
            if (!vault.Identity.IsPqEnrolled)
                throw new InvalidOperationException("This vault has no PQ signing key.");
            using var seed = PqSeeds.Load(vault.Identity.VaultId);
            var key = MLDsa.ImportMLDsaPrivateSeed(PqSignatures.Algorithm, seed.Span);
            if (PqSignatures.SigningKeyIdForMLDsa(key) != vault.Identity.PqSigningKeyId)
            {
                key.Dispose();
                throw new CryptographicException("PQ seed does not match the enrolled vault key.");
            }
            pqKey = key;
            return key;
        }
    }

    // Enrollment-time PQ key: generates and caches when absent. Used
    // by creation and fresh import before any seed is persisted.
    internal MLDsa EnsurePqEnrollmentKey()
    {
        lock (pqGate)
        {
            return pqKey ??= PqSignatures.GenerateKey();
        }
    }

    internal void PersistPqEnrollment(string vaultId)
    {
        lock (pqGate)
        {
            if (pqKey is null)
                throw new InvalidOperationException("No PQ enrollment key to persist.");
            byte[] seed = pqKey.ExportMLDsaPrivateSeed();
            try
            {
                PqSeeds.Save(vaultId, seed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
    }

    private RSA? PrivateKey(X509Certificate2? certificate)
    {
        lock (tpmGate)
            if (certificate is not null && certificate.Thumbprint == tpmThumbprint)
                return new RSACng(tpmKey ?? throw new CryptographicException("Unlock the TPM vault first."));
        return certificate?.GetRSAPrivateKey();
    }

    public List<CredentialMetadata> ListRecords() =>
        ListRecordEntries().Select(entry => entry.Metadata).ToList();

    internal List<(CredentialMetadata Metadata, bool HasCompromisedSigner)> ListRecordEntries()
    {
        using var operation = SessionSecurity.BeginOperation();
        var vault = Store.Load();
        var records = vault.Records.OrderBy(record => record.Metadata.Name)
            .Select(record => (record.Metadata, HasCompromisedSigner(vault, record))).ToList();
        SecretActionContext.Check();
        return records;
    }

    private static bool HasCompromisedSigner(LocalVaultSnapshot vault, CredentialFile record) =>
        vault.RevokedKeys.Contains(record.Signature!.KeyId);

    private RSA? OpenPrivateKey(string keyId)
    {
        // The matched certificate itself is intentionally left for the finalizer:
        // the returned RSA private-key object must stay usable after this returns.
        var certificates = AvailableCertificates();
        X509Certificate2? selected = null;
        foreach (var cert in certificates)
        {
            if (selected is null && cert.HasPrivateKey && CertificateSelector.KeyIdForCertificate(cert) == keyId)
                selected = cert;
            else
                cert.Dispose();
        }

        if (selected is null)
            return null;
        if (RequiresHardwareEnrollment && selected.Thumbprint != tpmThumbprint && !IsCardCertificate(selected))
            throw new CryptographicException("The record requires its enrolled hardware or PKI recovery key.");
        RequireKeyMonitoring(selected);
        return PrivateKey(selected);
    }

    public SecretRecord OpenRecord(string id, SecretOperationLease.Lease lease) =>
        OpenRecord(id, lease, out _);

    internal SecretRecord OpenRecord(string id, SecretOperationLease.Lease lease, out bool hasCompromisedSigner)
    {
        using var operation = SessionSecurity.BeginOperation(out var session);
        var v = Store.Load();
        var f = v.Records.Single(r => r.RecordId == id);
        hasCompromisedSigner = HasCompromisedSigner(v, f);
        using var master = Store.Master(v);
        ApplyPinCacheLifetime();
        return OpenAuthorizedRecord(v, f, master, lease, session);
    }

    // True when a live cached PIN exists for the record's current seal.
    // Never throws: menu enablement fails closed to disabled.
    internal bool IsRecordUnlocked(string recordId)
    {
        try
        {
            if (SessionSecurity.IsLocked)
                return false;
            var vault = Store.Load();
            var record = vault.Records.SingleOrDefault(r => r.RecordId == recordId);
            if (record is null)
                return false;
            var cached = pins.Snapshot(PinScope(vault.Identity.VaultId, record));
            try
            {
                return cached.Count != 0;
            }
            finally
            {
                foreach (var pin in cached)
                    pin.Dispose();
            }
        }
        catch
        {
            return false;
        }
    }

    // On-demand reuse scan: opens each password record once through
    // the normal PIN flow (cached PINs apply, missing PINs prompt
    // via PinPrompt), hashes each password with SHA-256, and
    // reports equal-hash groups. Each secret is cleared right after
    // hashing, hashes are zeroed after grouping, and neither is
    // ever persisted. Secure notes are excluded. A cancelled PIN
    // prompt or session lock aborts the scan; a wrong PIN or a
    // PIN lockout skips that record only.
    public PasswordReuseResult CheckPasswordReuse(Action<int, int>? progress = null)
    {
        using var operation = SessionSecurity.BeginOperation();
        using var lease = Lease.Acquire();
        var candidates = ListRecords()
            .Where(r => !string.Equals(r.RecordType, "secure-note", StringComparison.Ordinal))
            .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.RecordId, StringComparer.Ordinal)
            .ToList();
        var hashes = new List<(CredentialMetadata Metadata, byte[] Hash)>(candidates.Count);
        var skipped = new List<(CredentialMetadata Metadata, string Reason)>();
        try
        {
            int done = 0;
            foreach (var meta in candidates)
            {
                SecretActionContext.Check();
                try
                {
                    using var record = OpenRecord(meta.RecordId, lease);
                    hashes.Add((meta, SHA256.HashData(record.PasswordUtf8.Span)));
                }
                catch (VaultPinException)
                {
                    skipped.Add((meta, "Wrong PIN entered."));
                }
                catch (VaultPinLockoutException)
                {
                    skipped.Add((meta, "PIN entry is temporarily locked out."));
                }
                done++;
                progress?.Invoke(done, candidates.Count);
            }
            return PasswordReuseReport.Evaluate(hashes, skipped);
        }
        finally
        {
            foreach ((_, byte[] hash) in hashes)
                CryptographicOperations.ZeroMemory(hash);
        }
    }

    private SecretRecord OpenAuthorizedRecord(LocalVaultSnapshot vault, CredentialFile record, SecretBuffer master,
        SecretOperationLease.Lease lease, CancellationToken cacheSession = default, SecretBuffer? exportCardKey = null,
        bool requireTypedPin = false, Action? afterPinAuthorization = null)
    {
        string vaultId = vault.Identity.VaultId;
        PinLockout.RequireNotLocked(vaultId, record.RecordId);
        string scope = PinScope(vaultId, record);
        SecretRecord opened;
        try
        {
            var cached = requireTypedPin ? [] : pins.Snapshot(scope);
            try
            {
                opened = OpenFromSnapshot(vault, record, master, lease, cached, exportCardKey);
            }
            finally
            {
                foreach (var pin in cached)
                    pin.Dispose();
            }
        }
        catch (VaultPinException)
        {
            SecretActionContext.Check();
            using var typed = PinPrompt?.Invoke(record.Metadata.Name) ?? throw new OperationCanceledException();
            afterPinAuthorization?.Invoke();
            PinLockout.RequireNotLocked(vaultId, record.RecordId);
            try
            {
                opened = OpenFromSnapshot(vault, record, master, lease, [typed], exportCardKey);
            }
            catch (VaultPinException)
            {
                PinLockout.RecordFailure(vaultId, record.RecordId);
                throw;
            }
            return CompleteRecordOpen(opened, () =>
            {
                PinLockout.RecordSuccess(vaultId, record.RecordId);
                if (!requireTypedPin)
                    SessionSecurity.TryRunWhileCurrent(cacheSession, () => pins.Add(typed, scope));
            });
        }
        return CompleteRecordOpen(opened, () => PinLockout.RecordSuccess(vaultId, record.RecordId));
    }

    internal static SecretRecord CompleteRecordOpen(SecretRecord opened, Action finish)
    {
        try
        {
            SecretActionContext.Check();
            finish();
            SecretActionContext.Check();
            return opened;
        }
        catch
        {
            opened.Dispose();
            throw;
        }
    }

    private static string PinScope(string vaultId, CredentialFile record) =>
        vaultId + "/" + record.RecordId + "/" + record.Sealed.Tag;

    private SecretRecord OpenFromSnapshot(
        LocalVaultSnapshot v,
        CredentialFile f,
        SecretBuffer master,
        SecretOperationLease.Lease lease,
        IReadOnlyList<SecretBuffer> candidates,
        SecretBuffer? exportCardKey = null)
    {
        var component = new RecordComponent
        {
            RecordId = f.RecordId,
            RecordVersion = f.RecordVersion,
            Sealed = f.Sealed.ToSealedComponent()
        };
        var m = f.Metadata;
        var context = new RecordOpenContext
        {
            UserId = v.Identity.UserId,
            VaultId = v.Identity.VaultId,
            ExpectedMetadata = new RecordMetadata
            {
                RecordId = f.RecordId,
                RecordVersion = f.RecordVersion,
                IsSecureNote = m.RecordType == "secure-note",
                Name = m.Name,
                Url = m.Url,
                Username = m.Username,
                Created = DateTimeOffset.Parse(m.Created),
                Modified = DateTimeOffset.Parse(m.Modified),
                PasswordChanged = DateTimeOffset.Parse(m.PasswordChanged)
            }
        };
        try
        {
            // Tags and the age-limit override ride the
            // signature-verified file metadata, not the sealed
            // plaintext; copy them onto the opened record.
            var opened = CheckedOpen(component, context, lease, candidates, master, exportCardKey);
            try
            {
                opened.Tags = new List<string>(f.Metadata.Tags);
                opened.PasswordMaxAgeDays = f.Metadata.PasswordMaxAgeDays;
                return opened;
            }
            catch
            {
                opened.Dispose();
                throw;
            }
        }
        finally
        {
            component.Sealed.Clear();
        }
    }

    private SecretRecord CheckedOpen(RecordComponent component, RecordOpenContext context, SecretOperationLease.Lease lease, IReadOnlyList<SecretBuffer> candidates, SecretBuffer master, SecretBuffer? exportCardKey = null)
    {
        var result = exportCardKey is null
            ? RecordCrypto.OpenRecord(component, context, OpenPrivateKey, true, lease, candidates, master)
            : RecordCrypto.OpenRecordWithCardKey(component, context, lease, candidates, master, null, exportCardKey);
        try
        {
            result.IsSecureNote = context.ExpectedMetadata?.IsSecureNote == true;
            SecretActionContext.Check();
            return result;
        }
        catch
        {
            result.Dispose();
            throw;
        }
    }

    public void StageSave(SecretInput input, string? expectedRecordSeal = null)
    {
        try
        {
            using var operation = BeginCertificateWrite(out var session);
            string? pinScope = null;
            Store.Update(v =>
            {
                if (!CertificatesReady)
                    throw new InvalidOperationException("Certificates unavailable.");
                using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("Signing key unavailable.");
                if (CertificateSelector.SigningKeyIdForRsa(sign) != v.Identity.SigningKeyId || v.RevokedKeys.Contains(v.Identity.SigningKeyId))
                    throw new InvalidOperationException("Select the active non-revoked signing certificate.");
                var old = v.Records.SingleOrDefault(r => r.RecordId == input.RecordId);
                if (expectedRecordSeal is not null && (old is null ||
                    !string.Equals(LocalVaultStore.CopyHash(old), expectedRecordSeal, StringComparison.Ordinal)))
                    throw new InvalidOperationException("The selected browser login changed. Look up the site again.");
                input.RecordVersion = checked((old?.RecordVersion ?? 0) + 1);
                if (string.IsNullOrEmpty(input.RecordId))
                    input.RecordId = Guid.NewGuid().ToString("N");
                if (input.IsSecureNote)
                {
                    input.Name = "Secure note";
                    input.Url = "";
                    input.Username = "";
                }

                RecordPin.ValidatePin(input.PinUtf8.Span);
                using var master = Store.Master(v);
                using RSA wrap = EncCert!.GetRSAPublicKey()!;
                using RSA? recovery = OpenConfiguredRecoveryPublicKey();
                MLDsa? pq = PqKeyForSeal(v);
                var component = RecordCrypto.SealRecord(input, v.Identity.UserId, v.Identity.VaultId, wrap, CertificateSelector.KeyIdForCertificate(EncCert!), recovery, RecoveryCert is null ? null : CertificateSelector.KeyIdForCertificate(RecoveryCert), master);
                try
                {
                    var f = new CredentialFile
                    {
                        Version = 3,
                        RecordId = input.RecordId,
                        RecordVersion = input.RecordVersion,
                        Sealed = SealedRecordDto.FromSealedComponent(component.Sealed),
                        Metadata = new CredentialMetadata
                        {
                            RecordId = input.RecordId,
                            RecordVersion = input.RecordVersion,
                            RecordType = input.IsSecureNote ? "secure-note" : null,
                            Name = input.Name,
                            Url = input.Url,
                            Username = input.Username,
                            Tags = input.Tags is null ? (old?.Metadata.Tags ?? new()) : TagNames.Normalize(input.Tags),
                            Created = input.Created.ToString("O"),
                            Modified = input.Modified.ToString("O"),
                            PasswordChanged = input.PasswordChanged.ToString("O"),
                            PasswordMaxAgeDays = input.IsSecureNote ? old?.Metadata.PasswordMaxAgeDays : input.PasswordMaxAgeDays
                        }
                    };
                    CredentialSigner.SignDual(f, sign, pq);
                    if (old is not null)
                        v.Records.Remove(old);
                    v.Records.Add(f);
                    pinScope = PinScope(v.Identity.VaultId, f);
                }
                finally
                {
                    component.Sealed.Clear();
                }
            });
            ApplyPinCacheLifetime();
            SecretActionContext.Check();
            SessionSecurity.TryRunWhileCurrent(session, () => pins.Add(input.PinUtf8, pinScope!));
        }
        finally
        {
            input.Clear();
        }
    }

    public void Delete(string id) => DeleteRecords([id]);

    public void DeleteRecords(IReadOnlyList<string> ids)
    {
        ArgumentNullException.ThrowIfNull(ids);
        using var operation = SessionSecurity.BeginOperation();
        string? vaultId = null;
        var wanted = new HashSet<string>(ids, StringComparer.Ordinal);
        Store.Update(v =>
        {
            vaultId = v.Identity.VaultId;
            v.Records.RemoveAll(r => wanted.Contains(r.RecordId));
        });
        if (!string.IsNullOrEmpty(vaultId))
            foreach (string id in wanted)
                PinLockout.RemoveRecord(vaultId, id);
    }

    // Replace the tags of several records without touching their
    // seals. Only Metadata.Tags changes: the version and stamps stay
    // put because the sealed plaintext binds them (RecordCrypto
    // rejects any mismatch on open), while each touched record gets
    // fresh authorship signatures over its new tags (RSA plus the
    // vault PQ key when enrolled). Records signed by a revoked key
    // are refused: re-signing them would silently launder a
    // compromised signer's copy under the active key and break its
    // pinned copy. The whole batch is atomic.
    public void SetRecordTags(IReadOnlyList<string> recordIds, IReadOnlyList<string> tags)
    {
        ArgumentNullException.ThrowIfNull(recordIds);
        ArgumentNullException.ThrowIfNull(tags);
        List<string> normalized = TagNames.Normalize(tags);
        using var operation = BeginCertificateWrite(signingOnly: true);
        Store.Update(v =>
        {
            using RSA sign = ActiveSigningKey(v);
            MLDsa? pq = v.Identity.IsPqEnrolled ? PqSigningKey() : null;
            var wanted = new HashSet<string>(recordIds, StringComparer.Ordinal);
            foreach (var record in v.Records.Where(r => wanted.Contains(r.RecordId)))
            {
                SecretActionContext.Check();
                RequireTaggable(v, record);
                record.Metadata.Tags = new List<string>(normalized);
                CredentialSigner.SignDual(record, sign, pq);
            }
        });
        SecretActionContext.Check();
    }

    // Rename one group across the vault: every record carrying the
    // old tag (any casing) gets the new tag instead. Records that
    // already carry the new tag simply lose the old one. Atomic, and
    // revoked-signer records fail the batch closed.
    public void RenameTag(string oldTag, string newTag)
    {
        ArgumentNullException.ThrowIfNull(oldTag);
        ArgumentNullException.ThrowIfNull(newTag);
        string replacement = TagNames.Normalize([newTag]).SingleOrDefault()
            ?? throw new ArgumentException("New group name is empty.");
        using var operation = BeginCertificateWrite(signingOnly: true);
        Store.Update(v =>
        {
            using RSA sign = ActiveSigningKey(v);
            MLDsa? pq = v.Identity.IsPqEnrolled ? PqSigningKey() : null;
            foreach (var record in v.Records.Where(r => r.Metadata.Tags.Contains(oldTag, StringComparer.OrdinalIgnoreCase)))
            {
                SecretActionContext.Check();
                RequireTaggable(v, record);
                var tags = record.Metadata.Tags
                    .Where(t => !t.Equals(oldTag, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (!tags.Contains(replacement, StringComparer.OrdinalIgnoreCase))
                    tags.Add(replacement);
                record.Metadata.Tags = TagNames.Normalize(tags);
                CredentialSigner.SignDual(record, sign, pq);
            }
        });
        SecretActionContext.Check();
    }

    // Remove one group from every record that carries it (any
    // casing). Records left with no tags become Ungrouped. Atomic,
    // and revoked-signer records fail the batch closed.
    public void DeleteTag(string tag)
    {
        ArgumentNullException.ThrowIfNull(tag);
        using var operation = BeginCertificateWrite(signingOnly: true);
        Store.Update(v =>
        {
            using RSA sign = ActiveSigningKey(v);
            MLDsa? pq = v.Identity.IsPqEnrolled ? PqSigningKey() : null;
            foreach (var record in v.Records.Where(r => r.Metadata.Tags.Contains(tag, StringComparer.OrdinalIgnoreCase)))
            {
                SecretActionContext.Check();
                RequireTaggable(v, record);
                record.Metadata.Tags = record.Metadata.Tags
                    .Where(t => !t.Equals(tag, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                CredentialSigner.SignDual(record, sign, pq);
            }
        });
        SecretActionContext.Check();
    }

    // Remove one tag from the given records (any casing),
    // leaving their other tags alone. Atomic; revoked-signer
    // records fail the batch closed.
    public void RemoveRecordTag(IReadOnlyList<string> recordIds, string tag)
    {
        ArgumentNullException.ThrowIfNull(recordIds);
        ArgumentNullException.ThrowIfNull(tag);
        using var operation = BeginCertificateWrite(signingOnly: true);
        Store.Update(v =>
        {
            using RSA sign = ActiveSigningKey(v);
            MLDsa? pq = v.Identity.IsPqEnrolled ? PqSigningKey() : null;
            var wanted = new HashSet<string>(recordIds, StringComparer.Ordinal);
            foreach (var record in v.Records.Where(r => wanted.Contains(r.RecordId) && r.Metadata.Tags.Contains(tag, StringComparer.OrdinalIgnoreCase)))
            {
                SecretActionContext.Check();
                RequireTaggable(v, record);
                record.Metadata.Tags = record.Metadata.Tags
                    .Where(t => !t.Equals(tag, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                CredentialSigner.SignDual(record, sign, pq);
            }
        });
        SecretActionContext.Check();
    }

    private RSA ActiveSigningKey(LocalVaultSnapshot vault)
    {
        if (!CertificatesReady)
            throw new InvalidOperationException("Certificates unavailable.");
        var sign = PrivateKey(SignCert) ?? throw new CryptographicException("Signing key unavailable.");
        try
        {
            if (CertificateSelector.SigningKeyIdForRsa(sign) != vault.Identity.SigningKeyId || vault.RevokedKeys.Contains(vault.Identity.SigningKeyId))
                throw new InvalidOperationException("Select the active non-revoked signing certificate.");
            return sign;
        }
        catch
        {
            sign.Dispose();
            throw;
        }
    }

    private static void RequireTaggable(LocalVaultSnapshot vault, CredentialFile record)
    {
        if (vault.RevokedKeys.Contains(record.Signature!.KeyId))
            throw new InvalidOperationException("Records from a revoked signer cannot be retagged. Renew or replace them first.");
    }

    public string RecoveryPhrase()
    {
        using var operation = SessionSecurity.BeginOperation();
        using var master = Store.Master(Store.Load());
        return VaultMnemonic.ToPhrase(master.Span);
    }

    public bool Export(string path, Func<SecretBuffer?>? readTpmPin = null)
    {
        RefreshPolicy();
        Policy.RequireEncryptedExport();
        Policy.RequireBackupLocation(path);
        RequireFreshExportAuthentication(readTpmPin);
        using var operation = BeginCertificateWrite();
        RequireSeparateExportPath(path);
        using RSA enc = EncCert?.GetRSAPublicKey() ?? throw new InvalidOperationException("Encryption certificate missing.");
        using RSA sign = PrivateKey(SignCert) ?? throw new InvalidOperationException("Signing key missing.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        var vault = Store.Load();
        MLDsa? pq = vault.Identity.IsPqEnrolled ? PqSigningKey() : null;
        string? recoveryId = recovery is null ? null : CertificateSelector.KeyIdForCertificate(RecoveryCert!);
        bool recoveryIncluded = recoveryId is not null && vault.Records.All(record =>
            record.Sealed.KeyId == recoveryId || record.Sealed.RecoveryKeyId == recoveryId);
        var protection = vault.Hardware?.Mode == VaultHardwareBinding.Tpm ? BackupProtection.Tpm : BackupProtection.Card;
        string fingerprint = VaultTransfer.Export(path, vault, enc, sign, recovery, pq);
        return backups.RecordExport(new(vault.Identity.VaultId, fingerprint, DateTimeOffset.UtcNow,
            protection, recoveryIncluded, pq is not null));
    }

    private void RequireSeparateExportPath(string path)
    {
        string fullPath = Path.GetFullPath(path);
        if (fullPath.Equals(Path.GetFullPath(Store.FilePath), StringComparison.OrdinalIgnoreCase) || backups.OwnsPath(fullPath))
            throw new InvalidOperationException("Choose a separate export file.");
    }

    internal BackupStatus? GetBackupStatus()
    {
        SessionSecurity.RequireUnlocked();
        return backups.Read(Store.Load().Identity.VaultId);
    }

    internal BackupVerification VerifyBackup(LocalVaultSnapshot candidate, SecretBuffer master, PortableArchive? portable,
        string fingerprint, CancellationToken session)
    {
        session.ThrowIfCancellationRequested();
        using var operation = SessionSecurity.BeginOperation(out var current);
        if (current != session)
            throw new OperationCanceledException();
        using var lease = Lease.Acquire();
        ValidateImportCandidate(candidate, master);
        foreach (var record in candidate.Records)
        {
            SecretActionContext.Check();
            using var exportKey = portable?.OpenRecordKey(record.RecordId, record.RecordVersion, record.Sealed.KeyId);
            using var opened = OpenAuthorizedRecord(candidate, record, master, lease, exportCardKey: exportKey,
                requireTypedPin: true);
        }
        SecretActionContext.Check();
        if (Store.Load().Identity.VaultId != candidate.Identity.VaultId)
            return new(candidate.Records.Count, false, false);
        var result = backups.RecordVerification(candidate.Identity.VaultId, fingerprint, candidate.Records.Count, DateTimeOffset.UtcNow);
        SecretActionContext.Check();
        return result;
    }

    public LocalVaultSnapshot ReadImport(string path) => ReadImport(path,
        SignCert ?? throw new InvalidOperationException("Select the trusted source signing certificate."));

    internal LocalVaultSnapshot ReadImport(string path, X509Certificate2 sourceSigner, X509Certificate2? sourceCard = null)
        => ReadImport(LocalVaultStore.ReadBounded(path), sourceSigner, sourceCard);

    internal LocalVaultSnapshot ReadImport(byte[] data, X509Certificate2 sourceSigner, X509Certificate2? sourceCard = null)
    {
        RequireSelectedKeyMonitoring();
        using var operation = SessionSecurity.BeginOperation();
        using RSA sign = sourceSigner.GetRSAPublicKey() ?? throw new CryptographicException("The source signing certificate must use RSA.");
        VaultSignatures.RequireRsaSize(sign.KeySize);
        if (sourceCard is not null)
        {
            if (!IsCardCertificate(sourceCard))
                throw new CryptographicException("The selected import recipient must be a PKI card.");
            RequireKeyMonitoring(sourceCard);
            using RSA key = sourceCard.GetRSAPrivateKey() ?? throw new CryptographicException("The source card is unavailable.");
            return VaultTransfer.Read(data, key, sign);
        }
        try
        {
            using RSA key = PrivateKey(EncCert) ?? throw new CryptographicException("Decryption key missing.");
            return VaultTransfer.Read(data, key, sign);
        }
        catch (CryptographicException)when (RecoveryCert is not null)
        {
            RequireKeyMonitoring(RecoveryCert);
            using RSA recovery = RecoveryCert.GetRSAPrivateKey() ?? throw new InvalidOperationException();
            return VaultTransfer.Read(data, recovery, sign);
        }
    }

    internal LocalVaultSnapshot ReadImportV3(string path, X509Certificate2 sourceSigner, string expectedPqKeyId, X509Certificate2? sourceCard = null)
        => ReadImportV3(LocalVaultStore.ReadBounded(path), sourceSigner, expectedPqKeyId, sourceCard);

    internal LocalVaultSnapshot ReadImportV3(byte[] data, X509Certificate2 sourceSigner, string expectedPqKeyId, X509Certificate2? sourceCard = null)
    {
        RequireSelectedKeyMonitoring();
        using var operation = SessionSecurity.BeginOperation();
        using RSA sign = sourceSigner.GetRSAPublicKey() ?? throw new CryptographicException("The source signing certificate must use RSA.");
        VaultSignatures.RequireRsaSize(sign.KeySize);
        if (sourceCard is not null)
        {
            if (!IsCardCertificate(sourceCard))
                throw new CryptographicException("The selected import recipient must be a PKI card.");
            RequireKeyMonitoring(sourceCard);
            using RSA key = sourceCard.GetRSAPrivateKey() ?? throw new CryptographicException("The source card is unavailable.");
            return VaultTransfer.ReadV3(data, key, sign, expectedPqKeyId);
        }
        try
        {
            using RSA key = PrivateKey(EncCert) ?? throw new CryptographicException("Decryption key missing.");
            return VaultTransfer.ReadV3(data, key, sign, expectedPqKeyId);
        }
        catch (CryptographicException)when (RecoveryCert is not null)
        {
            RequireKeyMonitoring(RecoveryCert);
            using RSA recovery = RecoveryCert.GetRSAPrivateKey() ?? throw new InvalidOperationException();
            return VaultTransfer.ReadV3(data, recovery, sign, expectedPqKeyId);
        }
    }

    private static void ValidateImportCandidate(LocalVaultSnapshot candidate, SecretBuffer master)
    {
        LocalVaultStore.Validate(candidate);
        if (candidate.Hardware is not null || candidate.DeviceMaster.Length != 0 ||
            master.Length != VaultMnemonic.EntropyBytes ||
            !CryptographicOperations.FixedTimeEquals(LocalVaultStore.Verifier(master.Span, candidate.Identity.VaultId), candidate.MasterVerifier))
            throw new CryptographicException("The archive or recovery phrase is invalid.");
    }

    public void Import(LocalVaultSnapshot candidate, SecretBuffer master, Func<SecretBuffer?>? readCurrentVaultPhrase = null)
    {
        RefreshPolicy();
        Policy.RequireVaultImport();
        RequireSelectedKeyMonitoring();
        try
        {
            if (RequiresHardwareEnrollment)
            {
                using var operation = BeginCertificateWrite();
                ValidateImportCandidate(candidate, master);
                using var lease = Lease.Acquire();
                using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("The enrolled signing key is unavailable.");
                using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new CryptographicException("The enrolled encryption key is unavailable.");
                using RSA? recovery = OpenConfiguredRecoveryPublicKey();
                string signer = CertificateSelector.SigningKeyIdForRsa(sign);
                var previousVault = Store.Exists ? Store.Load() : null;
                MLDsa? pq = PqKeyForImport(previousVault, candidate);
                Store.Import(candidate, master.Span, previous =>
                {
                    if (previous.Identity.SigningKeyId != signer || previous.RevokedKeys.Contains(signer))
                        throw new CryptographicException("The enrolled signing authority is unavailable.");
                }, previous =>
                {
                    if (previous.Identity.SigningKeyId != signer || previous.RevokedKeys.Contains(signer) ||
                        candidate.RevokedKeys.Contains(signer))
                        throw new CryptographicException("The destination signer cannot authorize this restore.");
                    if (candidate.Identity.SigningKeyId != signer)
                    {
                        candidate.Identity.RetiredSigningKeys.RemoveAll(key => key.KeyId == signer);
                        if (candidate.Identity.RetiredSigningKeys.Count >= 8)
                            throw new InvalidDataException("Signing history limit reached.");
                        candidate.Identity.RetiredSigningKeys.Add(new RetiredSigningKey
                        {
                            KeyId = candidate.Identity.SigningKeyId,
                            PublicKey = candidate.Identity.SigningPublicKey,
                            RetiredAt = DateTimeOffset.UtcNow.ToString("O")
                        });
                        candidate.Identity.SigningKeyId = signer;
                        candidate.Identity.SigningPublicKey = Convert.ToBase64String(sign.ExportSubjectPublicKeyInfo());
                    }
                    if (pq is not null)
                        AdoptDestinationPqSigner(candidate, pq);
                    ResealRecords(candidate, master, master, lease, wrap, sign, recovery, pq);
                    candidate.Hardware = previous.Hardware;
                    candidate.Version = previous.Version;
                });
                if (pq is not null)
                    PersistPqEnrollment(candidate.Identity.VaultId);
            }
            else
            {
                using var operation = SessionSecurity.BeginOperation();
                Store.Import(candidate, master.Span, previous => AuthorizeTrustChange(previous, readCurrentVaultPhrase));
            }
        }
        finally
        {
            ClearPqKey();
        }
        pins.Clear();
    }

    public bool ExportPortable(string path, SecretBuffer exportSecret, ExportSecretKind kind, Func<SecretBuffer?>? readTpmPin = null)
    {
        RefreshPolicy();
        Policy.RequirePortableExport();
        Policy.RequireBackupLocation(path);
        if (kind == ExportSecretKind.UserPassword)
            Policy.RequireExportPassphraseLength(Encoding.UTF8.GetCharCount(exportSecret.Span));
        RequireFreshExportAuthentication(readTpmPin);
        using var operation = BeginCertificateWrite();
        var vault = Store.Load();
        if (RequiresHardwareEnrollment && vault.Hardware?.Mode != VaultHardwareBinding.Tpm)
            throw new InvalidOperationException("Portable export is available for TPM-backed vaults. Card vaults move with their card or recovery card.");
        RequireSeparateExportPath(path);
        using RSA enc = EncCert?.GetRSAPublicKey() ?? throw new InvalidOperationException("Encryption certificate missing.");
        using RSA sign = PrivateKey(SignCert) ?? throw new InvalidOperationException("Signing key missing.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        MLDsa? pq = vault.Identity.IsPqEnrolled ? PqSigningKey() : null;
        string fingerprint = VaultTransfer.ExportPortable(path, vault, enc, sign, recovery, OpenPrivateKey, exportSecret, kind, pq);
        var protection = kind == ExportSecretKind.GeneratedCode ? BackupProtection.GeneratedCode : BackupProtection.Password;
        return backups.RecordExport(new(vault.Identity.VaultId, fingerprint, DateTimeOffset.UtcNow,
            protection, false, pq is not null));
    }

    internal PortableArchive ReadPortableImport(string path, X509Certificate2 sourceSigner, SecretBuffer exportSecret)
        => ReadPortableImport(LocalVaultStore.ReadBounded(path), sourceSigner, exportSecret);

    internal PortableArchive ReadPortableImport(byte[] data, X509Certificate2 sourceSigner, SecretBuffer exportSecret)
    {
        RequireSelectedKeyMonitoring();
        using var operation = SessionSecurity.BeginOperation();
        using RSA sign = sourceSigner.GetRSAPublicKey() ?? throw new CryptographicException("The source signing certificate must use RSA.");
        VaultSignatures.RequireRsaSize(sign.KeySize);
        return VaultTransfer.ReadPortable(data, exportSecret, sign);
    }

    internal PortableArchive ReadPortableImportV4(string path, X509Certificate2 sourceSigner, SecretBuffer exportSecret, string expectedPqKeyId)
        => ReadPortableImportV4(LocalVaultStore.ReadBounded(path), sourceSigner, exportSecret, expectedPqKeyId);

    internal PortableArchive ReadPortableImportV4(byte[] data, X509Certificate2 sourceSigner, SecretBuffer exportSecret, string expectedPqKeyId)
    {
        RequireSelectedKeyMonitoring();
        using var operation = SessionSecurity.BeginOperation();
        using RSA sign = sourceSigner.GetRSAPublicKey() ?? throw new CryptographicException("The source signing certificate must use RSA.");
        VaultSignatures.RequireRsaSize(sign.KeySize);
        return VaultTransfer.ReadPortableV4(data, exportSecret, sign, expectedPqKeyId);
    }

    public void ImportPortable(PortableArchive archive, SecretBuffer master, Func<SecretBuffer?>? readCurrentVaultPhrase = null, SecretOperationLease.Lease? lease = null)
    {
        RefreshPolicy();
        Policy.RequirePortableImport();
        RequireSelectedKeyMonitoring();
        var candidate = archive.Snapshot;
        try
        {
            if (RequiresHardwareEnrollment)
            {
                using var operation = BeginCertificateWrite();
                ValidateImportCandidate(candidate, master);
                using var held = Lease.Acquire();
                using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("The enrolled signing key is unavailable.");
                using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new CryptographicException("The enrolled encryption key is unavailable.");
                using RSA? recovery = OpenConfiguredRecoveryPublicKey();
                string signer = CertificateSelector.SigningKeyIdForRsa(sign);
                var previousVault = Store.Exists ? Store.Load() : null;
                MLDsa? pq = PqKeyForImport(previousVault, candidate);
                Store.Import(candidate, master.Span, previous =>
                {
                    if (previous.Identity.SigningKeyId != signer || previous.RevokedKeys.Contains(signer))
                        throw new CryptographicException("The enrolled signing authority is unavailable.");
                }, previous =>
                {
                    if (previous.Identity.SigningKeyId != signer || previous.RevokedKeys.Contains(signer) ||
                        candidate.RevokedKeys.Contains(signer))
                        throw new CryptographicException("The destination signer cannot authorize this restore.");
                    AdoptDestinationSigner(candidate, sign, signer);
                    if (pq is not null)
                        AdoptDestinationPqSigner(candidate, pq);
                    ResealRecords(candidate, master, master, held, wrap, sign, recovery, pq, archive);
                    candidate.Hardware = previous.Hardware;
                    candidate.Version = previous.Version;
                });
                if (pq is not null)
                    PersistPqEnrollment(candidate.Identity.VaultId);
            }
            else
            {
                using var operation = SessionSecurity.BeginOperation();
                using var owned = lease is null ? Lease.Acquire() : null;
                var previousVault = Store.Exists ? Store.Load() : null;
                MLDsa? pq = PqKeyForImport(previousVault, candidate);
                AdoptPortableCandidate(archive, master, lease ?? owned!, pq);
                Store.Import(candidate, master.Span, previous => AuthorizeTrustChange(previous, readCurrentVaultPhrase));
                if (pq is not null)
                    PersistPqEnrollment(candidate.Identity.VaultId);
            }
        }
        finally
        {
            ClearPqKey();
        }
        pins.Clear();
    }

    public sealed record MergeApplyResult(int Imported, int Replaced, int KeptBoth, int Skipped);

    // Selective recovery from a standard archive snapshot: applies
    // only the chosen incoming records into the live vault, which
    // keeps its identity. Each applied record is opened with its
    // own PIN and resealed to the destination vault. Atomic: any
    // failure leaves the live vault unchanged.
    public MergeApplyResult MergeStandard(LocalVaultSnapshot candidate, SecretBuffer sourceMaster,
        IReadOnlyList<MergeChoice> choices, Action<int, int>? progress = null)
    {
        RefreshPolicy();
        Policy.RequireVaultImport();
        return MergeCore(candidate, sourceMaster, null, choices, progress);
    }

    // Selective recovery from a portable archive. Same guarantees
    // as MergeStandard; record keys come from the export secret.
    public MergeApplyResult MergePortable(PortableArchive archive, SecretBuffer sourceMaster,
        IReadOnlyList<MergeChoice> choices, Action<int, int>? progress = null)
    {
        RefreshPolicy();
        Policy.RequirePortableImport();
        return MergeCore(archive.Snapshot, sourceMaster, archive, choices, progress);
    }

    private MergeApplyResult MergeCore(LocalVaultSnapshot candidate, SecretBuffer sourceMaster,
        PortableArchive? portable, IReadOnlyList<MergeChoice> choices, Action<int, int>? progress)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(sourceMaster);
        ArgumentNullException.ThrowIfNull(choices);
        RequireSelectedKeyMonitoring();
        using var operation = BeginCertificateWrite(out var session);
        ValidateImportCandidate(candidate, sourceMaster);
        if (!Store.Exists)
            throw new InvalidOperationException("Selective recovery needs an existing vault.");
        var preview = VaultMerge.Compare(Store.Load(), candidate);
        var plan = VaultMerge.ValidatePlan(preview, choices);
        var wanted = plan.Where(p => p.Action != MergeResolution.Skip).ToList();
        using var lease = Lease.Acquire();
        using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("The enrolled signing key is unavailable.");
        using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new CryptographicException("The enrolled encryption key is unavailable.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        string signer = CertificateSelector.SigningKeyIdForRsa(sign);
        ApplyPinCacheLifetime();
        return Store.MergeWithBackup(live =>
        {
            var fresh = VaultMerge.Compare(live, candidate);
            if (fresh.Count != preview.Count || fresh.Zip(preview).Any(pair =>
                pair.First.RecordId != pair.Second.RecordId || pair.First.Status != pair.Second.Status))
                throw new InvalidOperationException("The vault changed during preview. Reopen the recovery preview.");
            if (live.Identity.SigningKeyId != signer || live.RevokedKeys.Contains(signer))
                throw new CryptographicException("The enrolled signing authority is unavailable.");
            if (live.RevokedKeys.Contains(candidate.Identity.SigningKeyId))
                throw new InvalidDataException("The archive signer is revoked on this computer.");
            using var destMaster = Store.Master(live);
            MLDsa? pq = PqKeyForSeal(live);
            bool sameVault = live.Identity.VaultId.Equals(candidate.Identity.VaultId, StringComparison.Ordinal);
            int imported = 0, replaced = 0, keptBoth = 0, done = 0;
            foreach (var step in wanted)
            {
                SecretActionContext.Check();
                var file = candidate.Records.Single(r => r.RecordId == step.RecordId);
                using var exportKey = portable?.OpenRecordKey(file.RecordId, file.RecordVersion, file.Sealed.KeyId);
                using var opened = OpenAuthorizedRecord(candidate, file, sourceMaster, lease, session, exportKey);
                bool keepBoth = step.Action == MergeResolution.KeepBoth;
                string targetId = keepBoth ? Guid.NewGuid().ToString("N") : file.RecordId;
                var input = new SecretInput
                {
                    RecordId = targetId,
                    RecordVersion = keepBoth ? 1 : file.RecordVersion,
                    IsSecureNote = opened.IsSecureNote,
                    Name = opened.Name,
                    Url = opened.Url,
                    Username = opened.Username,
                    Tags = new List<string>(opened.Tags),
                    PasswordMaxAgeDays = opened.PasswordMaxAgeDays,
                    Created = opened.Created,
                    Modified = opened.Modified,
                    PasswordChanged = opened.PasswordChanged,
                };
                try
                {
                    input.PasswordUtf8 = opened.PasswordUtf8.Clone();
                    input.NotesUtf8 = opened.NotesUtf8.Clone();
                    input.PinUtf8 = opened.PinUtf8.Clone();
                    opened.Mfa.CopyTo(input.Mfa);
                    var component = RecordCrypto.SealRecord(input, live.Identity.UserId, live.Identity.VaultId, wrap,
                        CertificateSelector.KeyIdForCertificate(EncCert!), recovery,
                        RecoveryCert is null ? null : CertificateSelector.KeyIdForCertificate(RecoveryCert), destMaster);
                    try
                    {
                        var merged = new CredentialFile
                        {
                            Version = CredentialStore.CredentialFileVersion,
                            RecordId = targetId,
                            RecordVersion = input.RecordVersion,
                            Sealed = SealedRecordDto.FromSealedComponent(component.Sealed),
                            Metadata = new CredentialMetadata
                            {
                                RecordId = targetId,
                                RecordVersion = input.RecordVersion,
                                RecordType = input.IsSecureNote ? "secure-note" : null,
                                Name = input.IsSecureNote ? "Secure note" : input.Name,
                                Url = input.IsSecureNote ? "" : input.Url,
                                Username = input.IsSecureNote ? "" : input.Username,
                                Tags = TagNames.Normalize(input.Tags),
                                Created = input.Created.ToString("O"),
                                Modified = input.Modified.ToString("O"),
                                PasswordChanged = input.PasswordChanged.ToString("O"),
                                PasswordMaxAgeDays = input.IsSecureNote ? null : input.PasswordMaxAgeDays,
                            },
                        };
                        CredentialSigner.SignDual(merged, sign, pq);
                        live.Records.RemoveAll(r => r.RecordId == targetId);
                        live.Records.Add(merged);
                        live.RevokedCopies.Remove(targetId);
                        SessionSecurity.TryRunWhileCurrent(session, () => pins.Add(input.PinUtf8, PinScope(live.Identity.VaultId, merged)));
                    }
                    finally
                    {
                        component.Sealed.Clear();
                    }
                }
                finally
                {
                    input.Clear();
                }
                if (step.Action == MergeResolution.Import) imported++;
                else if (step.Action == MergeResolution.Replace) replaced++;
                else keptBoth++;
                done++;
                progress?.Invoke(done, wanted.Count);
            }
            if (sameVault)
                foreach (string key in candidate.RevokedKeys)
                    if (!live.RevokedKeys.Contains(key))
                        live.RevokedKeys.Add(key);
            return new MergeApplyResult(imported, replaced, keptBoth, plan.Count - wanted.Count);
        });
    }

    // Batch import of validated CSV entries as new password
    // records sharing one user-chosen batch PIN. Atomic with a
    // pre-import backup; pre-validated sizes keep seal-time
    // failures unreachable, and any failure leaves the vault
    // unchanged.
    public int ImportCsv(IReadOnlyList<CsvEntry> entries, SecretBuffer batchPin, Action<int, int>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(batchPin);
        RefreshPolicy();
        Policy.RequireVaultImport();
        if (entries.Count == 0)
            throw new ArgumentException("No CSV entries to import.", nameof(entries));
        RecordPin.ValidatePin(batchPin.Span);
        RequireSelectedKeyMonitoring();
        using var operation = BeginCertificateWrite(out var session);
        using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("The enrolled signing key is unavailable.");
        using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new CryptographicException("The enrolled encryption key is unavailable.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        string signer = CertificateSelector.SigningKeyIdForRsa(sign);
        ApplyPinCacheLifetime();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return Store.MergeWithBackup(live =>
        {
            if (live.Identity.SigningKeyId != signer || live.RevokedKeys.Contains(signer))
                throw new CryptographicException("The enrolled signing authority is unavailable.");
            if (live.Records.Count + entries.Count > Pwv2Limits.MaxRecords)
                throw new InvalidDataException("Importing these entries would exceed the vault record limit.");
            using var master = Store.Master(live);
            MLDsa? pq = PqKeyForSeal(live);
            int done = 0;
            foreach (var entry in entries)
            {
                SecretActionContext.Check();
                var input = new SecretInput
                {
                    RecordId = Guid.NewGuid().ToString("N"),
                    RecordVersion = 1,
                    IsSecureNote = false,
                    Name = entry.Name,
                    Url = entry.Url,
                    Username = entry.Username,
                    Tags = new List<string>(entry.Tags),
                    Created = now,
                    Modified = now,
                    PasswordChanged = now,
                };
                try
                {
                    input.PasswordUtf8 = SecretBuffer.FromText(entry.Password);
                    input.NotesUtf8 = SecretBuffer.FromText(entry.Notes);
                    input.PinUtf8 = batchPin.Clone();
                    var component = RecordCrypto.SealRecord(input, live.Identity.UserId, live.Identity.VaultId, wrap,
                        CertificateSelector.KeyIdForCertificate(EncCert!), recovery,
                        RecoveryCert is null ? null : CertificateSelector.KeyIdForCertificate(RecoveryCert), master);
                    try
                    {
                        var file = new CredentialFile
                        {
                            Version = CredentialStore.CredentialFileVersion,
                            RecordId = input.RecordId,
                            RecordVersion = input.RecordVersion,
                            Sealed = SealedRecordDto.FromSealedComponent(component.Sealed),
                            Metadata = new CredentialMetadata
                            {
                                RecordId = input.RecordId,
                                RecordVersion = input.RecordVersion,
                                Name = input.Name,
                                Url = input.Url,
                                Username = input.Username,
                                Tags = TagNames.Normalize(input.Tags),
                                Created = input.Created.ToString("O"),
                                Modified = input.Modified.ToString("O"),
                                PasswordChanged = input.PasswordChanged.ToString("O"),
                            },
                        };
                        CredentialSigner.SignDual(file, sign, pq);
                        live.Records.Add(file);
                        SessionSecurity.TryRunWhileCurrent(session, () => pins.Add(input.PinUtf8, PinScope(live.Identity.VaultId, file)));
                    }
                    finally
                    {
                        component.Sealed.Clear();
                    }
                }
                finally
                {
                    input.Clear();
                }
                done++;
                progress?.Invoke(done, entries.Count);
            }
            return entries.Count;
        });
    }

    internal void ImportFresh(LocalVaultSnapshot candidate, SecretBuffer master, VaultHardwareBinding hardware) =>
        ImportFreshHardware(candidate, master, hardware, null);

    internal void ImportFreshPortable(PortableArchive archive, SecretBuffer master, VaultHardwareBinding hardware) =>
        ImportFreshHardware(archive.Snapshot, master, hardware, archive);

    private void ImportFreshHardware(LocalVaultSnapshot candidate, SecretBuffer master, VaultHardwareBinding hardware, PortableArchive? portable)
    {
        if (!RequiresHardwareEnrollment)
            throw new InvalidOperationException("Fresh hardware import requires hardware enrollment.");
        if (Store.Exists)
            throw new InvalidOperationException("Vault already exists.");
        if (!string.Equals(Settings.EncThumbprint, hardware.Encryption, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Settings.SignThumbprint, hardware.Signing, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Settings.RecoveryThumbprint, hardware.Recovery, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The hardware enrollment changed during import.");
        RequireSelectedKeyMonitoring();
        using var operation = BeginCertificateWrite();
        ValidateImportCandidate(candidate, master);
        MLDsa? pq = null;
        if (PqSignatures.IsSupported)
            pq = EnsurePqEnrollmentKey();
        else if (candidate.Identity.IsPqEnrolled)
            throw new InvalidOperationException("ML-DSA signatures are not supported on this computer.");
        using var lease = Lease.Acquire();
        using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("The enrolled signing key is unavailable.");
        using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new CryptographicException("The enrolled encryption key is unavailable.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        string signer = CertificateSelector.SigningKeyIdForRsa(sign);
        try
        {
            AdoptDestinationSigner(candidate, sign, signer);
            if (pq is not null)
                AdoptDestinationPqSigner(candidate, pq);
            ResealRecords(candidate, master, master, lease, wrap, sign, recovery, pq, portable);
            candidate.Hardware = hardware;
            candidate.Version = 2;
            Store.Import(candidate, master.Span);
            if (pq is not null)
                PersistPqEnrollment(candidate.Identity.VaultId);
        }
        finally
        {
            ClearPqKey();
        }
        pins.Clear();
    }

    private void AdoptPortableCandidate(PortableArchive archive, SecretBuffer master, SecretOperationLease.Lease lease, MLDsa? pq)
    {
        var candidate = archive.Snapshot;
        ValidateImportCandidate(candidate, master);
        using RSA sign = PrivateKey(SignCert) ?? throw new CryptographicException("The enrolled signing key is unavailable.");
        using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new CryptographicException("The enrolled encryption key is unavailable.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        string signer = CertificateSelector.SigningKeyIdForRsa(sign);
        AdoptDestinationSigner(candidate, sign, signer);
        if (pq is not null)
            AdoptDestinationPqSigner(candidate, pq);
        ResealRecords(candidate, master, master, lease, wrap, sign, recovery, pq, archive);
    }

    private static void AdoptDestinationSigner(LocalVaultSnapshot candidate, RSA sign, string signer)
    {
        if (candidate.Identity.SigningKeyId != signer)
        {
            candidate.Identity.RetiredSigningKeys.RemoveAll(key => key.KeyId == signer);
            if (candidate.Identity.RetiredSigningKeys.Count >= 8)
                throw new InvalidDataException("Signing history limit reached.");
            candidate.Identity.RetiredSigningKeys.Add(new RetiredSigningKey
            {
                KeyId = candidate.Identity.SigningKeyId,
                PublicKey = candidate.Identity.SigningPublicKey,
                RetiredAt = DateTimeOffset.UtcNow.ToString("O")
            });
            candidate.Identity.SigningKeyId = signer;
            candidate.Identity.SigningPublicKey = Convert.ToBase64String(sign.ExportSubjectPublicKeyInfo());
        }
    }

    private static void AdoptDestinationPqSigner(LocalVaultSnapshot candidate, MLDsa destKey)
    {
        string id = PqSignatures.SigningKeyIdForMLDsa(destKey);
        if (candidate.Identity.PqSigningKeyId != id)
        {
            if (candidate.Identity.PqSigningKeyId is not null)
            {
                candidate.Identity.RetiredPqSigningKeys.RemoveAll(key => key.KeyId == id);
                if (candidate.Identity.RetiredPqSigningKeys.Count >= CredentialIdentity.MaxRetiredKeys)
                    throw new InvalidDataException("PQ signing history limit reached.");
                candidate.Identity.RetiredPqSigningKeys.Add(new RetiredSigningKey
                {
                    KeyId = candidate.Identity.PqSigningKeyId,
                    PublicKey = candidate.Identity.PqSigningPublicKey!,
                    RetiredAt = DateTimeOffset.UtcNow.ToString("O")
                });
            }
            candidate.Identity.PqSigningKeyId = id;
            candidate.Identity.PqSigningPublicKey = Convert.ToBase64String(destKey.ExportMLDsaPublicKey());
        }
    }

    // PQ key for sealing into a live vault snapshot. RSA-only vaults
    // stay RSA-only (null). Otherwise the enrolled key, adopting a
    // fresh local key (and persisting its seed) when the enrolled key
    // is unavailable: a transfer keeps the source identity whose seed
    // never leaves the source profile, and a lost seed file recovers
    // the same way. The old public key is retired for verification
    // of older artifacts. Platforms without ML-DSA fail here.
    private MLDsa? PqKeyForSeal(LocalVaultSnapshot v)
    {
        if (!v.Identity.IsPqEnrolled)
            return null;
        try
        {
            return PqSigningKey();
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or IOException)
        {
            // Fall through to fresh adoption below.
        }
        PqSignatures.RequireSupported();
        var fresh = EnsurePqEnrollmentKey();
        AdoptDestinationPqSigner(v, fresh);
        PersistPqEnrollment(v.Identity.VaultId);
        return fresh;
    }

    // PQ key for an import reseal. Null when neither side uses PQ
    // (pure RSA path). Otherwise the destination key, generating and
    // remembering a fresh enrollment when the destination vault is
    // RSA-only or its seed is unusable; the old public key is retired
    // by the adoption step. Platforms without ML-DSA fail here.
    private MLDsa? PqKeyForImport(LocalVaultSnapshot? previous, LocalVaultSnapshot candidate)
    {
        bool destPq = previous?.Identity.IsPqEnrolled == true;
        if (!destPq && !candidate.Identity.IsPqEnrolled)
            return null;
        PqSignatures.RequireSupported();
        if (destPq)
        {
            try
            {
                return PqSigningKey();
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or IOException)
            {
                // Destination seed unusable: recover with a fresh key.
                // The old public key stays verifiable via retirement.
            }
        }
        return EnsurePqEnrollmentKey();
    }

    public void RevokeSigner(string id)
    {
        using var op = SessionSecurity.BeginOperation();
        Store.Update(v =>
        {
            var key = v.Records.Single(r => r.RecordId == id).Signature!.KeyId;
            if (!v.RevokedKeys.Contains(key))
                v.RevokedKeys.Add(key);
            foreach (var r in v.Records.Where(r => r.Signature!.KeyId == key))
                v.RevokedCopies[r.RecordId] = LocalVaultStore.CopyHash(r);
        });
        pins.Clear();
    }

    public void EnrollSelectedSigner() => EnrollSelectedSigner(null);

    internal void EnrollSelectedSigner(Func<SecretBuffer?>? readRecoveryPhrase)
    {
        if (RequiresHardwareEnrollment)
            throw new InvalidOperationException("This vault uses its enrolled hardware signer.");
        using var op = BeginCertificateWrite(signingOnly: true);
        if (SignCert is null || !CertificateSelector.IsSigningCandidate(SignCert))
            throw new InvalidOperationException("Select a usable signing certificate.");
        if (!CertificateSelector.TestRsaPssSha256(SignCert))
            throw new CryptographicException("The replacement signing key could not prove possession.");
        using RSA sign = SignCert.GetRSAPublicKey() ?? throw new CryptographicException("Signing public key unavailable.");
        Store.Update(v =>
        {
            var id = CertificateSelector.SigningKeyIdForRsa(sign);
            if (v.RevokedKeys.Contains(id))
                throw new InvalidOperationException("Key is revoked.");
            if (id == v.Identity.SigningKeyId)
                return;
            if (v.Identity.RetiredSigningKeys.Count >= 8)
                throw new InvalidOperationException("Signing history limit reached.");
            AuthorizeTrustChange(v, readRecoveryPhrase);
            v.Identity.RetiredSigningKeys.Add(new RetiredSigningKey { KeyId = v.Identity.SigningKeyId, PublicKey = v.Identity.SigningPublicKey, RetiredAt = DateTimeOffset.UtcNow.ToString("O") });
            v.Identity.SigningKeyId = id;
            v.Identity.SigningPublicKey = Convert.ToBase64String(sign.ExportSubjectPublicKeyInfo());
        });
    }

    private void AuthorizeTrustChange(LocalVaultSnapshot vault, Func<SecretBuffer?>? readRecoveryPhrase)
    {
        var certificates = AvailableCertificates();
        try
        {
            if (!certificates.Any(cert => ProveActiveSigner(vault, cert)))
                VerifyRecoveryAuthority(vault, readRecoveryPhrase);
        }
        finally
        {
            foreach (var cert in certificates)
                cert.Dispose();
        }
    }

    public string ResealAll(bool rotateMaster)
    {
        using var op = BeginCertificateWrite();
        using var lease = Lease.Acquire();
        return Store.Transaction(candidate =>
        {
            if (candidate.RevokedKeys.Contains(candidate.Identity.SigningKeyId))
                throw new InvalidOperationException("Enroll a non-revoked signer first.");
            using var current = Store.Master(candidate);
            using var master = rotateMaster ? new SecretBuffer(16) : current.Clone();
            if (rotateMaster)
                RandomNumberGenerator.Fill(master.Span);
            using RSA wrap = EncCert?.GetRSAPublicKey() ?? throw new InvalidOperationException();
            using RSA sign = PrivateKey(SignCert) ?? throw new InvalidOperationException();
            if (CertificateSelector.SigningKeyIdForRsa(sign) != candidate.Identity.SigningKeyId)
                throw new InvalidOperationException("Select enrolled signing certificate.");
            using RSA? recovery = OpenConfiguredRecoveryPublicKey();
            MLDsa? pq = PqKeyForSeal(candidate);

            ResealRecords(candidate, current, master, lease, wrap, sign, recovery, pq);

            candidate.MasterVerifier = LocalVaultStore.Verifier(master.Span, candidate.Identity.VaultId);
            Store.SetMaster(candidate, master.Span);
            pins.Clear();
            return VaultMnemonic.ToPhrase(master.Span);
        });
    }

    private void ResealRecords(LocalVaultSnapshot candidate, SecretBuffer current, SecretBuffer master,
        SecretOperationLease.Lease lease, RSA wrap, RSA sign, RSA? recovery, MLDsa? pqSign, PortableArchive? portable = null)
    {
        ApplyPinCacheLifetime();
        foreach (var f in candidate.Records)
        {
            SecretActionContext.Check();
            using var exportKey = portable?.OpenRecordKey(f.RecordId, f.RecordVersion, f.Sealed.KeyId);
            using var record = exportKey is null
                ? OpenAuthorizedRecord(candidate, f, current, lease)
                : OpenAuthorizedRecord(candidate, f, current, lease, default, exportKey);
            var input = new SecretInput
            {
                RecordId = record.RecordId,
                RecordVersion = record.RecordVersion,
                IsSecureNote = record.IsSecureNote,
                Name = record.Name,
                Url = record.Url,
                Username = record.Username,
                Created = record.Created,
                Modified = record.Modified,
                PasswordChanged = record.PasswordChanged
            };
            try
            {
                input.PasswordUtf8 = record.PasswordUtf8.Clone();
                input.NotesUtf8 = record.NotesUtf8.Clone();
                record.Mfa.CopyTo(input.Mfa);
                input.PinUtf8 = record.PinUtf8.Clone();
                var component = RecordCrypto.SealRecord(input, candidate.Identity.UserId, candidate.Identity.VaultId, wrap, CertificateSelector.KeyIdForCertificate(EncCert!), recovery, RecoveryCert is null ? null : CertificateSelector.KeyIdForCertificate(RecoveryCert), master);
                try
                {
                    f.Sealed = SealedRecordDto.FromSealedComponent(component.Sealed);
                    CredentialSigner.SignDual(f, sign, pqSign);
                    candidate.RevokedCopies.Remove(f.RecordId);
                }
                finally
                {
                    component.Sealed.Clear();
                }
            }
            finally
            {
                input.Clear();
            }
        }

    }

    internal void ApplyPinCacheLifetime() =>
        pins.TimeToLive = TimeSpan.FromMinutes(EffectivePinCacheMinutes());

    public void Dispose()
    {
        if (ownsCardMonitor)
            cardMonitor?.Dispose();
        disposed = true;
        SessionSecurity.ClearingSecrets -= pins.Clear;
        SessionSecurity.ClearingSecrets -= ClearTpmKey;
        SessionSecurity.ClearingSecrets -= ClearPqKey;
        ClearTpmKey();
        ClearPqKey();
        lock (revocationGate)
        {
            revocationGeneration++;
            revocationByThumbprint.Clear();
        }
        pins.Dispose();
        BrowserService.Dispose();
        EncCert?.Dispose();
        SignCert?.Dispose();
        RecoveryCert?.Dispose();
    }
}
