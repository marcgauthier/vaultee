using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

namespace Vaultee.Services;
internal sealed class RecoveryCertificateUnavailableException() : InvalidOperationException(
    "The configured recovery certificate is unavailable. Restore it or explicitly change Recovery in Settings.");
internal sealed class RevocationCheckPendingException() : InvalidOperationException(
    "Certificate revocation check in progress. Try again when it finishes.");

public sealed class AppController : IDisposable
{
    public string AppDirectory { get; }
    public AppSettings Settings { get; }
    public LocalVaultStore Store { get; }
    public PinLockoutStore PinLockout { get; }
    public SecretOperationLease Lease => SecretOperationLease.Process;
    public X509Certificate2? EncCert { get; private set; }
    public X509Certificate2? SignCert { get; private set; }
    public X509Certificate2? RecoveryCert { get; private set; }
    public Func<string, SecretBuffer?>? PinPrompt { get; set; }
    internal Func<X509Certificate2, CertificateSelector.RevocationStatus> RevocationChecker { get; set; } = DefaultRevocationCheck;
    private static CertificateSelector.RevocationStatus DefaultRevocationCheck(X509Certificate2 cert) => CertificateSelector.CheckRevocation(cert);
    internal Func<X509Certificate2, CertificateSelector.PrivateKeyProtectionInfo> KeyProtectionInspector { get; set; } = static cert => CertificateSelector.InspectPrivateKeyProtection(cert);

    private readonly PinCache pins = new();
    private readonly SmartCardMonitor? cardMonitor;
    private readonly bool ownsCardMonitor;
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
    public AppController(string directory) : this(directory, new WindowsDpapiProtector(), ReadWindowsCertificates)
    {
        cardMonitor = new SmartCardMonitor(SessionSecurity.SmartCardMonitoringInterrupted);
        ownsCardMonitor = true;
    }

    internal AppController(string directory, IDataProtector protector, Func<X509Certificate2Collection> certificateSource,
        Func<DateTimeOffset>? clock = null, SmartCardMonitor? cardMonitor = null)
    {
        this.cardMonitor = cardMonitor;
        this.certificateSource = certificateSource;
        AppDirectory = directory;
        Settings = AppSettings.Load(Path.Combine(directory, "local-settings.json"));
        Store = new LocalVaultStore(Path.Combine(directory, "vault.vlt"), protector);
        PinLockout = new PinLockoutStore(Path.Combine(directory, "pin-lockout.dat"), protector, clock);
        SessionSecurity.ClearingSecrets += pins.Clear;
    }

    public void SaveSettings()
    {
        ApplyPinCacheLifetime();
        Settings.Save(Path.Combine(AppDirectory, "local-settings.json"));
    }
    public void ReloadCertificates()
    {
        var certificates = AvailableCertificates();
        try
        {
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
            throw new InvalidOperationException("Select usable encryption and signing certificates.");
        RequireSelectedKeyMonitoring(unlockAttempt);
        var vault = Store.Load();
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

    public IReadOnlyList<string> GetSoftwareExportableSelectedCertificateRoles()
    {
        var roles = new List<string>();
        if (EncCert is not null && KeyProtectionInspector(EncCert).IsSoftwareExportable)
            roles.Add("Encryption");
        if (SignCert is not null && KeyProtectionInspector(SignCert).IsSoftwareExportable)
            roles.Add("Signing");
        if (RecoveryCert is not null && KeyProtectionInspector(RecoveryCert).IsSoftwareExportable)
            roles.Add("Recovery");
        return roles;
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

    public string CreateVault()
    {
        using var operation = BeginCertificateWrite();
        if (Store.Exists)
            throw new InvalidOperationException("Vault already exists.");
        if (!CertificatesReady)
            throw new InvalidOperationException("Select usable certificates.");
        using var recovery = OpenConfiguredRecoveryPublicKey();
        using RSA pub = SignCert!.GetRSAPublicKey()!;
        var entropy = RandomNumberGenerator.GetBytes(16);
        try
        {
            var v = new LocalVaultSnapshot
            {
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
            Store.Save(v);
            return VaultMnemonic.ToPhrase(entropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(entropy);
        }
    }

    public List<CredentialMetadata> ListRecords()
    {
        using var operation = SessionSecurity.BeginOperation();
        var records = Store.Load().Records.Select(r => r.Metadata).OrderBy(r => r.Name).ToList();
        SecretActionContext.Check();
        return records;
    }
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
        RequireKeyMonitoring(selected);
        return selected.GetRSAPrivateKey();
    }

    public SecretRecord OpenRecord(string id, SecretOperationLease.Lease lease)
    {
        using var operation = SessionSecurity.BeginOperation(out var session);
        var v = Store.Load();
        var f = v.Records.Single(r => r.RecordId == id);
        using var master = Store.Master(v);
        ApplyPinCacheLifetime();
        return OpenAuthorizedRecord(v, f, master, lease, session);
    }

    private SecretRecord OpenAuthorizedRecord(LocalVaultSnapshot vault, CredentialFile record, SecretBuffer master,
        SecretOperationLease.Lease lease, CancellationToken cacheSession = default)
    {
        string vaultId = vault.Identity.VaultId;
        PinLockout.RequireNotLocked(vaultId, record.RecordId);
        string scope = PinScope(vaultId, record);
        SecretRecord opened;
        try
        {
            var cached = pins.Snapshot(scope);
            try
            {
                opened = OpenFromSnapshot(vault, record, master, lease, cached);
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
            PinLockout.RequireNotLocked(vaultId, record.RecordId);
            try
            {
                opened = OpenFromSnapshot(vault, record, master, lease, [typed]);
            }
            catch (VaultPinException)
            {
                PinLockout.RecordFailure(vaultId, record.RecordId);
                throw;
            }
            return CompleteRecordOpen(opened, () =>
            {
                PinLockout.RecordSuccess(vaultId, record.RecordId);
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
        IReadOnlyList<SecretBuffer> candidates)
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
            return CheckedOpen(component, context, lease, candidates, master);
        }
        finally
        {
            component.Sealed.Clear();
        }
    }

    private SecretRecord CheckedOpen(RecordComponent component, RecordOpenContext context, SecretOperationLease.Lease lease, IReadOnlyList<SecretBuffer> candidates, SecretBuffer master)
    {
        var result = RecordCrypto.OpenRecord(component, context, OpenPrivateKey, true, lease, candidates, master);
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

    public void StageSave(SecretInput input)
    {
        try
        {
            using var operation = BeginCertificateWrite(out var session);
            string? pinScope = null;
            Store.Update(v =>
            {
                if (!CertificatesReady)
                    throw new InvalidOperationException("Certificates unavailable.");
                using RSA sign = SignCert!.GetRSAPrivateKey()!;
                if (CertificateSelector.SigningKeyIdForRsa(sign) != v.Identity.SigningKeyId || v.RevokedKeys.Contains(v.Identity.SigningKeyId))
                    throw new InvalidOperationException("Select the active non-revoked signing certificate.");
                var old = v.Records.SingleOrDefault(r => r.RecordId == input.RecordId);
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
                            Tags = old?.Metadata.Tags ?? new(),
                            Created = input.Created.ToString("O"),
                            Modified = input.Modified.ToString("O"),
                            PasswordChanged = input.PasswordChanged.ToString("O")
                        }
                    };
                    CredentialSigner.Sign(f, sign);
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

    public void Delete(string id)
    {
        using var operation = SessionSecurity.BeginOperation();
        string? vaultId = null;
        Store.Update(v =>
        {
            vaultId = v.Identity.VaultId;
            v.Records.RemoveAll(r => r.RecordId == id);
        });
        if (!string.IsNullOrEmpty(vaultId))
            PinLockout.RemoveRecord(vaultId, id);
    }

    public string RecoveryPhrase()
    {
        using var operation = SessionSecurity.BeginOperation();
        using var master = Store.Master(Store.Load());
        return VaultMnemonic.ToPhrase(master.Span);
    }

    public void Export(string path)
    {
        using var operation = BeginCertificateWrite();
        if (Path.GetFullPath(path).Equals(Path.GetFullPath(Store.FilePath), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Choose a separate export file.");
        using RSA enc = EncCert?.GetRSAPublicKey() ?? throw new InvalidOperationException("Encryption certificate missing.");
        using RSA sign = SignCert?.GetRSAPrivateKey() ?? throw new InvalidOperationException("Signing card missing.");
        using RSA? recovery = OpenConfiguredRecoveryPublicKey();
        VaultTransfer.Export(path, Store.Load(), enc, sign, recovery);
    }

    public LocalVaultSnapshot ReadImport(string path) => ReadImport(path,
        SignCert ?? throw new InvalidOperationException("Select the trusted source signing certificate."));

    internal LocalVaultSnapshot ReadImport(string path, X509Certificate2 sourceSigner)
    {
        RequireSelectedKeyMonitoring();
        using var operation = SessionSecurity.BeginOperation();
        using RSA sign = sourceSigner.GetRSAPublicKey() ?? throw new CryptographicException("The source signing certificate must use RSA.");
        VaultSignatures.RequireRsaSize(sign.KeySize);
        try
        {
            using RSA key = EncCert?.GetRSAPrivateKey() ?? throw new CryptographicException("Decryption card missing.");
            return VaultTransfer.Read(path, key, sign);
        }
        catch (CryptographicException)when (RecoveryCert is not null)
        {
            using RSA recovery = RecoveryCert.GetRSAPrivateKey() ?? throw new InvalidOperationException();
            return VaultTransfer.Read(path, recovery, sign);
        }
    }

    public void Import(LocalVaultSnapshot candidate, SecretBuffer master, Func<SecretBuffer?>? readCurrentVaultPhrase = null)
    {
        RequireSelectedKeyMonitoring();
        using var operation = SessionSecurity.BeginOperation();
        Store.Import(candidate, master.Span, previous => AuthorizeTrustChange(previous, readCurrentVaultPhrase));
        pins.Clear();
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
            using RSA sign = SignCert?.GetRSAPrivateKey() ?? throw new InvalidOperationException();
            if (CertificateSelector.SigningKeyIdForRsa(sign) != candidate.Identity.SigningKeyId)
                throw new InvalidOperationException("Select enrolled signing certificate.");
            using RSA? recovery = OpenConfiguredRecoveryPublicKey();

            ApplyPinCacheLifetime();
            foreach (var f in candidate.Records)
            {
                SecretActionContext.Check();
                using var record = OpenAuthorizedRecord(candidate, f, current, lease);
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
                    input.PinUtf8 = record.PinUtf8.Clone();
                    var component = RecordCrypto.SealRecord(input, candidate.Identity.UserId, candidate.Identity.VaultId, wrap, CertificateSelector.KeyIdForCertificate(EncCert!), recovery, RecoveryCert is null ? null : CertificateSelector.KeyIdForCertificate(RecoveryCert), master);
                    try
                    {
                        f.Sealed = SealedRecordDto.FromSealedComponent(component.Sealed);
                        CredentialSigner.Sign(f, sign);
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

            candidate.MasterVerifier = LocalVaultStore.Verifier(master.Span, candidate.Identity.VaultId);
            Store.SetMaster(candidate, master.Span);
            pins.Clear();
            return VaultMnemonic.ToPhrase(master.Span);
        });
    }

    private void ApplyPinCacheLifetime() =>
        pins.TimeToLive = TimeSpan.FromMinutes(Settings.EffectivePinCacheMinutes());

    public void Dispose()
    {
        if (ownsCardMonitor)
            cardMonitor?.Dispose();
        disposed = true;
        SessionSecurity.ClearingSecrets -= pins.Clear;
        lock (revocationGate)
        {
            revocationGeneration++;
            revocationByThumbprint.Clear();
        }
        pins.Dispose();
        EncCert?.Dispose();
        SignCert?.Dispose();
        RecoveryCert?.Dispose();
    }
}
