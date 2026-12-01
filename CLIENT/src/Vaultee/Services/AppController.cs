using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

namespace Vaultee.Services;
public sealed class AppController : IDisposable
{
    public string AppDirectory { get; }
    public AppSettings Settings { get; }
    public LocalVaultStore Store { get; }
    public SecretOperationLease Lease => SecretOperationLease.Process;
    public X509Certificate2? EncCert { get; private set; }
    public X509Certificate2? SignCert { get; private set; }
    public X509Certificate2? RecoveryCert { get; private set; }
    public Func<string, SecretBuffer?>? PinPrompt { get; set; }

    private readonly PinCache pins = new();
    public AppController() : this(AppSettings.DefaultDirectory)
    {
    }

    private readonly Func<X509Certificate2Collection> certificateSource;
    internal X509Certificate2Collection AvailableCertificates() => certificateSource();
    public AppController(string directory) : this(directory, new WindowsDpapiProtector(), ReadWindowsCertificates)
    {
    }

    internal AppController(string directory, IDataProtector protector, Func<X509Certificate2Collection> certificateSource)
    {
        this.certificateSource = certificateSource;
        AppDirectory = directory;
        Settings = AppSettings.Load(Path.Combine(directory, "local-settings.json"));
        Store = new LocalVaultStore(Path.Combine(directory, "vault.vlt"), protector);
        SessionSecurity.Locked += OnLocked;
    }

    public void SaveSettings() => Settings.Save(Path.Combine(AppDirectory, "local-settings.json"));
    public void ReloadCertificates()
    {
        EncCert?.Dispose();
        SignCert?.Dispose();
        RecoveryCert?.Dispose();
        var certificates = AvailableCertificates();
        EncCert = Settings.EncThumbprint is null ? null : CertificateSelector.FindByThumbprint(certificates, Settings.EncThumbprint);
        SignCert = Settings.SignThumbprint is null ? null : CertificateSelector.FindByThumbprint(certificates, Settings.SignThumbprint);
        RecoveryCert = Settings.RecoveryThumbprint is null ? null : CertificateSelector.FindByThumbprint(certificates, Settings.RecoveryThumbprint);
    }

    private static X509Certificate2Collection ReadWindowsCertificates()
    {
        using var store = CertificateSelector.OpenStore(StoreName.My, StoreLocation.CurrentUser);
        return store.Certificates;
    }

    public bool CertificatesReady => EncCert is not null && SignCert is not null && CertificateSelector.IsEncryptionCandidate(EncCert) && CertificateSelector.IsSigningCandidate(SignCert);

    public string CreateVault()
    {
        using var operation = SessionSecurity.BeginOperation();
        if (Store.Exists)
            throw new InvalidOperationException("Vault already exists.");
        if (!CertificatesReady)
            throw new InvalidOperationException("Select usable certificates.");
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

    public List<CredentialMetadata> ListRecords() => Store.Load().Records.Select(r => r.Metadata).OrderBy(r => r.Name).ToList();
    private RSA? OpenPrivateKey(string keyId)
    {
        foreach (var cert in AvailableCertificates())
        {
            if (cert.HasPrivateKey && CertificateSelector.KeyIdForCertificate(cert) == keyId)
                return cert.GetRSAPrivateKey();
        }

        return null;
    }

    public SecretRecord OpenRecord(string id, SecretOperationLease.Lease lease)
    {
        using var operation = SessionSecurity.BeginOperation();
        var v = Store.Load();
        var f = v.Records.Single(r => r.RecordId == id);
        using var master = Store.Master(v);
        ApplyPinCacheLifetime();
        var cached = pins.Snapshot();
        try
        {
            try
            {
                return OpenFromSnapshot(v, f, master, lease, cached);
            }
            catch (VaultPinException)
            {
                using var typed = PinPrompt?.Invoke(f.Metadata.Name) ?? throw new OperationCanceledException();
                var result = OpenFromSnapshot(v, f, master, lease, new[] { typed });
                pins.Add(typed);
                return result;
            }
        }
        finally
        {
            foreach (var p in cached)
                p.Dispose();
        }
    }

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
        var result = RecordCrypto.OpenRecord(component, context, OpenPrivateKey, RecoveryCert is not null, lease, candidates, master);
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
        using var operation = SessionSecurity.BeginOperation();
        try
        {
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
                using RSA? recovery = RecoveryCert?.GetRSAPublicKey();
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
                }
                finally
                {
                    component.Sealed.Clear();
                }
            });
            ApplyPinCacheLifetime();
            pins.Add(input.PinUtf8);
        }
        finally
        {
            input.Clear();
        }
    }

    public void Delete(string id)
    {
        using var operation = SessionSecurity.BeginOperation();
        Store.Update(v => v.Records.RemoveAll(r => r.RecordId == id));
    }

    public string RecoveryPhrase()
    {
        using var operation = SessionSecurity.BeginOperation();
        using var master = Store.Master(Store.Load());
        return VaultMnemonic.ToPhrase(master.Span);
    }

    public void Export(string path)
    {
        using var operation = SessionSecurity.BeginOperation();
        if (Path.GetFullPath(path).Equals(Path.GetFullPath(Store.FilePath), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Choose a separate export file.");
        using RSA enc = EncCert?.GetRSAPublicKey() ?? throw new InvalidOperationException("Encryption certificate missing.");
        using RSA sign = SignCert?.GetRSAPrivateKey() ?? throw new InvalidOperationException("Signing card missing.");
        using RSA? recovery = RecoveryCert?.GetRSAPublicKey();
        VaultTransfer.Export(path, Store.Load(), enc, sign, recovery);
    }

    public LocalVaultSnapshot ReadImport(string path)
    {
        using var operation = SessionSecurity.BeginOperation();
        using RSA sign = SignCert?.GetRSAPublicKey() ?? throw new InvalidOperationException("Select the trusted source signing certificate.");
        using RSA key = EncCert?.GetRSAPrivateKey() ?? throw new InvalidOperationException("Decryption card missing.");
        try
        {
            return VaultTransfer.Read(path, key, sign);
        }
        catch (CryptographicException)when (RecoveryCert is not null)
        {
            using RSA recovery = RecoveryCert.GetRSAPrivateKey() ?? throw new InvalidOperationException();
            return VaultTransfer.Read(path, recovery, sign);
        }
    }

    public void Import(LocalVaultSnapshot candidate, SecretBuffer master)
    {
        using var operation = SessionSecurity.BeginOperation();
        Store.Import(candidate, master.Span);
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

    public void EnrollSelectedSigner()
    {
        using var op = SessionSecurity.BeginOperation();
        using RSA sign = SignCert?.GetRSAPrivateKey() ?? throw new InvalidOperationException();
        var proof = RandomNumberGenerator.GetBytes(32);
        var signature = sign.SignData(proof, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        if (!sign.VerifyData(proof, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException();
        Store.Update(v =>
        {
            var id = CertificateSelector.SigningKeyIdForRsa(sign);
            if (v.RevokedKeys.Contains(id))
                throw new InvalidOperationException("Key is revoked.");
            if (id == v.Identity.SigningKeyId)
                return;
            if (v.Identity.RetiredSigningKeys.Count >= 8)
                throw new InvalidOperationException("Signing history limit reached.");
            v.Identity.RetiredSigningKeys.Add(new RetiredSigningKey { KeyId = v.Identity.SigningKeyId, PublicKey = v.Identity.SigningPublicKey, RetiredAt = DateTimeOffset.UtcNow.ToString("O") });
            v.Identity.SigningKeyId = id;
            v.Identity.SigningPublicKey = Convert.ToBase64String(sign.ExportSubjectPublicKeyInfo());
        });
    }

    public string ResealAll(bool rotateMaster)
    {
        const int MaxOperationPins = 64;
        using var op = SessionSecurity.BeginOperation();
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
            using RSA? recovery = RecoveryCert?.GetRSAPublicKey();

            ApplyPinCacheLifetime();
            var operationPins = new List<SecretBuffer>(pins.Snapshot());
            void RememberOperationPin(SecretBuffer pin)
            {
                if (pin.Length != RecordPin.Length) return;
                for (int i = 0; i < operationPins.Count; i++)
                {
                    if (CryptographicOperations.FixedTimeEquals(operationPins[i].Span, pin.Span))
                    {
                        if (i > 0)
                        {
                            var match = operationPins[i];
                            operationPins.RemoveAt(i);
                            operationPins.Insert(0, match);
                        }
                        return;
                    }
                }
                while (operationPins.Count >= MaxOperationPins)
                {
                    var evicted = operationPins[^1];
                    operationPins.RemoveAt(operationPins.Count - 1);
                    evicted.Dispose();
                }
                operationPins.Insert(0, pin.Clone());
            }

            try
            {
                foreach (var f in candidate.Records)
                {
                    SecretActionContext.Check();
                    SecretRecord record;
                    try
                    {
                        record = OpenFromSnapshot(candidate, f, current, lease, operationPins);
                        RememberOperationPin(record.PinUtf8);
                    }
                    catch (VaultPinException)
                    {
                        using var typed = PinPrompt?.Invoke(f.Metadata.Name) ?? throw new OperationCanceledException();
                        record = OpenFromSnapshot(candidate, f, current, lease, new[] { typed });
                        RememberOperationPin(typed);
                    }

                    using (record)
                    {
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
                            PasswordChanged = record.PasswordChanged,
                            PasswordUtf8 = record.PasswordUtf8.Clone(),
                            NotesUtf8 = record.NotesUtf8.Clone(),
                            PinUtf8 = record.PinUtf8.Clone()
                        };
                        try
                        {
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
                }
            }
            finally
            {
                foreach (var p in operationPins)
                    p.Dispose();
                operationPins.Clear();
            }

            candidate.MasterVerifier = LocalVaultStore.Verifier(master.Span, candidate.Identity.VaultId);
            Store.SetMaster(candidate, master.Span);
            pins.Clear();
            return VaultMnemonic.ToPhrase(master.Span);
        });
    }

    private void ApplyPinCacheLifetime()
    {
        var lifetime = TimeSpan.FromMinutes(Settings.EffectivePinCacheMinutes());
        if (pins.TimeToLive != lifetime)
            pins.Clear();
        pins.TimeToLive = lifetime;
    }

    private void OnLocked(object? sender, EventArgs e) => pins.Clear();
    public void Dispose()
    {
        SessionSecurity.Locked -= OnLocked;
        pins.Dispose();
        EncCert?.Dispose();
        SignCert?.Dispose();
        RecoveryCert?.Dispose();
    }
}
