using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public sealed class LocalVaultSnapshot
{
    public int Version { get; set; } = 1;
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public VaultHardwareBinding? Hardware { get; set; }
    public CredentialIdentity Identity { get; set; } = new();
    public List<CredentialFile> Records { get; set; } = new();
    public Dictionary<string, string> RevokedCopies { get; set; } = new();
    public List<string> RevokedKeys { get; set; } = new();
    public byte[] DeviceMaster { get; set; } = Array.Empty<byte>();
    public byte[] MasterVerifier { get; set; } = Array.Empty<byte>();
    public DateTimeOffset Created { get; set; } = DateTimeOffset.UtcNow;
}

public sealed record VaultHardwareBinding(string Mode, string Encryption, string Signing, string? Recovery, string? TpmKeyName)
{
    public const string Card = "pki-card";
    public const string Tpm = "tpm";
}

public sealed class LocalVaultStore
{
    public const int MaxBytes = 256 * 1024 * 1024;
    private readonly IDataProtector protector;
    private readonly bool requireHardware;
    private readonly object gate = new();
    public string FilePath
    {
        get;
    }

    // Administrative local-backup switch (AllowLocalBackup). When false, the
    // vault file is published without the .previous crash copy and imports or
    // merges skip the .before-import safety copy. Other files (settings, PIN
    // retry state) always keep their crash copies. Defaults to true.
    public bool AllowLocalBackup { get; set; } = true;

    public LocalVaultStore(string path, IDataProtector protector, bool requireHardware = false)
    {
        FilePath = path;
        this.protector = protector;
        this.requireHardware = requireHardware;
    }

    public bool Exists => File.Exists(FilePath);

    internal static readonly JsonSerializerOptions Options = new()
    {
        MaxDepth = 16,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
    };
    public LocalVaultSnapshot Load()
    {
        lock (gate)
        {
            var blob = ReadBounded(FilePath);
            try
            {
                var plain = protector.Unprotect(blob);
                try
                {
                    var snapshot = Parse(plain);
                    if (requireHardware && snapshot.Hardware is null)
                        throw new InvalidDataException("This local vault has no hardware enrollment.");
                    return snapshot;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }
        }
    }

    public static byte[] ReadBounded(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length < 1 || stream.Length > MaxBytes)
            throw new InvalidDataException("Vault exceeds the supported size.");
        var data = new byte[(int)stream.Length];
        stream.ReadExactly(data);
        return data;
    }

    public static LocalVaultSnapshot Parse(byte[] data)
    {
        using (var doc = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 16 }))
            CheckDuplicates(doc.RootElement);
        var value = JsonSerializer.Deserialize<LocalVaultSnapshot>(data, Options) ?? throw new InvalidDataException("Missing vault.");
        Validate(value);
        return value;
    }

    private static void CheckDuplicates(JsonElement node)
    {
        if (node.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in node.EnumerateObject())
            {
                if (!names.Add(p.Name))
                    throw new InvalidDataException("Duplicate property.");
                CheckDuplicates(p.Value);
            }
        }
        else if (node.ValueKind == JsonValueKind.Array)
            foreach (var item in node.EnumerateArray())
                CheckDuplicates(item);
    }

    public static IReadOnlyList<TrustedRecordSigner> Keys(LocalVaultSnapshot v) => new[]
    {
        new TrustedRecordSigner(v.Identity.SigningKeyId, Convert.FromBase64String(v.Identity.SigningPublicKey))
    }.Concat(v.Identity.RetiredSigningKeys.Select(k => new TrustedRecordSigner(k.KeyId, Convert.FromBase64String(k.PublicKey)))).ToList();
    public static IReadOnlyList<TrustedPqSigner> PqKeys(LocalVaultSnapshot v) =>
        v.Identity is { PqSigningKeyId: not null, PqSigningPublicKey: not null }
            ? new[]
            {
                new TrustedPqSigner(v.Identity.PqSigningKeyId, Convert.FromBase64String(v.Identity.PqSigningPublicKey))
            }.Concat(v.Identity.RetiredPqSigningKeys.Select(k => new TrustedPqSigner(k.KeyId, Convert.FromBase64String(k.PublicKey)))).ToList()
            : new List<TrustedPqSigner>();
    public static string CopyHash(CredentialFile record)
    {
        var bytes = CredentialStore.InnerToJson(record);
        try
        {
            return Convert.ToHexString(SHA256.HashData(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static void Validate(LocalVaultSnapshot v)
    {
        if ((v.Version != 1 || v.Hardware is not null) && (v.Version != 2 || !IsValidHardware(v.Hardware)))
            throw new InvalidDataException("Invalid or unsupported hardware enrollment.");
        if (v.Identity is null || !StrictJson.IsLowerHex(v.Identity.VaultId, 32) || string.IsNullOrWhiteSpace(v.Identity.UserId) || v.Identity.UserId.Length > 1024 || v.Records is null || v.Records.Count > 10000 || v.MasterVerifier.Length != 32 || v.Identity.RetiredSigningKeys.Count > 8 || v.Identity.RetiredPqSigningKeys is null || v.Identity.RetiredPqSigningKeys.Count > CredentialIdentity.MaxRetiredKeys || v.RevokedKeys.Count > 9 || v.RevokedCopies.Count > 10000)
            throw new InvalidDataException("Unsupported or invalid vault.");
        var ids = new HashSet<string>();
        var keys = Keys(v);
        foreach (var key in keys)
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(key.Spki, out var consumed);
            if (consumed != key.Spki.Length || rsa.KeySize < 2048 || rsa.KeySize > 4096 || key.KeyId != Convert.ToHexString(SHA256.HashData(key.Spki)).ToLowerInvariant())
                throw new InvalidDataException("Invalid signing trust.");
        }

        if (keys.Select(k => k.KeyId).Distinct().Count() != keys.Count)
            throw new InvalidDataException("Duplicate signer.");
        var pqIds = new List<string>();
        if (v.Identity.PqSigningKeyId is not null || v.Identity.PqSigningPublicKey is not null || v.Identity.RetiredPqSigningKeys.Count > 0)
        {
            if (v.Identity.PqSigningKeyId is null || v.Identity.PqSigningPublicKey is null)
                throw new InvalidDataException("Incomplete PQ signing trust.");
            ValidatePqKey(v.Identity.PqSigningKeyId, v.Identity.PqSigningPublicKey, pqIds);
            foreach (var retired in v.Identity.RetiredPqSigningKeys)
                ValidatePqKey(retired.KeyId, retired.PublicKey, pqIds);
            if (pqIds.Distinct().Count() != pqIds.Count)
                throw new InvalidDataException("Duplicate PQ signer.");
        }
        foreach (var id in v.RevokedKeys)
            if (!keys.Any(k => k.KeyId == id) && !pqIds.Contains(id))
                throw new InvalidDataException("Unknown revoked signer.");
        var pqKeys = PqKeys(v);
        bool requirePq = v.Identity.IsPqEnrolled;
        foreach (var r in v.Records)
        {
            if (!ids.Add(r.RecordId))
                throw new InvalidDataException("Duplicate record.");
            if ((r.PqSignature is not null) != requirePq)
                throw new InvalidDataException("PQ signature does not match vault enrollment.");
            var bytes = CredentialStore.InnerToJson(r);
            CryptographicOperations.ZeroMemory(bytes);
            CredentialSigner.Verify(r, keys, pqKeys, requirePq);
            if (!DateTimeOffset.TryParse(r.Metadata.Created, out _) || !DateTimeOffset.TryParse(r.Metadata.Modified, out _) || !DateTimeOffset.TryParse(r.Metadata.PasswordChanged, out _))
                throw new InvalidDataException("Invalid record date.");
            if (r.Sealed.PinKdf != RecordPin.KdfVaultPbkdf2V1)
                throw new InvalidDataException("A vault-bound seal is required.");
            if (v.RevokedKeys.Contains(r.Signature!.KeyId) && (!v.RevokedCopies.TryGetValue(r.RecordId, out var hash) || hash != CopyHash(r)))
                throw new InvalidDataException("Changed record from revoked signer.");
        }
    }

    private static void ValidatePqKey(string keyId, string publicKey, List<string> ids)
    {
        if (!StrictJson.IsLowerHex(keyId, 64))
            throw new InvalidDataException("Invalid PQ signing trust.");
        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(publicKey);
        }
        catch (FormatException)
        {
            throw new InvalidDataException("Invalid PQ signing trust.");
        }
        if (raw.Length != PqSignatures.PublicKeySizeInBytes ||
            Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant() != keyId)
            throw new InvalidDataException("Invalid PQ signing trust.");
        using var key = PqSignatures.ImportPublicKey(raw);
        ids.Add(keyId);
    }

    private static bool IsValidHardware(VaultHardwareBinding? binding)
    {
        static bool Thumbprint(string? value) => value is { Length: 40 } && value.All(Uri.IsHexDigit);
        return binding is not null && Thumbprint(binding.Encryption) && Thumbprint(binding.Signing) &&
            (binding.Recovery is null || Thumbprint(binding.Recovery)) &&
            (binding.Mode switch
            {
                VaultHardwareBinding.Card => binding.TpmKeyName is null,
                VaultHardwareBinding.Tpm => binding.Encryption == binding.Signing &&
                    binding.TpmKeyName is { } name && name.StartsWith("Vaultee-", StringComparison.Ordinal) &&
                    Guid.TryParseExact(name[8..], "N", out _),
                _ => false
            });
    }

    public static byte[] Verifier(ReadOnlySpan<byte> master, string vaultId) => HMACSHA256.HashData(master, Encoding.UTF8.GetBytes("VAULTEE/MASTER-CHECK/1/" + vaultId));
    public SecretBuffer Master(LocalVaultSnapshot v)
    {
        var bytes = protector.Unprotect(v.DeviceMaster);
        try
        {
            if (bytes.Length != 16 || !CryptographicOperations.FixedTimeEquals(Verifier(bytes, v.Identity.VaultId), v.MasterVerifier))
                throw new CryptographicException("Invalid vault master.");
            return SecretBuffer.Copy(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void SetMaster(LocalVaultSnapshot v, ReadOnlySpan<byte> master)
    {
        if (master.Length != 16 || !CryptographicOperations.FixedTimeEquals(Verifier(master, v.Identity.VaultId), v.MasterVerifier))
            throw new CryptographicException("Incorrect recovery phrase.");
        var bytes = master.ToArray();
        try
        {
            v.DeviceMaster = protector.Protect(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void Save(LocalVaultSnapshot value)
    {
        lock (gate)
        {
            Validate(value);
            if (requireHardware && value.Hardware is null)
                throw new InvalidDataException("The local vault must have a hardware enrollment.");
            using var verifiedMaster = Master(value);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(value, Options);
            try
            {
                if (bytes.Length > MaxBytes - 65536)
                    throw new InvalidDataException("Vault is too large.");
                var blob = protector.Protect(bytes);
                try
                {
                    Publish(FilePath, blob, new PublicationFiles { KeepPrevious = AllowLocalBackup });
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(blob);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    public void Update(Action<LocalVaultSnapshot> mutation)
    {
        lock (gate)
        {
            var v = Load();
            mutation(v);
            Save(v);
        }
    }

    public T Transaction<T>(Func<LocalVaultSnapshot, T> mutation)
    {
        lock (gate)
        {
            var candidate = Load();
            var result = mutation(candidate);
            Save(candidate);
            return result;
        }
    }

    // Load-mutate-save under one gate lock with the same encrypted
    // pre-import safety backup as Import. Used by selective
    // recovery merges, which replace only chosen records.
    public T MergeWithBackup<T>(Func<LocalVaultSnapshot, T> mutation)
    {
        lock (gate)
        {
            if (Exists)
                WritePreImportBackup();
            var candidate = Load();
            var result = mutation(candidate);
            Save(candidate);
            return result;
        }
    }

    // Encrypted safety copy of the live vault file. Callers hold the
    // gate; the owned plaintext buffer is cleared either way.
    private void WritePreImportBackup()
    {
        if (!AllowLocalBackup)
            return;
        var backup = ReadBounded(FilePath);
        try
        {
            Publish(FilePath + ".before-import-" + Guid.NewGuid().ToString("N"), backup);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(backup);
        }
    }

    internal static Action<string>? PublicationFaultForTests
    {
        get; set;
    }


    public static void Publish(string path, byte[] bytes) => Publish(path, bytes, new PublicationFiles());

    internal class PublicationFiles
    {
        internal bool KeepPrevious { get; set; } = true;
        internal virtual Stream Create(string path) => new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        internal virtual void Write(Stream stream, byte[] bytes) => stream.Write(bytes);
        internal virtual void Flush(Stream stream) => ((FileStream)stream).Flush(true);
        internal virtual void Close(Stream stream) => stream.Dispose();
        internal virtual void Commit(string temp, string target)
        {
            if (File.Exists(target)) File.Replace(temp, target, KeepPrevious ? target + ".previous" : null, false);
            else File.Move(temp, target);
        }
        internal virtual void Delete(string temp) => File.Delete(temp);
    }

    internal static void Publish(string path, byte[] bytes, PublicationFiles files, bool sessionBound = true)
    {
        var absolute = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(absolute)!);
        var temp = absolute + "." + Guid.NewGuid().ToString("N") + ".tmp";
        bool owned = false;
        Exception? failure = null;
        try
        {
            var stream = files.Create(temp);
            owned = true;
            Exception? writeFailure = null;
            try
            {
                PublicationFaultForTests?.Invoke("write");
                files.Write(stream, bytes);
                PublicationFaultForTests?.Invoke("flush");
                files.Flush(stream);
            }
            catch (Exception ex) { writeFailure = ex; throw; }
            finally
            {
                try { files.Close(stream); }
                catch (Exception closeError) when (writeFailure is not null)
                { throw new AggregateException(writeFailure, closeError); }
            }
            PublicationFaultForTests?.Invoke("publish");
            if (sessionBound)
                SecretActionContext.Commit(() => files.Commit(temp, absolute));
            else
                files.Commit(temp, absolute);
            owned = false;
        }
        catch (Exception ex) { failure = ex; throw; }
        finally
        {
            if (owned)
            {
                try { files.Delete(temp); }
                catch (Exception cleanupError) when (failure is not null)
                { throw new AggregateException(failure, cleanupError); }
            }
        }
    }

    public void Import(LocalVaultSnapshot candidate, ReadOnlySpan<byte> master, Action<LocalVaultSnapshot>? authorizeTrustChange = null,
        Action<LocalVaultSnapshot>? prepareReplacement = null)
    {
        lock (gate)
        {
            if (Exists)
            {
                var previous = Load();
                if (previous.RevokedKeys.Contains(candidate.Identity.SigningKeyId))
                    throw new InvalidDataException("The archive signer is already revoked on this computer.");
                if (previous.Identity.VaultId != candidate.Identity.VaultId ||
                    previous.Identity.SigningKeyId != candidate.Identity.SigningKeyId)
                {
                    if (authorizeTrustChange is null)
                        throw new CryptographicException("Replacing the vault authority requires authorization.");
                    authorizeTrustChange(previous);
                }
                if (previous.Identity.VaultId == candidate.Identity.VaultId)
                {
                    foreach (var key in previous.RevokedKeys)
                        if (!candidate.RevokedKeys.Contains(key))
                            candidate.RevokedKeys.Add(key);
                    foreach (var record in candidate.Records.Where(r => candidate.RevokedKeys.Contains(r.Signature!.KeyId)))
                    {
                        if (!previous.RevokedCopies.TryGetValue(record.RecordId, out var hash) || hash != CopyHash(record))
                            throw new InvalidDataException("Import would restore an untrusted revoked record.");
                        candidate.RevokedCopies[record.RecordId] = hash;
                    }
                }

                prepareReplacement?.Invoke(previous);
                WritePreImportBackup();
            }

            if (requireHardware && candidate.Hardware is null)
                throw new InvalidDataException("Restore requires hardware enrollment.");
            SetMaster(candidate, master);
            Save(candidate);
        }
    }

    // Keep the existing store-then-session publication lock order. A caller may
    // revalidate an already encrypted response against this verified snapshot
    // and admit it under the session gate before a concurrent save can commit.
    // The callback must be synchronous and must not wait for UI or browser I/O.
    public T WithVerifiedSnapshot<T>(Func<LocalVaultSnapshot, T> use)
    {
        ArgumentNullException.ThrowIfNull(use);
        lock (gate) return use(Load());
    }
}
