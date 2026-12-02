using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

// Portable TPM export kind. A UX hint only: both kinds feed the same
// password-block KDF, and failure messages never distinguish them.
public enum ExportSecretKind : byte
{
    GeneratedCode = 1,
    UserPassword = 2,
}

// Peeked export identity: envelope version plus, for portable (v2)
// files, the secret-kind hint. Peek reads only the file prefix.
public readonly record struct ExportPeek(int Version, ExportSecretKind? SecretKind);

// An opened portable archive: the decrypted snapshot plus the archive
// key that opens the per-record portable wraps. The caller owns this
// object and must dispose it; disposal zeroizes the archive key and
// the wrap table. Record card keys are opened on demand so only
// selected records are ever unwrapped.
public sealed class PortableArchive : IDisposable
{
    public LocalVaultSnapshot Snapshot { get; }
    public ExportSecretKind SecretKind { get; }
    private readonly SecretBuffer archiveKey;
    private readonly Dictionary<string, byte[]> wraps;
    private bool disposed;

    internal PortableArchive(LocalVaultSnapshot snapshot, ExportSecretKind kind, SecretBuffer key, Dictionary<string, byte[]> wraps)
    {
        Snapshot = snapshot;
        SecretKind = kind;
        archiveKey = key;
        this.wraps = wraps;
    }

    public SecretBuffer OpenRecordKey(string recordId, ulong recordVersion, string keyId)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!wraps.TryGetValue(recordId, out var entry))
            throw new CryptographicException("No portable wrap for this record.");
        byte[] recordRaw;
        byte[] keyRaw;
        try
        {
            recordRaw = StrictJson.DecodeHexBytes(recordId);
            keyRaw = StrictJson.DecodeHexBytes(keyId);
        }
        catch (Exception ex) when (ex is VaultFormatException or FormatException or ArgumentException)
        {
            throw new CryptographicException("Invalid portable wrap binding.");
        }
        try
        {
            if (recordRaw.Length != 16 || keyRaw.Length != 32)
                throw new CryptographicException("Invalid portable wrap binding.");
            var aad = VaultTransfer.PortableWrapAad(recordRaw, recordVersion, keyRaw);
            try
            {
                var result = new SecretBuffer(Pwv2Constants.AesKeySize);
                try
                {
                    using var aes = new AesGcm(archiveKey.Span, Pwv2Constants.TagSize);
                    aes.Decrypt(entry.AsSpan(16, Pwv2Constants.NonceSize), entry.AsSpan(28, Pwv2Constants.AesKeySize),
                        entry.AsSpan(28 + Pwv2Constants.AesKeySize, Pwv2Constants.TagSize), result.Span, aad);
                    return result;
                }
                catch
                {
                    result.Dispose();
                    throw new CryptographicException("Portable record wrap failed authentication.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aad);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recordRaw);
            CryptographicOperations.ZeroMemory(keyRaw);
        }
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        archiveKey.Dispose();
        foreach (var entry in wraps.Values)
            CryptographicOperations.ZeroMemory(entry);
        wraps.Clear();
    }
}

public static partial class VaultTransfer
{
    private static readonly byte[] MagicV2 = Encoding.ASCII.GetBytes("VAULTEE-EXPORT-2");
    private static readonly byte[] MagicV4 = Encoding.ASCII.GetBytes("VAULTEE-EXPORT-4");
    // PBKDF2-HMAC-SHA256 cost for the portable password block. OWASP
    // 600k; the stored per-file count is honored within hard bounds.
    public const int ExportPbkdf2Iterations = 600_000;
    internal const int ExportPbkdf2MinIterations = 100_000;
    internal const int ExportPbkdf2MaxIterations = 10_000_000;
    private const int ExportSaltSize = 16;
    private const int ExportPasswordBlockSize = 81;
    private const int ExportWrapEntrySize = 76;
    private static readonly byte[] ExportWrapDomain = Encoding.ASCII.GetBytes("VAULTEE/PORTABLE-WRAP/2");

    internal static byte[] PortableWrapAad(byte[] recordId, ulong recordVersion, byte[] keyId)
    {
        var aad = new byte[ExportWrapDomain.Length + 16 + 8 + 32];
        ExportWrapDomain.CopyTo(aad, 0);
        recordId.CopyTo(aad, ExportWrapDomain.Length);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(ExportWrapDomain.Length + 16), recordVersion);
        keyId.CopyTo(aad, ExportWrapDomain.Length + 24);
        return aad;
    }

    public static SecretBuffer GenerateExportCode()
    {
        var code = new SecretBuffer(VaultMnemonic.EntropyBytes);
        RandomNumberGenerator.Fill(code.Span);
        return code;
    }

    public static string ExportPortable(string path, LocalVaultSnapshot vault, RSA encryption, RSA signing,
        RSA? recovery, Func<string, RSA?> openPrivateKey, SecretBuffer exportSecret, ExportSecretKind kind, MLDsa? pqSigning = null)
        => ExportPortable(path, vault, encryption, signing, recovery, openPrivateKey, exportSecret, kind, pqSigning, RandomNumberGenerator.Fill);

    internal static string ExportPortable(string path, LocalVaultSnapshot vault, RSA encryption, RSA signing,
        RSA? recovery, Func<string, RSA?> openPrivateKey, SecretBuffer exportSecret, ExportSecretKind kind,
        FillRandom random, Action<byte[]>? observePayload = null)
        => ExportPortable(path, vault, encryption, signing, recovery, openPrivateKey, exportSecret, kind, null, random, observePayload);

    internal static string ExportPortable(string path, LocalVaultSnapshot vault, RSA encryption, RSA signing,
        RSA? recovery, Func<string, RSA?> openPrivateKey, SecretBuffer exportSecret, ExportSecretKind kind,
        MLDsa? pqSigning, FillRandom random, Action<byte[]>? observePayload = null)
    {
        ArgumentNullException.ThrowIfNull(openPrivateKey);
        ArgumentNullException.ThrowIfNull(exportSecret);
        if (exportSecret.Length is < 1 or > 512)
            throw new ArgumentException("Export secret must be 1-512 bytes.");
        if (kind is not ExportSecretKind.GeneratedCode and not ExportSecretKind.UserPassword)
            throw new ArgumentException("Unknown export secret kind.");
        VaultSignatures.RequireRsaSize(encryption.KeySize);
        if (recovery is not null)
            VaultSignatures.RequireRsaSize(recovery.KeySize);
        LocalVaultStore.Validate(vault);
        var signerId = Convert.ToHexString(SHA256.HashData(signing.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        if (signerId != vault.Identity.SigningKeyId || vault.RevokedKeys.Contains(signerId))
            throw new CryptographicException("An active enrolled signing key is required.");
        byte[]? pqPublicKey = null;
        if (pqSigning is not null)
        {
            if (!pqSigning.Algorithm.Equals(MLDsaAlgorithm.MLDsa65))
                throw new CryptographicException("Unsupported PQ signing key.");
            if (PqSignatures.SigningKeyIdForMLDsa(pqSigning) != vault.Identity.PqSigningKeyId)
                throw new CryptographicException("An active enrolled PQ signing key is required.");
            pqPublicKey = pqSigning.ExportMLDsaPublicKey();
        }
        vault.Created = DateTimeOffset.UtcNow;
        var portable = new LocalVaultSnapshot
        {
            Identity = vault.Identity,
            Records = vault.Records,
            RevokedKeys = vault.RevokedKeys,
            RevokedCopies = vault.RevokedCopies,
            MasterVerifier = vault.MasterVerifier,
            Created = vault.Created
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(portable, LocalVaultStore.Options);
        try
        {
            observePayload?.Invoke(payload);
            using var key = new SecretBuffer(32);
            random(key.Span);
            if (payload.Length > LocalVaultStore.MaxBytes - 1024 * 1024)
                throw new InvalidDataException("Export exceeds size limit.");
            // Translate every record card key under the archive key
            // before writing anything: any unwrappable record aborts
            // the export with no file created.
            var wraps = TranslateRecordKeys(portable, openPrivateKey, key, random);
            try
            {
                using var output = new MemoryStream();
                using var writer = new BinaryWriter(output, Encoding.UTF8, true);
                writer.Write(pqPublicKey is null ? MagicV2 : MagicV4);
                if (pqPublicKey is not null)
                    writer.Write(pqPublicKey);
                writer.Write(payload.Length);
                WriteWrap(writer, encryption, key);
                if (recovery is null)
                    writer.Write(0);
                else
                    WriteWrap(writer, recovery, key);
                WritePasswordBlock(writer, output, key, exportSecret, kind, random);
                writer.Write(wraps.Count);
                foreach (var entry in wraps)
                    writer.Write(entry);
                var prefix = new byte[4];
                random(prefix);
                writer.Write(prefix);
                writer.Flush();
                var header = SHA256.HashData(output.ToArray());
                using var aes = new AesGcm(key.Span, 16);
                ulong sequence = 0;
                for (int offset = 0;;)
                {
                    int count = Math.Min(FrameSize, payload.Length - offset);
                    var nonce = Nonce(prefix, sequence);
                    var cipher = new byte[count];
                    var tag = new byte[16];
                    aes.Encrypt(nonce, payload.AsSpan(offset, count), cipher, tag, Aad(header, sequence, count));
                    writer.Write(count);
                    writer.Write(cipher);
                    writer.Write(tag);
                    sequence++;
                    if (count == 0)
                        break;
                    offset += count;
                }
                writer.Flush();
                var signed = output.ToArray();
                var signature = signing.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                writer.Write(signature);
                if (pqSigning is not null)
                    writer.Write(PqSignatures.Sign(pqSigning, signed, PqSignatures.HeaderContext));
                writer.Flush();
                var completed = output.ToArray();
                if (completed.Length > LocalVaultStore.MaxBytes)
                    throw new InvalidDataException("Export exceeds size limit.");
                string fingerprint = Convert.ToHexString(SHA256.HashData(completed));
                LocalVaultStore.Publish(path, completed);
                return fingerprint;
            }
            finally
            {
                foreach (var entry in wraps)
                    CryptographicOperations.ZeroMemory(entry);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static List<byte[]> TranslateRecordKeys(LocalVaultSnapshot portable, Func<string, RSA?> openPrivateKey,
        SecretBuffer archiveKey, FillRandom random)
    {
        var wraps = new List<byte[]>(portable.Records.Count);
        try
        {
            foreach (var record in portable.Records)
            {
                using var cardKey = UnwrapRecordKeyForExport(record, openPrivateKey);
                byte[] recordRaw = StrictJson.DecodeHexBytes(record.RecordId);
                byte[] keyRaw = StrictJson.DecodeHexBytes(record.Sealed.KeyId);
                try
                {
                    if (recordRaw.Length != 16 || keyRaw.Length != 32)
                        throw new InvalidDataException("Invalid portable wrap binding.");
                    var entry = new byte[ExportWrapEntrySize];
                    try
                    {
                        recordRaw.CopyTo(entry, 0);
                        random(entry.AsSpan(16, Pwv2Constants.NonceSize));
                        var aad = PortableWrapAad(recordRaw, record.RecordVersion, keyRaw);
                        try
                        {
                            using var aes = new AesGcm(archiveKey.Span, Pwv2Constants.TagSize);
                            aes.Encrypt(entry.AsSpan(16, Pwv2Constants.NonceSize), cardKey.Span,
                                entry.AsSpan(28, Pwv2Constants.AesKeySize),
                                entry.AsSpan(28 + Pwv2Constants.AesKeySize, Pwv2Constants.TagSize), aad);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(aad);
                        }
                        wraps.Add(entry);
                        entry = [];
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(entry);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(recordRaw);
                    CryptographicOperations.ZeroMemory(keyRaw);
                }
            }
            var added = wraps;
            wraps = [];
            return added;
        }
        finally
        {
            foreach (var entry in wraps)
                CryptographicOperations.ZeroMemory(entry);
        }
    }

    private static SecretBuffer UnwrapRecordKeyForExport(CredentialFile record, Func<string, RSA?> openPrivateKey)
    {
        var sealed_ = record.Sealed.ToSealedComponent();
        try
        {
            foreach (var (keyId, wrapped) in WrapsForExport(sealed_))
            {
                try
                {
                    using var rsa = openPrivateKey(keyId);
                    if (rsa is null)
                        continue;
                    byte[] plain = rsa.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
                    try
                    {
                        if (plain.Length != Pwv2Constants.AesKeySize)
                            continue;
                        return SecretBuffer.Copy(plain);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(plain);
                    }
                }
                catch (CryptographicException ex) when (ex is not SecretMemoryException)
                {
                    continue;
                }
            }
            throw new VaultKeyException("No available private key could unwrap a record for portable export.");
        }
        finally
        {
            sealed_.Clear();
        }
    }

    private static IEnumerable<(string KeyId, byte[] Wrapped)> WrapsForExport(SealedComponent sealed_)
    {
        yield return (sealed_.KeyId, sealed_.WrappedKey);
        if (sealed_.HasRecovery)
            yield return (sealed_.RecoveryKeyId, sealed_.RecoveryKey);
    }

    private static void WritePasswordBlock(BinaryWriter writer, MemoryStream output, SecretBuffer archiveKey,
        SecretBuffer exportSecret, ExportSecretKind kind, FillRandom random)
    {
        var partialHeader = SHA256.HashData(output.ToArray());
        var salt = new byte[ExportSaltSize];
        var nonce = new byte[Pwv2Constants.NonceSize];
        var cipher = new byte[Pwv2Constants.AesKeySize];
        var tag = new byte[Pwv2Constants.TagSize];
        var wrapKey = new byte[Pwv2Constants.AesKeySize];
        random(salt);
        random(nonce);
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(exportSecret.Span, salt, wrapKey, ExportPbkdf2Iterations, HashAlgorithmName.SHA256);
            using var aes = new AesGcm(wrapKey, Pwv2Constants.TagSize);
            aes.Encrypt(nonce, archiveKey.Span, cipher, tag, partialHeader);
            writer.Write(ExportPasswordBlockSize);
            writer.Write((byte)kind);
            writer.Write(salt);
            writer.Write(ExportPbkdf2Iterations);
            writer.Write(nonce);
            writer.Write(cipher);
            writer.Write(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(partialHeader);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(wrapKey);
        }
    }

    public static PortableArchive ReadPortable(string path, SecretBuffer exportSecret, RSA trustedSigner)
        => ReadPortable(path, exportSecret, trustedSigner, n => new byte[n]);

    internal static PortableArchive ReadPortable(string path, SecretBuffer exportSecret, RSA trustedSigner,
        Func<int, byte[]> allocate)
        => ReadPortable(LocalVaultStore.ReadBounded(path), exportSecret, trustedSigner, allocate);

    public static PortableArchive ReadPortable(byte[] data, SecretBuffer exportSecret, RSA trustedSigner)
        => ReadPortable(data, exportSecret, trustedSigner, n => new byte[n]);

    private static PortableArchive ReadPortable(byte[] data, SecretBuffer exportSecret, RSA trustedSigner,
        Func<int, byte[]> allocate)
    {
        RequireBoundedArchive(data);
        ArgumentNullException.ThrowIfNull(exportSecret);
        int sigLength = trustedSigner.KeySize / 8;
        if (data.Length < MagicV2.Length + 4 + sigLength || !trustedSigner.VerifyData(data.AsSpan(0, data.Length - sigLength), data.AsSpan(data.Length - sigLength), HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException("Archive signature is not trusted.");
        using var stream = new MemoryStream(data, 0, data.Length - sigLength, false);
        using var reader = new BinaryReader(stream);
        if (!reader.ReadBytes(MagicV2.Length).AsSpan().SequenceEqual(MagicV2))
            throw new InvalidDataException("Unsupported export format.");
        int total = reader.ReadInt32();
        if (total < 1 || total > LocalVaultStore.MaxBytes - 1024 * 1024)
            throw new InvalidDataException("Invalid payload size.");
        var primary = ReadWrap(reader, optional: false);
        var secondary = ReadWrap(reader, optional: true);
        CryptographicOperations.ZeroMemory(primary);
        CryptographicOperations.ZeroMemory(secondary);
        var archiveKey = ReadPasswordBlock(reader, data, exportSecret, out var secretKind);
        bool keyOwned = true;
        try
        {
            var wraps = ReadWrapSection(reader);
            bool wrapsOwned = true;
            try
            {
                var prefix = ReadExact(reader, 4);
                var header = SHA256.HashData(data.AsSpan(0, (int)stream.Position));
                var payload = allocate(total);
                try
                {
                    int written = 0;
                    using var aes = new AesGcm(archiveKey.Span, 16);
                    ulong sequence = 0;
                    while (true)
                    {
                        int count = reader.ReadInt32();
                        if (count < 0 || count > FrameSize || (long)written + count > total)
                            throw new InvalidDataException("Invalid frame length.");
                        var cipher = reader.ReadBytes(count);
                        var tag = reader.ReadBytes(16);
                        if (cipher.Length != count || tag.Length != 16)
                            throw new EndOfStreamException();
                        var plain = new byte[count];
                        try
                        {
                            aes.Decrypt(Nonce(prefix, sequence), cipher, tag, plain, Aad(header, sequence, count));
                            plain.CopyTo(payload, written);
                            written += count;
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(plain);
                        }
                        sequence++;
                        if (count == 0)
                            break;
                    }
                    if (written != total || stream.Position != stream.Length)
                        throw new InvalidDataException("Incomplete or trailing archive data.");
                    var vault = LocalVaultStore.Parse(payload);
                    if (vault.DeviceMaster.Length != 0 || vault.Version != 1 || vault.Hardware is not null)
                        throw new InvalidDataException("Archive contains device secrets.");
                    var signerId = Convert.ToHexString(SHA256.HashData(trustedSigner.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
                    if (vault.Identity.SigningKeyId != signerId || vault.RevokedKeys.Contains(signerId))
                        throw new CryptographicException("Invalid archive signing authority.");
                    MatchWrapsToRecords(wraps, vault);
                    var archive = new PortableArchive(vault, secretKind, archiveKey, wraps);
                    keyOwned = false;
                    wrapsOwned = false;
                    bool archiveOwned = true;
                    try
                    {
                        VerifyAllWrapTags(archive);
                        archiveOwned = false;
                        return archive;
                    }
                    finally
                    {
                        if (archiveOwned)
                            archive.Dispose();
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payload);
                }
            }
            finally
            {
                if (wrapsOwned)
                    foreach (var entry in wraps.Values)
                        CryptographicOperations.ZeroMemory(entry);
            }
        }
        finally
        {
            if (keyOwned)
                archiveKey.Dispose();
        }
    }

    public static PortableArchive ReadPortableV4(string path, SecretBuffer exportSecret, RSA trustedSigner, string expectedPqKeyId)
        => ReadPortableV4(path, exportSecret, trustedSigner, expectedPqKeyId, n => new byte[n]);

    internal static PortableArchive ReadPortableV4(string path, SecretBuffer exportSecret, RSA trustedSigner,
        string expectedPqKeyId, Func<int, byte[]> allocate)
        => ReadPortableV4(LocalVaultStore.ReadBounded(path), exportSecret, trustedSigner, expectedPqKeyId, allocate);

    public static PortableArchive ReadPortableV4(byte[] data, SecretBuffer exportSecret, RSA trustedSigner, string expectedPqKeyId)
        => ReadPortableV4(data, exportSecret, trustedSigner, expectedPqKeyId, n => new byte[n]);

    private static PortableArchive ReadPortableV4(byte[] data, SecretBuffer exportSecret, RSA trustedSigner,
        string expectedPqKeyId, Func<int, byte[]> allocate)
    {
        RequireBoundedArchive(data);
        ArgumentNullException.ThrowIfNull(exportSecret);
        if (!StrictJson.IsLowerHex(expectedPqKeyId, 64))
            throw new ArgumentException("Expected PQ key id must be 64 lowercase hex characters.", nameof(expectedPqKeyId));
        int rsaLength = trustedSigner.KeySize / 8;
        int pqSigLength = PqSignatures.SignatureSizeInBytes;
        int pqKeyLength = PqSignatures.PublicKeySizeInBytes;
        int bodyLength = data.Length - rsaLength - pqSigLength;
        if (bodyLength < MagicLength + pqKeyLength + 4 ||
            !trustedSigner.VerifyData(data.AsSpan(0, bodyLength), data.AsSpan(bodyLength, rsaLength), HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException("Archive signature is not trusted.");
        if (!VerifyTrailingPqSignature(data, bodyLength, rsaLength))
            throw new CryptographicException("Archive signature is not trusted.");
        using var stream = new MemoryStream(data, 0, bodyLength, false);
        using var reader = new BinaryReader(stream);
        if (!reader.ReadBytes(MagicV4.Length).AsSpan().SequenceEqual(MagicV4))
            throw new InvalidDataException("Unsupported export format.");
        var pqPublicKey = reader.ReadBytes(pqKeyLength);
        if (pqPublicKey.Length != pqKeyLength ||
            Convert.ToHexString(SHA256.HashData(pqPublicKey)).ToLowerInvariant() != expectedPqKeyId)
            throw new CryptographicException("Invalid archive PQ authority.");
        int total = reader.ReadInt32();
        if (total < 1 || total > LocalVaultStore.MaxBytes - 1024 * 1024)
            throw new InvalidDataException("Invalid payload size.");
        var primary = ReadWrap(reader, optional: false);
        var secondary = ReadWrap(reader, optional: true);
        CryptographicOperations.ZeroMemory(primary);
        CryptographicOperations.ZeroMemory(secondary);
        var archiveKey = ReadPasswordBlock(reader, data, exportSecret, out var secretKind);
        bool keyOwned = true;
        try
        {
            var wraps = ReadWrapSection(reader);
            bool wrapsOwned = true;
            try
            {
                var prefix = ReadExact(reader, 4);
                var header = SHA256.HashData(data.AsSpan(0, (int)stream.Position));
                var payload = allocate(total);
                try
                {
                    int written = 0;
                    using var aes = new AesGcm(archiveKey.Span, 16);
                    ulong sequence = 0;
                    while (true)
                    {
                        int count = reader.ReadInt32();
                        if (count < 0 || count > FrameSize || (long)written + count > total)
                            throw new InvalidDataException("Invalid frame length.");
                        var cipher = reader.ReadBytes(count);
                        var tag = reader.ReadBytes(16);
                        if (cipher.Length != count || tag.Length != 16)
                            throw new EndOfStreamException();
                        var plain = new byte[count];
                        try
                        {
                            aes.Decrypt(Nonce(prefix, sequence), cipher, tag, plain, Aad(header, sequence, count));
                            plain.CopyTo(payload, written);
                            written += count;
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(plain);
                        }
                        sequence++;
                        if (count == 0)
                            break;
                    }
                    if (written != total || stream.Position != stream.Length)
                        throw new InvalidDataException("Incomplete or trailing archive data.");
                    var vault = LocalVaultStore.Parse(payload);
                    if (vault.DeviceMaster.Length != 0 || vault.Version != 1 || vault.Hardware is not null)
                        throw new InvalidDataException("Archive contains device secrets.");
                    var signerId = Convert.ToHexString(SHA256.HashData(trustedSigner.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
                    if (vault.Identity.SigningKeyId != signerId || vault.RevokedKeys.Contains(signerId))
                        throw new CryptographicException("Invalid archive signing authority.");
                    if (vault.Identity.PqSigningKeyId != expectedPqKeyId)
                        throw new CryptographicException("Invalid archive PQ authority.");
                    MatchWrapsToRecords(wraps, vault);
                    var archive = new PortableArchive(vault, secretKind, archiveKey, wraps);
                    keyOwned = false;
                    wrapsOwned = false;
                    bool archiveOwned = true;
                    try
                    {
                        VerifyAllWrapTags(archive);
                        archiveOwned = false;
                        return archive;
                    }
                    finally
                    {
                        if (archiveOwned)
                            archive.Dispose();
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payload);
                }
            }
            finally
            {
                if (wrapsOwned)
                    foreach (var entry in wraps.Values)
                        CryptographicOperations.ZeroMemory(entry);
            }
        }
        finally
        {
            if (keyOwned)
                archiveKey.Dispose();
        }
    }

    private static SecretBuffer ReadPasswordBlock(BinaryReader reader, byte[] data, SecretBuffer exportSecret,
        out ExportSecretKind kind)
    {
        int blockStart = (int)reader.BaseStream.Position;
        int blockLength = reader.ReadInt32();
        if (blockLength != ExportPasswordBlockSize)
            throw new InvalidDataException("Invalid portable recipient.");
        var kindByte = reader.ReadByte();
        if (kindByte is not (byte)ExportSecretKind.GeneratedCode and not (byte)ExportSecretKind.UserPassword)
            throw new InvalidDataException("Invalid portable recipient.");
        kind = (ExportSecretKind)kindByte;
        var salt = ReadExact(reader, ExportSaltSize);
        int iterations = reader.ReadInt32();
        if (iterations is < ExportPbkdf2MinIterations or > ExportPbkdf2MaxIterations)
            throw new InvalidDataException("Invalid portable recipient.");
        var nonce = ReadExact(reader, Pwv2Constants.NonceSize);
        var cipher = ReadExact(reader, Pwv2Constants.AesKeySize);
        var tag = ReadExact(reader, Pwv2Constants.TagSize);
        var partialHeader = SHA256.HashData(data.AsSpan(0, blockStart));
        var wrapKey = new byte[Pwv2Constants.AesKeySize];
        var result = new SecretBuffer(Pwv2Constants.AesKeySize);
        bool success = false;
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(exportSecret.Span, salt, wrapKey, iterations, HashAlgorithmName.SHA256);
            try
            {
                using var aes = new AesGcm(wrapKey, Pwv2Constants.TagSize);
                aes.Decrypt(nonce, cipher, tag, result.Span, partialHeader);
            }
            catch (CryptographicException)
            {
                throw new CryptographicException("Invalid export secret.");
            }
            success = true;
            return result;
        }
        finally
        {
            if (!success)
                result.Dispose();
            CryptographicOperations.ZeroMemory(partialHeader);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(wrapKey);
        }
    }

    private static Dictionary<string, byte[]> ReadWrapSection(BinaryReader reader)
    {
        int count = reader.ReadInt32();
        if (count is < 0 or > 10000)
            throw new InvalidDataException("Invalid portable record wraps.");
        var wraps = new Dictionary<string, byte[]>(count, StringComparer.Ordinal);
        try
        {
            for (int i = 0; i < count; i++)
            {
                var entry = ReadExact(reader, ExportWrapEntrySize);
                string id = Convert.ToHexString(entry.AsSpan(0, 16)).ToLowerInvariant();
                if (!wraps.TryAdd(id, entry))
                {
                    CryptographicOperations.ZeroMemory(entry);
                    throw new InvalidDataException("Duplicate portable record wrap.");
                }
            }
            var done = wraps;
            wraps = [];
            return done;
        }
        finally
        {
            foreach (var entry in wraps.Values)
                CryptographicOperations.ZeroMemory(entry);
        }
    }

    private static byte[] ReadExact(BinaryReader reader, int length)
    {
        var bytes = reader.ReadBytes(length);
        if (bytes.Length != length)
            throw new EndOfStreamException();
        return bytes;
    }

    internal static void MatchWrapsToRecords(Dictionary<string, byte[]> wraps, LocalVaultSnapshot vault)
    {
        if (wraps.Count != vault.Records.Count)
            throw new InvalidDataException("Portable wraps do not match the records.");
        foreach (var record in vault.Records)
            if (!wraps.ContainsKey(record.RecordId))
                throw new InvalidDataException("Portable wraps do not match the records.");
    }

    private static void VerifyAllWrapTags(PortableArchive archive)
    {
        foreach (var record in archive.Snapshot.Records)
            using (archive.OpenRecordKey(record.RecordId, record.RecordVersion, record.Sealed.KeyId))
            {
            }
    }

    public static ExportPeek PeekExport(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return PeekExport(stream);
    }

    public static ExportPeek PeekExport(Stream stream)
    {
        var magic = new byte[MagicV2.Length];
        if (ReadExactly(stream, magic) != magic.Length)
            throw new InvalidDataException("Unsupported export format.");
        if (magic.AsSpan().SequenceEqual(Magic))
            return new ExportPeek(1, null);
        if (magic.AsSpan().SequenceEqual(MagicV3))
            return new ExportPeek(3, null);
        bool portable = magic.AsSpan().SequenceEqual(MagicV2);
        bool portablePq = magic.AsSpan().SequenceEqual(MagicV4);
        if (!portable && !portablePq)
            throw new InvalidDataException("Unsupported export format.");
        if (portablePq)
        {
            var pqKey = new byte[PqSignatures.PublicKeySizeInBytes];
            if (ReadExactly(stream, pqKey) != pqKey.Length)
                throw new InvalidDataException("Unsupported export format.");
        }
        Span<byte> i32 = stackalloc byte[4];
        if (ReadExactly(stream, i32) != 4)
            throw new InvalidDataException("Unsupported export format.");
        if (!SkipWrap(stream, optional: false) || !SkipWrap(stream, optional: true))
            throw new InvalidDataException("Unsupported export format.");
        if (ReadExactly(stream, i32) != 4 || BitConverter.ToInt32(i32) != ExportPasswordBlockSize)
            throw new InvalidDataException("Unsupported export format.");
        int kind = stream.ReadByte();
        if (kind is not (int)ExportSecretKind.GeneratedCode and not (int)ExportSecretKind.UserPassword)
            throw new InvalidDataException("Unsupported export format.");
        return new ExportPeek(portablePq ? 4 : 2, (ExportSecretKind)kind);
    }

    // Reads the in-band PQ public key of a v3/v4 archive and returns
    // its key id (fingerprint) for the import-time confirmation
    // ceremony. No verification here; readers enforce the confirmed id.
    public static string PeekPqFingerprint(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return PeekPqFingerprint(stream);
    }

    public static string PeekPqFingerprint(Stream stream)
    {
        var magic = new byte[MagicLength];
        if (ReadExactly(stream, magic) != magic.Length)
            throw new InvalidDataException("Unsupported export format.");
        if (!magic.AsSpan().SequenceEqual(MagicV3) && !magic.AsSpan().SequenceEqual(MagicV4))
            throw new InvalidDataException("Unsupported export format.");
        var pubkey = new byte[PqSignatures.PublicKeySizeInBytes];
        if (ReadExactly(stream, pubkey) != pubkey.Length)
            throw new InvalidDataException("Unsupported export format.");
        return Convert.ToHexString(SHA256.HashData(pubkey)).ToLowerInvariant();
    }

    private static int ReadExactly(Stream stream, Span<byte> buffer)
    {
        int total = 0;
        int read;
        while (total < buffer.Length && (read = stream.Read(buffer.Slice(total))) > 0)
            total += read;
        return total;
    }

    private static bool SkipWrap(Stream stream, bool optional)
    {
        Span<byte> i32 = stackalloc byte[4];
        if (ReadExactly(stream, i32) != 4)
            return false;
        int length = BitConverter.ToInt32(i32);
        if (optional && length == 0)
            return true;
        if (length is < Pwv2Constants.MinWrappedKey or > Pwv2Constants.MaxWrappedKey)
            return false;
        if (stream.Seek(length, SeekOrigin.Current) < 0)
            return false;
        return true;
    }
}
