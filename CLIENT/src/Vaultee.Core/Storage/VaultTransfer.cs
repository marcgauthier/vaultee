using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;
// A signed, framed envelope; private keys and master entropy never enter it.
public static partial class VaultTransfer
{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("VAULTEE-EXPORT-1");
    private static readonly byte[] MagicV3 = Encoding.ASCII.GetBytes("VAULTEE-EXPORT-3");
    private const int MagicLength = 16;
    private const int FrameSize = 65536;
    public static string Export(string path, LocalVaultSnapshot vault, RSA encryption, RSA signing, RSA? recovery = null, MLDsa? pqSigning = null)
        => Export(path, vault, encryption, signing, recovery, pqSigning, RandomNumberGenerator.Fill);

    internal delegate void FillRandom(Span<byte> bytes);
    internal static string Export(string path, LocalVaultSnapshot vault, RSA encryption, RSA signing,
        RSA? recovery, FillRandom random, Action<byte[]>? observePayload = null)
        => Export(path, vault, encryption, signing, recovery, null, random, observePayload);

    internal static string Export(string path, LocalVaultSnapshot vault, RSA encryption, RSA signing,
        RSA? recovery, MLDsa? pqSigning, FillRandom random, Action<byte[]>? observePayload = null)
    {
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
            using var output = new MemoryStream();
            using var writer = new BinaryWriter(output, Encoding.UTF8, true);
            writer.Write(pqPublicKey is null ? Magic : MagicV3);
            if (pqPublicKey is not null)
                writer.Write(pqPublicKey);
            writer.Write(payload.Length);
            WriteWrap(writer, encryption, key);
            if (recovery is null)
                writer.Write(0);
            else
                WriteWrap(writer, recovery, key);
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
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static LocalVaultSnapshot Read(string path, RSA decryption, RSA trustedSigner)
        => Read(path, decryption, trustedSigner, n => new byte[n]);

    internal static LocalVaultSnapshot Read(string path, RSA decryption, RSA trustedSigner, Func<int, byte[]> allocate)
        => Read(LocalVaultStore.ReadBounded(path), decryption, trustedSigner, allocate);

    public static LocalVaultSnapshot Read(byte[] data, RSA decryption, RSA trustedSigner)
        => Read(data, decryption, trustedSigner, n => new byte[n]);

    private static LocalVaultSnapshot Read(byte[] data, RSA decryption, RSA trustedSigner, Func<int, byte[]> allocate)
    {
        RequireBoundedArchive(data);
        int sigLength = trustedSigner.KeySize / 8;
        if (data.Length < Magic.Length + 4 + sigLength || !trustedSigner.VerifyData(data.AsSpan(0, data.Length - sigLength), data.AsSpan(data.Length - sigLength), HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException("Archive signature is not trusted.");
        using var stream = new MemoryStream(data, 0, data.Length - sigLength, false);
        using var reader = new BinaryReader(stream);
        if (!reader.ReadBytes(Magic.Length).AsSpan().SequenceEqual(Magic))
            throw new InvalidDataException("Unsupported export format.");
        int total = reader.ReadInt32();
        if (total < 1 || total > LocalVaultStore.MaxBytes - 1024 * 1024)
            throw new InvalidDataException("Invalid payload size.");
        var primary = ReadWrap(reader, optional: false);
        var secondary = ReadWrap(reader, optional: true);
        byte[]? key = null;
        try
        {
            try
            {
                key = decryption.Decrypt(primary, RSAEncryptionPadding.OaepSHA256);
            }
            catch (CryptographicException)
            {
                if (secondary.Length == 0)
                    throw;
                key = decryption.Decrypt(secondary, RSAEncryptionPadding.OaepSHA256);
            }

            if (key.Length != 32)
                throw new CryptographicException("Invalid archive key.");
            using var lockedKey = SecretBuffer.Copy(key);
            CryptographicOperations.ZeroMemory(key);
            var prefix = reader.ReadBytes(4);
            var header = SHA256.HashData(data.AsSpan(0, (int)stream.Position));
            // Fixed capacity avoids abandoned plaintext buffers when a stream grows.
            var payload = allocate(total);
            try
            {
                int written = 0;
                using var aes = new AesGcm(lockedKey.Span, 16);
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
                return vault;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            if (key is not null)
                CryptographicOperations.ZeroMemory(key);
        }
    }

    public static LocalVaultSnapshot ReadV3(string path, RSA decryption, RSA trustedSigner, string expectedPqKeyId)
        => ReadV3(path, decryption, trustedSigner, expectedPqKeyId, n => new byte[n]);

    internal static LocalVaultSnapshot ReadV3(string path, RSA decryption, RSA trustedSigner, string expectedPqKeyId,
        Func<int, byte[]> allocate)
        => ReadV3(LocalVaultStore.ReadBounded(path), decryption, trustedSigner, expectedPqKeyId, allocate);

    public static LocalVaultSnapshot ReadV3(byte[] data, RSA decryption, RSA trustedSigner, string expectedPqKeyId)
        => ReadV3(data, decryption, trustedSigner, expectedPqKeyId, n => new byte[n]);

    private static LocalVaultSnapshot ReadV3(byte[] data, RSA decryption, RSA trustedSigner, string expectedPqKeyId,
        Func<int, byte[]> allocate)
    {
        RequireBoundedArchive(data);
        if (!StrictJson.IsLowerHex(expectedPqKeyId, 64))
            throw new ArgumentException("Expected PQ key id must be 64 lowercase hex characters.", nameof(expectedPqKeyId));
        int rsaLength = trustedSigner.KeySize / 8;
        int pqKeyLength = PqSignatures.PublicKeySizeInBytes;
        int pqSigLength = PqSignatures.SignatureSizeInBytes;
        int bodyLength = data.Length - rsaLength - pqSigLength;
        if (bodyLength < MagicV3.Length + pqKeyLength + 4 ||
            !trustedSigner.VerifyData(data.AsSpan(0, bodyLength), data.AsSpan(bodyLength, rsaLength), HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new CryptographicException("Archive signature is not trusted.");
        if (!VerifyTrailingPqSignature(data, bodyLength, rsaLength))
            throw new CryptographicException("Archive signature is not trusted.");
        using var stream = new MemoryStream(data, 0, bodyLength, false);
        using var reader = new BinaryReader(stream);
        if (!reader.ReadBytes(MagicV3.Length).AsSpan().SequenceEqual(MagicV3))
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
        byte[]? key = null;
        try
        {
            try
            {
                key = decryption.Decrypt(primary, RSAEncryptionPadding.OaepSHA256);
            }
            catch (CryptographicException)
            {
                if (secondary.Length == 0)
                    throw;
                key = decryption.Decrypt(secondary, RSAEncryptionPadding.OaepSHA256);
            }

            if (key.Length != 32)
                throw new CryptographicException("Invalid archive key.");
            using var lockedKey = SecretBuffer.Copy(key);
            CryptographicOperations.ZeroMemory(key);
            var prefix = reader.ReadBytes(4);
            var header = SHA256.HashData(data.AsSpan(0, (int)stream.Position));
            var payload = allocate(total);
            try
            {
                int written = 0;
                using var aes = new AesGcm(lockedKey.Span, 16);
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
                return vault;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            if (key is not null)
                CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static bool VerifyTrailingPqSignature(byte[] data, int bodyLength, int rsaLength)
    {
        int pqSigLength = PqSignatures.SignatureSizeInBytes;
        int pqKeyLength = PqSignatures.PublicKeySizeInBytes;
        var body = data.AsSpan(0, bodyLength);
        var signature = data.AsSpan(bodyLength + rsaLength, pqSigLength);
        MLDsa key;
        try
        {
            key = PqSignatures.ImportPublicKey(data.AsSpan(MagicLength, pqKeyLength).ToArray());
        }
        catch (VaultVerifyException)
        {
            return false;
        }
        using (key)
        {
            return PqSignatures.Verify(key, body, signature, PqSignatures.HeaderContext);
        }
    }

    private static void WriteWrap(BinaryWriter writer, RSA recipient, SecretBuffer key)
    {
        var bytes = recipient.Encrypt(key.Span, RSAEncryptionPadding.OaepSHA256);
        if (bytes.Length != recipient.KeySize / 8)
            throw new CryptographicException("Invalid RSA wrapping output.");
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }

    private static void RequireBoundedArchive(byte[] data)
    {
        if (data.Length is < 1 or > LocalVaultStore.MaxBytes)
            throw new InvalidDataException("Vault exceeds the supported size.");
    }

    private static byte[] ReadWrap(BinaryReader reader, bool optional)
    {
        int length = reader.ReadInt32();
        if (optional && length == 0)
            return Array.Empty<byte>();
        if (length is < Pwv2Constants.MinWrappedKey or > Pwv2Constants.MaxWrappedKey)
            throw new InvalidDataException("Invalid wrapping size.");
        var bytes = reader.ReadBytes(length);
        if (bytes.Length != length)
            throw new EndOfStreamException();
        return bytes;
    }

    // Export uses at most 4080 data frames plus a terminal frame; even one-byte
    // import frames are bounded by the 256 MiB file cap, far below 2^64.
    internal static byte[] Nonce(byte[] prefix, ulong sequence)
    {
        var n = new byte[12];
        prefix.CopyTo(n, 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(n.AsSpan(4), sequence);
        return n;
    }

    private static byte[] Aad(byte[] header, ulong sequence, int count)
    {
        var result = new byte[44];
        header.CopyTo(result, 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(32), sequence);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(result.AsSpan(40), count);
        return result;
    }
}
