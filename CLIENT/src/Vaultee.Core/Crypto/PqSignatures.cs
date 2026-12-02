// Post-quantum authorship: ML-DSA-65 (FIPS 204) second signatures.
// On .NET 10 the MLDsa API is inbox; on .NET 8 it arrives through the
// Microsoft.Bcl.Cryptography polyfill (see AGENTS.md exception). Either
// way ML-DSA is platform-gated: callers check IsSupported and fail
// closed when the OS provider (CNG on Windows) lacks it. Only the
// ML-DSA-65 parameter set is used; sizes always come from the
// MLDsaAlgorithm properties, never from hardcoded constants.
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.Core.Crypto;

public static class PqSignatures
{
    public const string AlgorithmMLDsa65 = "ML-DSA-65";

    internal static Func<bool> IsSupportedProbe { get; set; } = () => MLDsa.IsSupported;

    public static bool IsSupported => IsSupportedProbe();

    public static void RequireSupported()
    {
        if (!IsSupported)
        {
            throw new InvalidOperationException("ML-DSA signatures are not supported on this computer.");
        }
    }

    public static MLDsaAlgorithm Algorithm => MLDsaAlgorithm.MLDsa65;

    public static int SignatureSizeInBytes => MLDsaAlgorithm.MLDsa65.SignatureSizeInBytes;

    public static int PublicKeySizeInBytes => MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes;

    public static int PrivateSeedSizeInBytes => MLDsaAlgorithm.MLDsa65.PrivateSeedSizeInBytes;

    public static readonly byte[] RecordContext = Encoding.ASCII.GetBytes("VAULTEE/PQ-RECORD/1");
    public static readonly byte[] HeaderContext = Encoding.ASCII.GetBytes("VAULTEE/PQ-HEADER/1");

    public static MLDsa GenerateKey()
    {
        RequireSupported();
        return MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
    }

    // Lowercase hex SHA-256 of the signer's raw FIPS 204 public key.
    // (The RSA ids hash SPKI DER instead, but the ML-DSA SPKI
    // import/export surface is still experimental, while the raw
    // FIPS 204 key format is stable.)
    public static string SigningKeyIdForMLDsa(MLDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Convert.ToHexString(SHA256.HashData(key.ExportMLDsaPublicKey())).ToLowerInvariant();
    }

    public static byte[] Sign(MLDsa key, byte[] message, byte[] context)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(context);
        RequireSupported();
        try
        {
            return key.SignData(message, context);
        }
        catch (CryptographicException ex)
        {
            throw new VaultVerifyException("PQ signing failed: " + ex.Message);
        }
    }

    public static bool Verify(MLDsa key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
    {
        ArgumentNullException.ThrowIfNull(key);
        try
        {
            return key.VerifyData(message, signature, context);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static MLDsa ImportPublicKey(byte[] rawPublicKey)
    {
        ArgumentNullException.ThrowIfNull(rawPublicKey);
        RequireSupported();
        if (rawPublicKey.Length != PublicKeySizeInBytes)
        {
            throw new VaultVerifyException("Bad PQ key length.");
        }
        try
        {
            return MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, rawPublicKey);
        }
        catch (CryptographicException ex)
        {
            throw new VaultVerifyException("Bad PQ key material: " + ex.Message);
        }
    }
}
