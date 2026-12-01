// Six-digit record PINs: validation plus the card-key/PIN mixing
// KDF. A PIN hardens a seal against casual access and misuse of a
// cached card authorization; it is not a strong independent factor.
// After the random card key is recovered, the million PINs can be
// tested offline against the GCM tag outside any retry counter, so
// new seals derive through deliberately expensive PBKDF2 to price
// that search per record. Deriving or testing still needs the
// unwrapped card key first: sealed blobs alone allow no offline
// PIN guessing. PINs live in SecretBuffers and are never persisted,
// logged, or synced.
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.Core.Crypto;

public static class RecordPin
{
    public const int Length = 6;

    // PIN key-derivation identifiers. Absent or empty means the legacy
    // HKDF-SHA256 construction (v2 seals, kept for opening only);
    // unenrolled seals use PBKDF2 over card key + PIN; enrolled seals
    // additionally mix the 128-bit vault master. Unknown ids fail
    // closed.
    public const string KdfPbkdf2Sha256V1 = "pbkdf2-sha256-v1";
    public const string KdfVaultPbkdf2V1 = "pbkdf2-vault-v1";

    // Calibrated 2026-11-06: ~140 ms per trial on a reference desktop
    // (.NET 8, Linux x64). One open usually tries one PIN; a full
    // offline search of all million PINs costs ~39 CPU-hours per
    // record (minutes on a GPU rig) instead of seconds.
    public const int Pbkdf2IterationsV1 = 120_000;

    private static readonly byte[] PinInfo = Encoding.UTF8.GetBytes(Pwv2Constants.PinDomain);
    private static readonly byte[] PinSaltDomain = Encoding.UTF8.GetBytes(Pwv2Constants.PinDomain2);
    private static readonly byte[] VaultSaltDomain = Encoding.UTF8.GetBytes(Pwv2Constants.PinDomain3);

    public static void ValidatePin(ReadOnlySpan<byte> pinUtf8)
    {
        if (pinUtf8.Length != Length)
        {
            throw new VaultFormatException("Record PIN must be exactly 6 digits.");
        }
        foreach (byte b in pinUtf8)
        {
            if (b < (byte)'0' || b > (byte)'9')
            {
                throw new VaultFormatException("Record PIN must be exactly 6 digits.");
            }
        }
    }

    internal static bool IsKnownKdf(string? pinKdf)
    {
        return pinKdf is null || pinKdf.Length == 0 ||
            pinKdf.Equals(KdfPbkdf2Sha256V1, StringComparison.Ordinal) ||
            pinKdf.Equals(KdfVaultPbkdf2V1, StringComparison.Ordinal);
    }

    // Rejects unknown KDF ids before any trial so a tampered seal
    // fails closed as malformed even with zero candidates.
    internal static void RequireKnownKdf(string? pinKdf)
    {
        if (!IsKnownKdf(pinKdf))
        {
            throw new VaultFormatException("Unknown record PIN KDF.");
        }
    }

    // Effective data key, dispatched by the seal's KDF id: vault
    // PBKDF2 (card key + vault master + PIN) for enrolled seals,
    // plain PBKDF2 for unenrolled seals, legacy HKDF for seals
    // without an id. A vault seal without its master throws
    // VaultMasterRequiredException instead of guessing.
    public static SecretBuffer DeriveDataKey(
        SecretBuffer cardKey, ReadOnlySpan<byte> pinUtf8, string? pinKdf, SecretBuffer? vaultMaster = null)
    {
        ArgumentNullException.ThrowIfNull(cardKey);
        ValidatePin(pinUtf8);
        if (pinKdf is null || pinKdf.Length == 0)
        {
            return DeriveLegacy(cardKey, pinUtf8);
        }
        if (pinKdf.Equals(KdfVaultPbkdf2V1, StringComparison.Ordinal))
        {
            if (vaultMaster is null)
            {
                throw new VaultMasterRequiredException("Enter the vault recovery phrase to open this record.");
            }
            if (vaultMaster.Length != VaultMnemonic.EntropyBytes)
            {
                throw new ArgumentException("Vault master must be 16 bytes.", nameof(vaultMaster));
            }
            return DeriveVaultPbkdf2(cardKey, pinUtf8, vaultMaster);
        }
        if (!pinKdf.Equals(KdfPbkdf2Sha256V1, StringComparison.Ordinal))
        {
            throw new VaultFormatException("Unknown record PIN KDF.");
        }
        return DerivePbkdf2(cardKey, pinUtf8);
    }

    // Legacy construction, opening only: HKDF-SHA256 over the card
    // key with the PIN as salt (a salt need not be secret) under the
    // PIN domain. Cheap by design at the time; kept so v2 seals open.
    private static SecretBuffer DeriveLegacy(SecretBuffer cardKey, ReadOnlySpan<byte> pinUtf8)
    {
        byte[] ikm = cardKey.Span.ToArray();
        byte[] salt = pinUtf8.ToArray();
        try
        {
            byte[] derived = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, Pwv2Constants.AesKeySize, salt, PinInfo);
            try
            {
                return SecretBuffer.Copy(derived);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    // Enrolled construction: PBKDF2-HMAC-SHA256 over the PIN with
    // the per-seal card key, the 128-bit vault master, and a domain
    // as salt. Without the master (which never leaves enrolled
    // devices except via the recovery phrase) the million PINs are
    // unverifiable: each guess needs 128 unknown bits, not 20.
    private static SecretBuffer DeriveVaultPbkdf2(SecretBuffer cardKey, ReadOnlySpan<byte> pinUtf8, SecretBuffer vaultMaster)
    {
        byte[] password = pinUtf8.ToArray();
        byte[] salt = new byte[cardKey.Length + vaultMaster.Length + VaultSaltDomain.Length];
        cardKey.Span.CopyTo(salt);
        vaultMaster.Span.CopyTo(salt.AsSpan(cardKey.Length));
        VaultSaltDomain.CopyTo(salt, cardKey.Length + vaultMaster.Length);
        try
        {
            using var kdf = new Rfc2898DeriveBytes(password, salt, Pbkdf2IterationsV1, HashAlgorithmName.SHA256);
            byte[] derived = kdf.GetBytes(Pwv2Constants.AesKeySize);
            try
            {
                return SecretBuffer.Copy(derived);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    // Current construction: PBKDF2-HMAC-SHA256 over the PIN with the
    // per-seal random card key (plus domain) as salt. The salt binds
    // the cost to this seal: precomputation across records or PINs
    // buys nothing.
    private static SecretBuffer DerivePbkdf2(SecretBuffer cardKey, ReadOnlySpan<byte> pinUtf8)
    {
        byte[] password = pinUtf8.ToArray();
        byte[] salt = new byte[cardKey.Length + PinSaltDomain.Length];
        cardKey.Span.CopyTo(salt);
        PinSaltDomain.CopyTo(salt, cardKey.Length);
        try
        {
            using var kdf = new Rfc2898DeriveBytes(password, salt, Pbkdf2IterationsV1, HashAlgorithmName.SHA256);
            byte[] derived = kdf.GetBytes(Pwv2Constants.AesKeySize);
            try
            {
                return SecretBuffer.Copy(derived);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(salt);
        }
    }
}
