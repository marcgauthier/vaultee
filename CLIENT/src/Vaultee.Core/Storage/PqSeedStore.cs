using System.Security.Cryptography;
using System.Text;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

// Persists the vault's ML-DSA private seed in a current-user
// DPAPI-protected sidecar file. The envelope binds the seed to one
// vault id: loading for any other vault fails closed. Missing,
// corrupt, or mismatched seed files fail closed; callers treat a
// missing seed on a PQ vault as "writes unavailable" while reads
// (which need only the public key in the vault identity) keep
// working.
public sealed class PqSeedStore
{
    public const int MaxBytes = 4096;
    private const byte EnvelopeVersion = 1;

    private readonly object gate = new();
    private readonly IDataProtector protector;

    public string FilePath { get; }

    public PqSeedStore(string filePath, IDataProtector protector)
    {
        FilePath = Path.GetFullPath(filePath);
        this.protector = protector ?? throw new ArgumentNullException(nameof(protector));
    }

    public bool Exists => File.Exists(FilePath);

    public void Save(string vaultId, ReadOnlySpan<byte> seed)
    {
        if (!StrictJson.IsLowerHex(vaultId, 32))
        {
            throw new ArgumentException("Vault ID must be 32 lowercase hex characters.", nameof(vaultId));
        }
        if (seed.Length != PqSignatures.PrivateSeedSizeInBytes)
        {
            throw new ArgumentException("PQ seed has an unexpected length.", nameof(seed));
        }
        lock (gate)
        {
            byte[] envelope = new byte[1 + 32 + seed.Length];
            try
            {
                envelope[0] = EnvelopeVersion;
                Encoding.ASCII.GetBytes(vaultId, envelope.AsSpan(1, 32));
                seed.CopyTo(envelope.AsSpan(33));
                byte[] blob = protector.Protect(envelope);
                try
                {
                    LocalVaultStore.Publish(FilePath, blob);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(blob);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    public SecretBuffer Load(string vaultId)
    {
        if (!StrictJson.IsLowerHex(vaultId, 32))
        {
            throw new ArgumentException("Vault ID must be 32 lowercase hex characters.", nameof(vaultId));
        }
        lock (gate)
        {
            byte[] blob;
            try
            {
                blob = LocalVaultStore.ReadBounded(FilePath);
            }
            catch (FileNotFoundException)
            {
                throw new InvalidOperationException("The vault's PQ signing seed is missing.");
            }
            catch (DirectoryNotFoundException)
            {
                throw new InvalidOperationException("The vault's PQ signing seed is missing.");
            }
            try
            {
                byte[] plain = protector.Unprotect(blob);
                try
                {
                    int seedLength = PqSignatures.PrivateSeedSizeInBytes;
                    if (plain.Length != 1 + 32 + seedLength || plain[0] != EnvelopeVersion)
                    {
                        throw new CryptographicException("Invalid PQ seed envelope.");
                    }
                    if (!CryptographicOperations.FixedTimeEquals(
                        plain.AsSpan(1, 32), Encoding.ASCII.GetBytes(vaultId)))
                    {
                        throw new CryptographicException("PQ seed does not belong to this vault.");
                    }
                    return SecretBuffer.Copy(plain.AsSpan(33, seedLength));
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
}
