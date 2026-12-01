// Shared PWV2 test helpers: generated RSA keys, resolver spies with
// unwrap counters, fixture loading and snapshot builders. Test-only
// keys never touch production data.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;


namespace Vaultee.Core.Tests;

public static class Pwv2Fixtures
{
    public static string ETagFor(byte[] data)
    {
        return "\"" + Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant() + "\"";
    }

    public static void EqualBytes(byte[] expected, byte[] actual, string message)
    {
        if (!expected.SequenceEqual(actual))
        {
            throw new TestFailureException(message);
        }
    }
}

// Generated wrapping key with an unwrap-call spy.
public sealed class SpyWrapKey : IDisposable
{
    private readonly RSA _private;
    private readonly RSA _public;

    public string KeyId
    {
        get;
    }
    public int UnwrapCalls;

    public SpyWrapKey()
    {
        _private = RSA.Create(2048);
        _public = RSA.Create();
        _public.ImportParameters(new RSAParameters
        {
            Modulus = _private.ExportParameters(false).Modulus,
            Exponent = _private.ExportParameters(false).Exponent,
        });
        KeyId = RandomNumberGenerator.GetHexString(32).ToLowerInvariant() +
            RandomNumberGenerator.GetHexString(32).ToLowerInvariant();
    }

    public RSA Public => _public;

    public Func<string, RSA?> Resolver()
    {
        RSAParameters priv = _private.ExportParameters(true);
        return keyId =>
        {
            if (keyId != KeyId)
            {
                return null;
            }
            Interlocked.Increment(ref UnwrapCalls);
            RSA rsa = RSA.Create();
            rsa.ImportParameters(priv);
            return rsa;
        };
    }

    // Combined resolver over several spies; unknown IDs yield null.
    public static Func<string, RSA?> Combine(params SpyWrapKey[] keys)
    {
        var resolvers = keys.Select(k => k.Resolver()).ToList();
        return keyId =>
        {
            foreach (var resolver in resolvers)
            {
                RSA? rsa = resolver(keyId);
                if (rsa is not null)
                {
                    return rsa;
                }
            }
            return null;
        };
    }

    public void Dispose()
    {
        _private.Dispose();
        _public.Dispose();
    }
}

public sealed class TestSignKey : IDisposable
{
    private readonly RSA _key;

    public TestSignKey()
    {
        _key = RSA.Create(2048);
        SigningKeyId = CertificateSelector.SigningKeyIdForRsa(_key);
    }

    public RSA Key => _key;
    public string SigningKeyId
    {
        get;
    }

    public RSA PublicDuplicate()
    {
        RSA pub = RSA.Create();
        pub.ImportParameters(new RSAParameters
        {
            Modulus = _key.ExportParameters(false).Modulus,
            Exponent = _key.ExportParameters(false).Exponent,
        });
        return pub;
    }

    public void Dispose()
    {
        _key.Dispose();
    }
}

public static class Pwv2Snapshots
{
    public const string UserId = "test-user-1";

    public static DateTimeOffset FixedTime(int day)
    {
        return new DateTimeOffset(2026, 1, day, 12, 0, 0, TimeSpan.Zero);
    }

    public static SecretInput Input(string recordId, ulong version, string name, string password, string notes = "")
    {
        return new SecretInput
        {
            RecordId = recordId,
            RecordVersion = version,
            Name = name,
            Url = "https://" + name + ".example",
            Username = name + "-user",
            PasswordUtf8 = Encoding.UTF8.GetBytes(password),
            NotesUtf8 = Encoding.UTF8.GetBytes(notes),
            Created = FixedTime(1),
            PasswordChanged = FixedTime(2),
            Modified = FixedTime(3),
        };
    }

    public static string RandomId()
    {
        return RandomNumberGenerator.GetHexString(32).ToLowerInvariant();
    }

    // Seals one record and the matching v+1 index, then builds a signed
    // edit descendant reusing every other component byte-identically.
    // changed==null with deleteRecordId set removes that record without
    // opening any secret. Record and index wraps are independent keys.
    public sealed class LeaseScope : IDisposable
    {
        private readonly SecretOperationLease _lease = new();
        private readonly SecretOperationLease.Lease _held;

        public LeaseScope()
        {
            _held = _lease.Acquire();
        }

        public SecretOperationLease.Lease Lease => _held;

        public void Dispose()
        {
            _held.Dispose();
        }
    }

}
