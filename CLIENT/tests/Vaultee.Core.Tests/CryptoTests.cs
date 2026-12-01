using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;

namespace Vaultee.Core.Tests;

public static class CryptoTests
{
    public static void Register()
    {
        TestRunner.Add("crypto/round-trip", RoundTrip);
        TestRunner.Add("crypto/fresh-key-each-time", FreshKeyEachTime);
        TestRunner.Add("crypto/tampered-tag-rejected", TamperedTagRejected);
        TestRunner.Add("crypto/tampered-ciphertext-rejected", TamperedCiphertextRejected);
        TestRunner.Add("crypto/wrong-user-rejected", WrongUserRejected);
        TestRunner.Add("crypto/unknown-alg-rejected", UnknownAlgRejected);
        TestRunner.Add("crypto/wrong-key-rejected", WrongKeyRejected);
        TestRunner.Add("crypto/recovery-key-works", RecoveryKeyWorks);
        TestRunner.Add("crypto/no-key-rejected", NoKeyRejected);
        TestRunner.Add("crypto/malformed-rejected", MalformedRejected);
        TestRunner.Add("crypto/container-shape", ContainerShape);
        TestRunner.Add("crypto/long-names-truncated", LongNamesTruncated);
    }

    private static void LongNamesTruncated()
    {
        string huge = new string('x', 10000);
        byte[] dup = Encoding.UTF8.GetBytes("{\"" + huge + "\":1,\"" + huge + "\":2}");
        VaultFormatException dupEx = Assert.Throws<VaultFormatException>(
            () => { StrictJson.ParseObject(dup, 16); });
        Assert.True(dupEx.Message.Length < 200, "Duplicate name leaked unbounded.");
        byte[] unknown = Encoding.UTF8.GetBytes("{\"" + huge + "\":1}");
        StrictValue root = StrictJson.ParseObject(unknown, 16);
        VaultFormatException unknownEx = Assert.Throws<VaultFormatException>(
            () => { StrictJson.EnsureKnown(root, new HashSet<string>(), "test"); });
        Assert.True(unknownEx.Message.Length < 200, "Unknown name leaked unbounded.");
    }

    private static VaultData SampleVault()
    {
        var now = DateTimeOffset.UtcNow;
        return new VaultData
        {
            Records =
            {
                new PasswordRecord
                {
                    Id = "r1", Name = "Example", Url = "https://example.com",
                    Username = "jdoe", Password = "s3cret!", Notes = "n",
                    Created = now, PasswordChanged = now, Modified = now,
                },
                new PasswordRecord
                {
                    Id = "r2", Name = "Bank", Username = "jdoe2", Password = "p2",
                    Created = now, PasswordChanged = now.AddDays(-40), Modified = now,
                },
            },
        };
    }

    private static RSAParameters PrivateParams()
    {
        using RSA rsa = RSA.Create(2048);
        return rsa.ExportParameters(true);
    }

    private static RSA PublicOnly(RSAParameters priv)
    {
        RSA rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = priv.Modulus, Exponent = priv.Exponent });
        return rsa;
    }

    private static Func<string, RSA?> Resolver(RSAParameters priv, string keyId)
    {
        return thumb =>
        {
            if (thumb != keyId)
            {
                return null;
            }
            RSA rsa = RSA.Create();
            rsa.ImportParameters(priv);
            return rsa;
        };
    }

    private const string KeyId = "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB";

    private static void RoundTrip()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        VaultData back = VaultCrypto.DecryptVault(container, "user-1", Resolver(priv, KeyId));
        Assert.Equal(2, back.Records.Count);
        Assert.Equal("s3cret!", back.Records[0].Password);
        Assert.Equal("Bank", back.Records[1].Name);
        Assert.Equal(40, (int)(DateTimeOffset.UtcNow - back.Records[1].PasswordChanged).TotalDays);
    }

    private static void FreshKeyEachTime()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] a = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        byte[] b = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        Assert.False(Convert.ToBase64String(a) == Convert.ToBase64String(b), "Two encryptions must differ.");
        var ca = JsonSerializer.Deserialize<VaultContainer>(a, VaultJson.Options)!;
        var cb = JsonSerializer.Deserialize<VaultContainer>(b, VaultJson.Options)!;
        Assert.NotEqual(ca.Nonce, cb.Nonce);
        Assert.NotEqual(ca.WrappedKey, cb.WrappedKey);
    }

    private static byte[] Mutate(byte[] container, Action<VaultContainer> mutate)
    {
        var c = JsonSerializer.Deserialize<VaultContainer>(container, VaultJson.Options)!;
        mutate(c);
        return JsonSerializer.SerializeToUtf8Bytes(c, VaultJson.Options);
    }

    private static void TamperedTagRejected()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        byte[] tag = Convert.FromBase64String(
            JsonSerializer.Deserialize<VaultContainer>(container, VaultJson.Options)!.Tag);
        tag[0] ^= 0xFF;
        byte[] bad = Mutate(container, c => c.Tag = Convert.ToBase64String(tag));
        Assert.Throws<VaultAuthException>(() => VaultCrypto.DecryptVault(bad, "user-1", Resolver(priv, KeyId)));
    }

    private static void TamperedCiphertextRejected()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        byte[] ct = Convert.FromBase64String(
            JsonSerializer.Deserialize<VaultContainer>(container, VaultJson.Options)!.Ciphertext);
        ct[ct.Length - 1] ^= 0x01;
        byte[] bad = Mutate(container, c => c.Ciphertext = Convert.ToBase64String(ct));
        Assert.Throws<VaultAuthException>(() => VaultCrypto.DecryptVault(bad, "user-1", Resolver(priv, KeyId)));
    }

    private static void WrongUserRejected()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        Assert.Throws<VaultFormatException>(() => VaultCrypto.DecryptVault(container, "user-2", Resolver(priv, KeyId)));
    }

    private static void UnknownAlgRejected()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        byte[] bad = Mutate(container, c => c.WrapAlg = "RSA-PKCS1");
        Assert.Throws<VaultFormatException>(() => VaultCrypto.DecryptVault(bad, "user-1", Resolver(priv, KeyId)));
    }

    private static void WrongKeyRejected()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        RSAParameters other = PrivateParams();
        Assert.Throws<VaultKeyException>(() => VaultCrypto.DecryptVault(container, "user-1", Resolver(other, KeyId)));
    }

    private static void RecoveryKeyWorks()
    {
        RSAParameters priv = PrivateParams();
        RSAParameters recPriv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        using RSA recPub = PublicOnly(recPriv);
        const string recId = "CDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCD";
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId, recPub, recId);
        // Primary unavailable: recovery unwraps.
        VaultData back = VaultCrypto.DecryptVault(container, "user-1", Resolver(recPriv, recId));
        Assert.Equal(2, back.Records.Count);
        // Primary still works.
        VaultData back2 = VaultCrypto.DecryptVault(container, "user-1", Resolver(priv, KeyId));
        Assert.Equal(2, back2.Records.Count);
    }

    private static void NoKeyRejected()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        Assert.Throws<VaultKeyException>(() => VaultCrypto.DecryptVault(container, "user-1", _ => null));
    }

    private static void MalformedRejected()
    {
        RSAParameters priv = PrivateParams();
        Assert.Throws<VaultFormatException>(() =>
            VaultCrypto.DecryptVault("{not json"u8.ToArray(), "user-1", Resolver(priv, KeyId)));
    }

    // Interop surface with the Go server: field names, algorithms, sizes.
    private static void ContainerShape()
    {
        RSAParameters priv = PrivateParams();
        using RSA pub = PublicOnly(priv);
        byte[] container = VaultCrypto.EncryptVault(SampleVault(), "user-1", pub, KeyId);
        var c = JsonSerializer.Deserialize<VaultContainer>(container, VaultJson.Options)!;
        Assert.Equal("PWV1", c.Magic);
        Assert.Equal(1, c.Version);
        Assert.Equal("RSA-OAEP-SHA256", c.WrapAlg);
        Assert.Equal(256, Convert.FromBase64String(c.WrappedKey).Length);
        Assert.Equal(12, Convert.FromBase64String(c.Nonce).Length);
        Assert.Equal(16, Convert.FromBase64String(c.Tag).Length);
        Assert.True(Convert.FromBase64String(c.Ciphertext).Length > 0, "Empty ciphertext.");
        Assert.Null(c.RecoveryKeyId);
    }
}
