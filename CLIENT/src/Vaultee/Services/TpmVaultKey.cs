using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using Vaultee.Core.Crypto;

namespace Vaultee.Services;

internal sealed class TpmUnavailableException() : InvalidOperationException("A usable TPM 2.0 is required.");

internal static class TpmVaultKey
{
    private const string ProviderName = "Microsoft Platform Crypto Provider";
    private static readonly CngProvider Provider = new(ProviderName);
    private const int Silent = 0x40;

    internal static void RequireAvailable()
    {
        uint[] info = new uint[4];
        if (Tbsi_GetDeviceInfo(16, info) != 0 || info[1] != 2)
            throw new TpmUnavailableException();
    }

    internal static CngKey Create(string name, SecretBuffer pin)
    {
        RequireAvailable();
        Check(NCryptOpenStorageProvider(out var provider, ProviderName, 0));
        using (provider)
        {
            Check(NCryptCreatePersistedKey(provider, out var handle, "RSA", name, 0, 0));
            using (handle)
            {
                SetNumber(handle, "Length", 2048);
                SetNumber(handle, "Key Usage", 3);
                SetNumber(handle, "Export Policy", 0);
                SetPin(handle, pin);
                Check(NCryptFinalizeKey(handle, Silent));
            }
        }
        return Open(name, pin);
    }

    internal static CngKey Open(string name, SecretBuffer pin)
    {
        RequireAvailable();
        var key = CngKey.Open(name, Provider, CngKeyOpenOptions.Silent);
        try
        {
            if (key.ExportPolicy != CngExportPolicies.None ||
                key.GetProperty("PCP_PASSWORD_REQUIRED", CngPropertyOptions.None).GetValue() is not [1])
                throw new CryptographicException("The TPM key does not enforce the required protection.");
            using var handle = key.Handle;
            SetPin(handle, pin);
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static X509Certificate2 IssueCertificate(CngKey key)
    {
        using var rsa = new RSACng(key);
        var request = new CertificateRequest("CN=Vaultee TPM vault", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(10));
    }

    internal static void Verify(CngKey key, X509Certificate2 certificate)
    {
        using var rsa = new RSACng(key);
        using RSA publicKey = certificate.GetRSAPublicKey() ?? throw new CryptographicException("The vault certificate has no RSA key.");
        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        byte[]? decrypted = null;
        try
        {
            byte[] signature = rsa.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            if (!publicKey.VerifyData(challenge, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
                throw new CryptographicException("The TPM key does not match the enrolled certificate.");
            decrypted = rsa.Decrypt(publicKey.Encrypt(challenge, RSAEncryptionPadding.OaepSHA256), RSAEncryptionPadding.OaepSHA256);
            if (!CryptographicOperations.FixedTimeEquals(challenge, decrypted))
                throw new CryptographicException("The TPM key could not decrypt the challenge.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(challenge);
            if (decrypted is not null)
                CryptographicOperations.ZeroMemory(decrypted);
        }
    }

    internal static void DeleteOwnedKey(string name)
    {
        if (!CngKey.Exists(name, Provider, CngKeyOpenOptions.Silent))
            return;
        using var key = CngKey.Open(name, Provider, CngKeyOpenOptions.Silent);
        key.Delete();
    }

    private static unsafe void SetPin(SafeNCryptKeyHandle handle, SecretBuffer pin)
    {
        RecordPin.ValidatePin(pin.Span);
        using var utf16 = new SecretBuffer((RecordPin.Length + 1) * sizeof(char));
        utf16.Span.Clear();
        for (int i = 0; i < RecordPin.Length; i++)
            utf16.Span[i * sizeof(char)] = pin.Span[i];
        fixed (byte* bytes = utf16.Span)
            Check(NCryptSetProperty(handle, "SmartCardPin", bytes, utf16.Length, 0));
    }

    private static unsafe void SetNumber(SafeNCryptKeyHandle handle, string property, uint value) =>
        Check(NCryptSetProperty(handle, property, (byte*)&value, sizeof(uint), 0));

    private static void Check(int status)
    {
        if (status != 0)
            throw new CryptographicException(status);
    }

    [DllImport("tbs.dll")]
    private static extern uint Tbsi_GetDeviceInfo(uint size, [Out] uint[] info);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(out SafeNCryptProviderHandle provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptCreatePersistedKey(SafeNCryptProviderHandle provider, out SafeNCryptKeyHandle key,
        string algorithm, string name, int legacyKeySpec, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern unsafe int NCryptSetProperty(SafeNCryptKeyHandle key, string property, byte* value, int length, int flags);
    [DllImport("ncrypt.dll")]
    private static extern int NCryptFinalizeKey(SafeNCryptKeyHandle key, int flags);
}
