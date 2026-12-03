using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.BrowserProtocol;

internal static class WebCryptoFixture
{
    internal static string Create() => JsonSerializer.Serialize(new[] { CreateFixture(false), CreateFixture(true) });

    private static object CreateFixture(bool pairing)
    {
        var curve = ECCurve.NamedCurves.nistP256;
        using var clientSign = ECDsa.Create(curve);
        using var serverSign = ECDsa.Create(curve);
        using var clientAgreement = ECDiffieHellman.Create(curve);
        using var serverAgreement = ECDiffieHellman.Create(curve);
        using var remote = serverAgreement.PublicKey;
        byte[] browser = StatusChannel.EncodePoint(clientSign.ExportParameters(false));
        byte[] desktop = StatusChannel.EncodePoint(serverSign.ExportParameters(false));
        byte[] sid = RandomNumberGenerator.GetBytes(16);
        byte mode = pairing ? (byte)2 : (byte)1;
        byte[] clientHello = [mode, .. "abcdefghijklmnopabcdefghijklmnop"u8, .. RandomNumberGenerator.GetBytes(16), .. browser,
            .. StatusChannel.EncodePoint(clientAgreement.ExportParameters(false)), .. RandomNumberGenerator.GetBytes(32)];
        byte[] serverHello = [mode, .. sid, .. desktop, .. StatusChannel.EncodePoint(serverAgreement.ExportParameters(false)),
            .. RandomNumberGenerator.GetBytes(32)];
        byte[] transcript = SHA256.HashData([.. Domain("hello"), .. clientHello, .. serverHello]);
        byte[] pairingSecret = pairing ? RandomNumberGenerator.GetBytes(16) : [];
        byte[] privateKey = clientAgreement.ExportPkcs8PrivateKey();
        try
        {
            byte[] clientProof = Sign(clientSign, 1, transcript, pairingSecret);
            byte[] serverProof = Sign(serverSign, 2, transcript, pairingSecret);
            byte[] hash = SHA256.HashData([.. Domain("transcript"), .. transcript, .. serverProof, .. clientProof]);
            byte[] salt = pairing ? HKDF.DeriveKey(HashAlgorithmName.SHA256, pairingSecret, 32, hash, Domain("pairing salt")) : hash;
            byte[] rawSecret = clientAgreement.DeriveRawSecretAgreement(remote);
            try
            {
                return new
                {
                    clientHello = StatusChannel.Encode(clientHello),
                    serverHello = StatusChannel.Encode(serverHello),
                    clientProof = StatusChannel.Encode(clientProof),
                    serverProof = StatusChannel.Encode(serverProof),
                    // Fresh laboratory vectors, never enrolled identities or deployment credentials.
                    ephemeralPrivateKey = StatusChannel.Encode(privateKey),
                    pairingSecret = StatusChannel.Encode(pairingSecret),
                    finished = Protect(rawSecret, salt, sid, true, [.. hash, 2]),
                    status = pairing ? null : Protect(rawSecret, salt, sid, false, [129]),
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawSecret);
                if (pairing) CryptographicOperations.ZeroMemory(salt);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(pairingSecret);
        }
    }

    private static object Protect(byte[] secret, byte[] hash, byte[] sid, bool confirmation, byte[] plaintext)
    {
        string domain = confirmation ? "confirmation" : "traffic";
        Span<byte> key = stackalloc byte[32];
        Span<byte> nonce = stackalloc byte[12];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, key, hash, [.. Domain(domain + " key"), 2]);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, nonce, hash, [.. Domain(domain + " nonce"), 2]);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[16];
            byte[] aad = [.. Domain("frame"), 2, confirmation ? (byte)1 : (byte)2, .. sid, .. new byte[8]];
            using var aes = new AesGcm(key, tag.Length);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            return new { ct = StatusChannel.Encode(ciphertext), tag = StatusChannel.Encode(tag) };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    private static byte[] Domain(string label) => Encoding.ASCII.GetBytes("Vaultee Browser v1/" + label + "\0");

    private static byte[] Sign(ECDsa identity, byte role, byte[] transcript, byte[] pairingSecret)
    {
        byte[] signature = identity.SignData([.. Domain("identity proof"), role, .. transcript], HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (pairingSecret.Length == 0)
            return signature;

        Span<byte> key = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, pairingSecret, key, transcript, [.. Domain("pairing proof key"), role]);
            return [.. signature, .. HMACSHA256.HashData(key, [.. Domain("pairing proof"), role, .. transcript, .. signature])];
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
