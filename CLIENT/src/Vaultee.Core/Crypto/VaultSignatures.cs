// PWV2 signature pipeline: component/payload/header framing, payload
// binding, RSA-PSS-SHA256 sign/verify, vault identity, component
// transitions and signed-history verification. One encoder and one
// verification pipeline for the whole client.
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.Core.Crypto;

// Signature, payload-commitment, transition or history failure: the
// snapshot is corrupt, substituted or unauthorized. Never carries secret
// material in its message.
public sealed class VaultVerifyException : Exception
{
    public VaultVerifyException(string message)
        : base(message)
    {
    }
}

public static class VaultSignatures
{
    // Framed component B(x): domain, wrapping identity, every sealed byte
    // and the recovery-presence flag with optional recovery data.
    public static byte[] ComponentBytes(SealedComponent component)
    {
        ArgumentNullException.ThrowIfNull(component);
        var out_ = new List<byte>(512);
        Pwv2Framing.AppendLPS(out_, Pwv2Constants.ComponentDomain);
        Pwv2Framing.AppendLPS(out_, component.KeyId);
        Pwv2Framing.AppendLP(out_, component.WrappedKey);
        Pwv2Framing.AppendLP(out_, component.Nonce);
        Pwv2Framing.AppendLP(out_, component.Tag);
        Pwv2Framing.AppendLP(out_, component.Ciphertext);
        if (!component.HasRecovery)
        {
            out_.Add(0);
            return out_.ToArray();
        }
        out_.Add(1);
        Pwv2Framing.AppendLPS(out_, component.RecoveryKeyId);
        Pwv2Framing.AppendLP(out_, component.RecoveryKey);
        return out_.ToArray();
    }

    // Framed payload P: algorithm declarations, index version, framed
    // index and the complete sorted record manifest.
    public static byte[] PayloadBytes(Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(env);
        var out_ = new List<byte>(1024);
        Pwv2Framing.AppendLPS(out_, Pwv2Constants.PayloadDomain);
        Pwv2Framing.AppendLPS(out_, env.EncryptionAlg);
        Pwv2Framing.AppendLPS(out_, env.Compression);
        Pwv2Framing.AppendLPS(out_, env.WrapAlg);
        Pwv2Framing.AppendU64(out_, env.Index.IndexVersion);
        Pwv2Framing.AppendLP(out_, ComponentBytes(env.Index.Sealed));
        Pwv2Framing.AppendU32(out_, checked((uint)env.Records.Count));
        foreach (var record in env.Records)
        {
            Pwv2Framing.AppendLPS(out_, record.RecordId);
            Pwv2Framing.AppendU64(out_, record.RecordVersion);
            Pwv2Framing.AppendLP(out_, ComponentBytes(record.Sealed));
        }
        return out_.ToArray();
    }

    // Framed signed header M.
    public static byte[] HeaderBytes(Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(env);
        return HeaderBytes(
            env.Magic, env.Version, env.UserId, env.VaultId, env.Revision,
            env.PreviousHash, env.ChangeType, env.SourceHash,
            env.PayloadHash, env.SigningKeyId, env.SignatureAlg);
    }

    public static byte[] HeaderBytes(Pwv2HistoryRecord history)
    {
        ArgumentNullException.ThrowIfNull(history);
        return HeaderBytes(
            history.Magic, history.Version, history.UserId, history.VaultId,
            history.Revision, history.PreviousHash, history.ChangeType,
            history.SourceHash, history.PayloadHash, history.SigningKeyId,
            history.SignatureAlg);
    }

    private static byte[] HeaderBytes(
        string magic, int version, string userId, string vaultId,
        ulong revision, string previousHash, string changeType,
        string sourceHash, string payloadHash, string signingKeyId,
        string signatureAlg)
    {
        var out_ = new List<byte>(512);
        Pwv2Framing.AppendLPS(out_, Pwv2Constants.SigDomain);
        Pwv2Framing.AppendLPS(out_, magic);
        Pwv2Framing.AppendU32(out_, checked((uint)version));
        Pwv2Framing.AppendLPS(out_, userId);
        Pwv2Framing.AppendLP(out_, StrictJson.DecodeHexBytes(vaultId));
        Pwv2Framing.AppendU64(out_, revision);
        Pwv2Framing.AppendLP(out_, StrictJson.DecodeHexBytes(previousHash));
        Pwv2Framing.AppendLPS(out_, changeType);
        Pwv2Framing.AppendLP(out_, StrictJson.DecodeHexBytes(sourceHash));
        Pwv2Framing.AppendLP(out_, StrictJson.DecodeHexBytes(payloadHash));
        Pwv2Framing.AppendLPS(out_, signingKeyId);
        Pwv2Framing.AppendLPS(out_, signatureAlg);
        return out_.ToArray();
    }

    // Checks that the framed manifest hashes to the declared payload hash.
    // Binds every sealed byte to the signed header without any trust
    // decision, so offline readers detect corruption without a key.
    public static void VerifyPayloadBinding(Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(env);
        byte[] sum = SHA256.HashData(PayloadBytes(env));
        byte[] want = StrictJson.DecodeHexBytes(env.PayloadHash);
        if (!CryptographicOperations.FixedTimeEquals(sum, want))
        {
            throw new VaultVerifyException("Payload hash mismatch.");
        }
    }

    // Requires an RSA 2048-4096-bit public key, then checks the payload
    // binding and the RSA-PSS signature over SHA-256(M) with a
    // hash-length salt. The digest is computed once; SignHash/VerifyHash
    // must not hash it again.
    public static void VerifySignature(RSA publicKey, Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(env);
        RequireRsaSize(publicKey.KeySize);
        VerifyPayloadBinding(env);
        byte[] digest = SHA256.HashData(HeaderBytes(env));
        bool ok;
        try
        {
            ok = publicKey.VerifyHash(digest, env.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException)
        {
            ok = false;
        }
        if (!ok)
        {
            throw new VaultVerifyException("Signature verification failed.");
        }
    }

    // Signs SHA-256(M) once with RSA-PSS-SHA256 (MGF1-SHA256, hash-length
    // salt). RSA.SignHash with Pss uses a salt the size of the hash,
    // matching Go's PSSSaltLengthEqualsHash.
    public static byte[] SignHeader(RSA privateKey, Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(env);
        RequireRsaSize(privateKey.KeySize);
        byte[] digest = SHA256.HashData(HeaderBytes(env));
        try
        {
            return privateKey.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException ex)
        {
            throw new VaultVerifyException("Signing failed: " + ex.Message);
        }
    }

    public static bool IsSupportedRsaSize(int bits) =>
        bits >= Pwv2Constants.MinWrappedKey * 8 && bits <= Pwv2Constants.MaxWrappedKey * 8 && bits % 8 == 0;

    public static void RequireRsaSize(int bits)
    {
        if (!IsSupportedRsaSize(bits))
        {
            throw new VaultVerifyException("Unusable RSA key size.");
        }
    }

    // Envelope identity: SHA-256(LP(ID-domain) || LP(M) || LP(signature)),
    // lowercase hex. Differs from the transport ETag (raw-byte hash).
    public static string VaultHash(Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(env);
        return VaultHash(HeaderBytes(env), env.Signature);
    }

    public static string VaultHash(Pwv2HistoryRecord history)
    {
        ArgumentNullException.ThrowIfNull(history);
        return VaultHash(HeaderBytes(history), history.Signature);
    }

    private static string VaultHash(byte[] header, byte[] signature)
    {
        var id = new List<byte>(header.Length + signature.Length + 64);
        Pwv2Framing.AppendLPS(id, Pwv2Constants.IdDomain);
        Pwv2Framing.AppendLP(id, header);
        Pwv2Framing.AppendLP(id, signature);
        return Convert.ToHexString(SHA256.HashData(id.ToArray())).ToLowerInvariant();
    }

    // Validates the per-record progression from one accepted snapshot to
    // its descendant: vault stays bound, index advances exactly one, new
    // records start at 1, changed records advance exactly one, untouched
    // records stay byte-identical. Revision/parent checks stay with the
    // caller.
    public static void CheckComponentTransition(Pwv2Envelope prev, Pwv2Envelope next)
    {
        ArgumentNullException.ThrowIfNull(prev);
        ArgumentNullException.ThrowIfNull(next);
        if (next.VaultId != prev.VaultId)
        {
            throw new VaultVerifyException("Vault ID changed.");
        }
        if (prev.Index.IndexVersion == ulong.MaxValue)
        {
            throw new VaultVerifyException("Index version overflow.");
        }
        if (next.Index.IndexVersion != prev.Index.IndexVersion + 1)
        {
            throw new VaultVerifyException("Index version must advance by one.");
        }
        var old = new Dictionary<string, RecordComponent>(StringComparer.Ordinal);
        foreach (var record in prev.Records)
        {
            old[record.RecordId] = record;
        }
        foreach (var record in next.Records)
        {
            if (!old.TryGetValue(record.RecordId, out RecordComponent? base_))
            {
                if (record.RecordVersion != 1)
                {
                    throw new VaultVerifyException("New record must start at version 1.");
                }
                continue;
            }
            if (base_.RecordVersion == ulong.MaxValue)
            {
                throw new VaultVerifyException("Record version overflow.");
            }
            if (record.RecordVersion == base_.RecordVersion)
            {
                if (!SealedEqual(base_.Sealed, record.Sealed))
                {
                    throw new VaultVerifyException("Unchanged record must stay byte-identical.");
                }
            }
            else if (record.RecordVersion != base_.RecordVersion + 1)
            {
                throw new VaultVerifyException("Record version must advance by one.");
            }
        }
    }

    public static bool SealedEqual(SealedComponent a, SealedComponent b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        return a.KeyId == b.KeyId &&
            a.WrappedKey.SequenceEqual(b.WrappedKey) &&
            a.Nonce.SequenceEqual(b.Nonce) &&
            a.Tag.SequenceEqual(b.Tag) &&
            a.Ciphertext.SequenceEqual(b.Ciphertext) &&
            a.HasRecovery == b.HasRecovery &&
            a.RecoveryKeyId == b.RecoveryKeyId &&
            a.RecoveryKey.SequenceEqual(b.RecoveryKey) &&
            a.PinKdf == b.PinKdf;
    }

    // Client-side GCM associated data for one password record. The server
    // never evaluates it; vectors prove byte agreement. Revision/parent
    // are excluded so unchanged ciphertext stays reusable.
    public static byte[] RecordAad(
        string userId, byte[] vaultId, string recordId, ulong recordVersion,
        string encryptionAlg, string compression, string wrapAlg, string keyId)
    {
        ArgumentNullException.ThrowIfNull(vaultId);
        var aad = new List<byte>(256);
        Pwv2Framing.AppendLPS(aad, Pwv2Constants.RecordAadDomain);
        Pwv2Framing.AppendU32(aad, unchecked((uint)Pwv2Constants.Version));
        Pwv2Framing.AppendLPS(aad, userId);
        Pwv2Framing.AppendLP(aad, vaultId);
        Pwv2Framing.AppendLPS(aad, recordId);
        Pwv2Framing.AppendU64(aad, recordVersion);
        Pwv2Framing.AppendLPS(aad, encryptionAlg);
        Pwv2Framing.AppendLPS(aad, compression);
        Pwv2Framing.AppendLPS(aad, wrapAlg);
        Pwv2Framing.AppendLPS(aad, keyId);
        return aad.ToArray();
    }

    // Client-side GCM associated data for the metadata index.
    public static byte[] IndexAad(
        string userId, byte[] vaultId, ulong indexVersion,
        string encryptionAlg, string compression, string wrapAlg, string keyId)
    {
        ArgumentNullException.ThrowIfNull(vaultId);
        var aad = new List<byte>(256);
        Pwv2Framing.AppendLPS(aad, Pwv2Constants.IndexAadDomain);
        Pwv2Framing.AppendU32(aad, unchecked((uint)Pwv2Constants.Version));
        Pwv2Framing.AppendLPS(aad, userId);
        Pwv2Framing.AppendLP(aad, vaultId);
        Pwv2Framing.AppendU64(aad, indexVersion);
        Pwv2Framing.AppendLPS(aad, encryptionAlg);
        Pwv2Framing.AppendLPS(aad, compression);
        Pwv2Framing.AppendLPS(aad, wrapAlg);
        Pwv2Framing.AppendLPS(aad, keyId);
        return aad.ToArray();
    }

    // Verifies a history record's signature from header fields alone.
    // Callers with the full envelope also recompute P.
    public static void VerifyHistorySignature(RSA publicKey, Pwv2HistoryRecord history)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(history);
        RequireRsaSize(publicKey.KeySize);
        byte[] digest = SHA256.HashData(HeaderBytes(history));
        bool ok;
        try
        {
            ok = publicKey.VerifyHash(digest, history.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException)
        {
            ok = false;
        }
        if (!ok)
        {
            throw new VaultVerifyException("History signature verification failed.");
        }
    }

    // Confirms a history record describes an envelope: identical header
    // fields, payload hash over the manifest, identical signature.
    public static void HistoryMatchesEnvelope(Pwv2HistoryRecord history, Pwv2Envelope env)
    {
        ArgumentNullException.ThrowIfNull(history);
        ArgumentNullException.ThrowIfNull(env);
        if (history.Magic != env.Magic || history.Version != env.Version ||
            history.UserId != env.UserId || history.VaultId != env.VaultId ||
            history.Revision != env.Revision || history.PreviousHash != env.PreviousHash ||
            history.ChangeType != env.ChangeType || history.SourceHash != env.SourceHash ||
            history.SigningKeyId != env.SigningKeyId || history.SignatureAlg != env.SignatureAlg)
        {
            throw new VaultVerifyException("History does not match envelope.");
        }
        byte[] sum = SHA256.HashData(PayloadBytes(env));
        byte[] want = StrictJson.DecodeHexBytes(history.PayloadHash);
        if (!CryptographicOperations.FixedTimeEquals(sum, want))
        {
            throw new VaultVerifyException("History payload hash mismatch.");
        }
        if (!CryptographicOperations.FixedTimeEquals(history.Signature, env.Signature))
        {
            throw new VaultVerifyException("History signature mismatch.");
        }
    }

    // Validates one history record's structural role: genesis is exactly
    // revision 1 with empty parent, create change and no source; later
    // links carry a parent, a non-create change and a source exactly for
    // restores. Signature/identity checks stay with the caller.
    public static void CheckHistoryLink(Pwv2HistoryRecord history)
    {
        ArgumentNullException.ThrowIfNull(history);
        bool genesis = history.PreviousHash.Length == 0;
        if (genesis)
        {
            if (history.Revision != 1)
            {
                throw new VaultVerifyException("History genesis revision.");
            }
            if (history.ChangeType != Pwv2Constants.ChangeCreate)
            {
                throw new VaultVerifyException("History genesis change.");
            }
            if (history.SourceHash.Length != 0)
            {
                throw new VaultVerifyException("History genesis source.");
            }
            return;
        }
        if (history.Revision < 2)
        {
            throw new VaultVerifyException("History revision.");
        }
        if (history.ChangeType == Pwv2Constants.ChangeCreate)
        {
            throw new VaultVerifyException("History create after genesis.");
        }
        if ((history.ChangeType == Pwv2Constants.ChangeRestore) != (history.SourceHash.Length != 0))
        {
            throw new VaultVerifyException("History source binding.");
        }
    }

    // Verifies an ascending history chain page-by-page: structural links,
    // parent continuity from the anchor, per-record authorized signatures
    // and a fixed tip. resolveKey maps a signing key ID + revision to an
    // RSA public handle (disposed here); null means untrusted.
    public static void VerifyHistoryChain(
        IReadOnlyList<Pwv2HistoryRecord> chain,
        string anchorHash,
        string tipHash,
        Func<string, ulong, RSA?> resolveKey)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(anchorHash);
        ArgumentNullException.ThrowIfNull(tipHash);
        ArgumentNullException.ThrowIfNull(resolveKey);
        if (chain.Count == 0)
        {
            throw new VaultVerifyException("Empty history chain.");
        }
        string parent = anchorHash;
        string vaultId = chain[0].VaultId;
        string userId = chain[0].UserId;
        ulong lastRevision = 0;
        bool first = true;
        foreach (var record in chain)
        {
            if (record.VaultId != vaultId || record.UserId != userId)
            {
                throw new VaultVerifyException("History crosses vaults.");
            }
            CheckHistoryLink(record);
            if (!first && record.Revision != lastRevision + 1)
            {
                throw new VaultVerifyException("History revision gap.");
            }
            first = false;
            lastRevision = record.Revision;
            if (record.PreviousHash != parent)
            {
                throw new VaultVerifyException("History parent mismatch.");
            }
            using RSA? pub = resolveKey(record.SigningKeyId, record.Revision);
            if (pub is null)
            {
                throw new VaultVerifyException("History signer not trusted.");
            }
            VerifyHistorySignature(pub, record);
            parent = VaultHash(record);
        }
        if (parent != tipHash)
        {
            throw new VaultVerifyException("History does not reach the tip.");
        }
    }
}
