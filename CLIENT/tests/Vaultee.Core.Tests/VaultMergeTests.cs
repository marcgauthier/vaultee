using System.Security.Cryptography;
using System.Text;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class VaultMergeTests
{
    internal static void Register()
    {
        TestRunner.Add("merge-diff/classifies-new-conflict-identical", ClassifiesRows);
        TestRunner.Add("merge-diff/revoked-signer-flagged", RevokedSignerFlagged);
        TestRunner.Add("merge-plan/validates-actions", ValidatesActions);
    }

    private static void ClassifiesRows()
    {
        using var sign = RSA.Create(2048);
        var same = File(sign, "aa", 2, "Same");
        var current = Snapshot("vault1", new[]
        {
            same,
            File(sign, "bb", 1, "Changed", "seal-old"),
            File(sign, "dd", 1, "Local only"),
        });
        var incoming = Snapshot("vault1", new[]
        {
            same,
            File(sign, "bb", 2, "Changed", "seal-new"),
            File(sign, "cc", 1, "Incoming only"),
        });

        var rows = VaultMerge.Compare(current, incoming);
        Assert.Equal(3, rows.Count);
        Assert.Equal(Id("bb"), rows[0].RecordId);
        Assert.Equal(MergeRowStatus.Conflict, rows[0].Status);
        Assert.Equal(2ul, rows[0].IncomingVersion);
        Assert.Equal(1ul, rows[0].CurrentVersion);
        Assert.False(rows[0].RevokedSigner, "Ordinary conflict must not be flagged revoked.");
        Assert.Equal(Id("cc"), rows[1].RecordId);
        Assert.Equal(MergeRowStatus.New, rows[1].Status);
        Assert.Null(rows[1].CurrentVersion);
        Assert.Equal(Id("aa"), rows[2].RecordId);
        Assert.Equal(MergeRowStatus.Identical, rows[2].Status);
    }

    private static void RevokedSignerFlagged()
    {
        using var sign = RSA.Create(2048);
        using var bad = RSA.Create(2048);
        string badId = CertificateSelector.SigningKeyIdForRsa(bad);
        var current = Snapshot("vault1", Array.Empty<CredentialFile>());
        current.RevokedKeys.Add(badId);

        var incoming = Snapshot("vault1", new[] { File(bad, "ee", 1, "Tainted") });
        var rows = VaultMerge.Compare(current, incoming);
        Assert.Equal(1, rows.Count);
        Assert.Equal(MergeRowStatus.New, rows[0].Status);
        Assert.True(rows[0].RevokedSigner, "Record from a revoked signer must be flagged.");

        // Same-vault incoming revocations are honored too.
        var cleanDest = Snapshot("vault1", Array.Empty<CredentialFile>());
        var taintedSource = Snapshot("vault1", new[] { File(bad, "ff", 1, "Tainted source") });
        taintedSource.RevokedKeys.Add(badId);
        Assert.True(VaultMerge.Compare(cleanDest, taintedSource)[0].RevokedSigner,
            "Same-vault incoming revocations must be honored.");

        // Other-vault revocation lists are ignored.
        var foreignSource = Snapshot("vault2", new[] { File(bad, "1f", 1, "Foreign") });
        foreignSource.RevokedKeys.Add(badId);
        Assert.False(VaultMerge.Compare(cleanDest, foreignSource)[0].RevokedSigner,
            "Foreign revocation lists must not flag incoming records.");
    }

    private static void ValidatesActions()
    {
        using var sign = RSA.Create(2048);
        var current = Snapshot("vault1", new[]
        {
            File(sign, "bb", 1, "Changed", "seal-old"),
            File(sign, "aa", 1, "Same", "seal-same"),
        });
        var sameFile = current.Records.Single(r => r.RecordId == Id("aa"));
        var incoming = Snapshot("vault1", new[]
        {
            sameFile,
            File(sign, "bb", 2, "Changed", "seal-new"),
            File(sign, "cc", 1, "Incoming only"),
        });
        var rows = VaultMerge.Compare(current, incoming);

        var plan = VaultMerge.ValidatePlan(rows, new[]
        {
            new MergeChoice(Id("bb"), MergeResolution.Replace),
            new MergeChoice(Id("cc"), MergeResolution.Import),
        });
        Assert.Equal(3, plan.Count);
        Assert.Equal(MergeResolution.Skip, plan.Single(p => p.RecordId == Id("aa")).Action);

        Assert.Throws<ArgumentException>(() => VaultMerge.ValidatePlan(rows, new[] { new MergeChoice(Id("bb"), MergeResolution.Import) }),
            "Import is only valid for new rows.");
        Assert.Throws<ArgumentException>(() => VaultMerge.ValidatePlan(rows, new[] { new MergeChoice(Id("cc"), MergeResolution.Replace) }),
            "Replace is only valid for conflicts.");
        Assert.Throws<ArgumentException>(() => VaultMerge.ValidatePlan(rows, new[] { new MergeChoice(Id("aa"), MergeResolution.Import) }),
            "Identical rows must be skipped.");
        Assert.Throws<ArgumentException>(() => VaultMerge.ValidatePlan(rows, new[] { new MergeChoice(Id("zz"), MergeResolution.Skip) }),
            "Unknown record ids must be rejected.");
        Assert.Throws<ArgumentException>(() => VaultMerge.ValidatePlan(rows, new[]
        {
            new MergeChoice(Id("cc"), MergeResolution.Import),
            new MergeChoice(Id("cc"), MergeResolution.Skip),
        }), "Duplicate choices must be rejected.");
    }

    private static LocalVaultSnapshot Snapshot(string vaultSeed, CredentialFile[] records) => new()
    {
        Identity = new CredentialIdentity
        {
            VaultId = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(vaultSeed)))[..32].ToLowerInvariant(),
            UserId = "synthetic-" + vaultSeed,
        },
        Records = new List<CredentialFile>(records),
    };

    private static string Id(string id) => id.PadRight(32, '0');

    private static CredentialFile File(RSA sign, string id, ulong version, string name, string? sealSeed = null)
    {
        string recordId = Id(id);
        string stamp = DateTimeOffset.UtcNow.ToString("O");
        var file = new CredentialFile
        {
            Version = 3,
            RecordId = recordId,
            RecordVersion = version,
            Metadata = new CredentialMetadata
            {
                RecordId = recordId,
                RecordVersion = version,
                Name = name,
                Created = stamp,
                Modified = stamp,
                PasswordChanged = stamp,
            },
            Sealed = new SealedRecordDto
            {
                KeyId = new string('b', 64),
                WrappedKey = Convert.ToBase64String(new byte[256]),
                Nonce = Convert.ToBase64String(new byte[12]),
                Tag = Convert.ToBase64String(new byte[16]),
                Ciphertext = Convert.ToBase64String(Encoding.UTF8.GetBytes((sealSeed ?? name).PadRight(32, 'x'))),
                PinKdf = RecordPin.KdfVaultPbkdf2V1,
            },
        };
        CredentialSigner.Sign(file, sign);
        return file;
    }
}
