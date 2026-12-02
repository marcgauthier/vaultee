// Record-PIN coverage: PIN validation, the card-key/PIN mixing
// KDF, PIN-bound seal/open round-trips (including the legacy
// card-only path and the wrong-PIN/tamper exception split), the
// memory-only PIN cache, and the persisted TTL setting.
using System.Security.Cryptography;
using System.Text;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

public static class PinTests
{
    public static void Register()
    {
        TestRunner.Add("pin/validate", Validate);
        TestRunner.Add("pin/derive-deterministic-and-sensitive", DeriveDeterministicAndSensitive);
        TestRunner.Add("pin/kdf-id-on-seal", KdfIdOnSeal);
        TestRunner.Add("pin/kdf-vectors", KdfVectors);
        TestRunner.Add("pin/unknown-kdf-rejected", UnknownKdfRejected);
        TestRunner.Add("pin/legacy-hkdf-seal-opens", LegacyHkdfSealOpens);
        TestRunner.Add("pin/vault-kdf-vector", VaultKdfVector);
        TestRunner.Add("pin/vault-seal-roundtrip", VaultSealRoundTrip);
        TestRunner.Add("pin/vault-master-required", VaultMasterRequired);
        TestRunner.Add("pin/vault-rotation-fallback", VaultRotationFallback);
        TestRunner.Add("pin/seal-open-roundtrip", SealOpenRoundTrip);
        TestRunner.Add("mfa/sealed-record-roundtrip", MfaRoundTrip);
        TestRunner.Add("mfa/malformed-fields-rejected", BadMfaFields);
        TestRunner.Add("pin/wrong-pin-throws", WrongPinThrows);
        TestRunner.Add("pin/tries-every-cached-pin", TriesEveryCachedPin);
        TestRunner.Add("pin/bound-empty-cache-throws-pin-error", PinBoundEmptyCacheThrowsPinError);
        TestRunner.Add("pin/legacy-opens-card-only", LegacyOpensCardOnly);
        TestRunner.Add("pin/legacy-tamper-stays-auth-error", LegacyTamperStaysAuthError);
        TestRunner.Add("pin/tamper-with-pin-stays-pin-error", TamperWithPinStaysPinError);
        TestRunner.Add("pin/malformed-pin-seal-throws", MalformedPinSealThrows);
        TestRunner.Add("pin/cache-roundtrip", CacheRoundTrip);
        TestRunner.Add("pin/cache-timer-erases-without-lookup", CacheTimerErases);
        TestRunner.Add("pin/cache-protection-failures-and-duration-change", CacheProtectionFailures);
        TestRunner.Add("pin/cache-expiry", CacheExpiry);
        TestRunner.Add("pin/cache-disabled-when-zero", CacheDisabledWhenZero);
        TestRunner.Add("pin/cache-cap-evicts-oldest", CacheCapEvictsOldest);
        TestRunner.Add("pin/cache-dedupe-keeps-earlier-expiry", CacheDedupeKeepsEarlierExpiry);
        TestRunner.Add("pin/cache-clear-and-mru-order", CacheClearAndMruOrder);
        TestRunner.Add("pin/cache-rejects-malformed", CacheRejectsMalformed);
        TestRunner.Add("pin/settings-default-and-clamp", SettingsDefaultAndClamp);
        TestRunner.Add("pin/settings-persist-roundtrip", SettingsPersistRoundTrip);
    }

    private static SecretBuffer Pin(string digits)
    {
        return SecretBuffer.FromText(digits);
    }

    private static byte[] PinBytes(string digits)
    {
        return Encoding.ASCII.GetBytes(digits);
    }

    private static (SecretInput Input, string VaultId) NewInput(string pin, string name = "bank")
    {
        string vaultId = Pwv2Snapshots.RandomId();
        SecretInput input = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, name, "s3cr3t-" + name, "note");
        input.PinUtf8 = Pin(pin);
        return (input, vaultId);
    }

    private static RecordOpenContext OpenContext(string vaultId, SecretInput input)
    {
        return new RecordOpenContext
        {
            UserId = Pwv2Snapshots.UserId,
            VaultId = vaultId,
            ExpectedMetadata = new RecordMetadata
            {
                RecordId = input.RecordId,
                RecordVersion = input.RecordVersion,
                Name = input.Name,
                Url = input.Url,
                Username = input.Username,
                Created = input.Created,
                PasswordChanged = input.PasswordChanged,
                Modified = input.Modified,
            },
        };
    }

    private static void Validate()
    {
        RecordPin.ValidatePin(PinBytes("123456"));
        RecordPin.ValidatePin(PinBytes("000000"));
        foreach (string bad in new[] { "", "12345", "1234567", "12345a", "abcdef", "12345 " })
        {
            Assert.Throws<VaultFormatException>(() => RecordPin.ValidatePin(PinBytes(bad)), "Accepted PIN: " + bad);
        }
    }

    private static void DeriveDeterministicAndSensitive()
    {
        using var cardA = new SecretBuffer(32);
        RandomNumberGenerator.Fill(cardA.Span);
        using var cardB = new SecretBuffer(32);
        RandomNumberGenerator.Fill(cardB.Span);
        using SecretBuffer pin1 = Pin("111111");
        using SecretBuffer pin2 = Pin("222222");
        using SecretBuffer k1 = RecordPin.DeriveDataKey(cardA, pin1.Span, RecordPin.KdfPbkdf2Sha256V1);
        using SecretBuffer k2 = RecordPin.DeriveDataKey(cardA, pin1.Span, RecordPin.KdfPbkdf2Sha256V1);
        using SecretBuffer k3 = RecordPin.DeriveDataKey(cardA, pin2.Span, RecordPin.KdfPbkdf2Sha256V1);
        using SecretBuffer k4 = RecordPin.DeriveDataKey(cardB, pin1.Span, RecordPin.KdfPbkdf2Sha256V1);
        Assert.Equal(32, k1.Length);
        Assert.True(k1.Span.SequenceEqual(k2.Span), "KDF not deterministic.");
        Assert.False(k1.Span.SequenceEqual(k3.Span), "KDF ignores the PIN.");
        Assert.False(k1.Span.SequenceEqual(k4.Span), "KDF ignores the card key.");
    }

    private static void KdfIdOnSeal()
    {
        using var wrap = new SpyWrapKey();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                Assert.Equal(RecordPin.KdfPbkdf2Sha256V1, sealed_.Sealed.PinKdf);
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
        // Card-only seals carry no KDF id.
        SecretInput plain = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, "plain", "secret", "");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                plain, Pwv2Snapshots.UserId, Pwv2Snapshots.RandomId(), wrap.Public, wrap.KeyId);
            try
            {
                Assert.Equal("", sealed_.Sealed.PinKdf);
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            plain.Clear();
        }
    }

    private static void KdfVectors()
    {
        // Independent vectors (Python hashlib): card key 00..1f, PIN 482916.
        byte[] card = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            card[i] = (byte)i;
        }
        using var cardKey = SecretBuffer.Copy(card);
        using SecretBuffer pin = Pin("482916");
        using SecretBuffer hkdf = RecordPin.DeriveDataKey(cardKey, pin.Span, null);
        Assert.Equal(
            "d6c8cf852bdff967202af460945db4451515565227f773ed348172f3408289b2",
            Convert.ToHexString(hkdf.Span).ToLowerInvariant());
        using SecretBuffer pbkdf2 = RecordPin.DeriveDataKey(cardKey, pin.Span, RecordPin.KdfPbkdf2Sha256V1);
        Assert.Equal(
            "85bccc708282268d36db7d7b0776eb5697f57b1a2297fb796b5e97bb03bb9e5a",
            Convert.ToHexString(pbkdf2.Span).ToLowerInvariant());
    }

    private static void UnknownKdfRejected()
    {
        using var cardKey = new SecretBuffer(32);
        RandomNumberGenerator.Fill(cardKey.Span);
        using SecretBuffer pin = Pin("482916");
        Assert.Throws<VaultFormatException>(() =>
            RecordPin.DeriveDataKey(cardKey, pin.Span, "argon2id"));
        // A tampered id on an otherwise valid seal fails closed as a
        // format error, never as a wrong PIN or a successful open.
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                sealed_.Sealed.PinKdf = "argon2id";
                Assert.Throws<VaultFormatException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin }));
                Assert.Throws<VaultFormatException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer>()));
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void LegacyHkdfSealOpens()
    {
        // A seal made the old way (HKDF data key, no KDF id) must
        // still open: assemble one explicitly and open by PIN.
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            using var cardKey = new SecretBuffer(32);
            RandomNumberGenerator.Fill(cardKey.Span);
            using SecretBuffer pin = Pin("482916");
            using SecretBuffer dataKey = RecordPin.DeriveDataKey(cardKey, pin.Span, null);
            using SecretBuffer plaintext = RecordCrypto.SerializeRecord(input, vaultId);
            using SecretBuffer compressed = SecretGzip.Compress(plaintext);
            byte[] nonce = RandomNumberGenerator.GetBytes(Pwv2Constants.NonceSize);
            byte[] aad = VaultSignatures.RecordAad(
                Pwv2Snapshots.UserId, Convert.FromHexString(vaultId),
                input.RecordId, input.RecordVersion,
                Pwv2Constants.EncryptionAlg, Pwv2Constants.Compression,
                Pwv2Constants.WrapAlg, wrap.KeyId);
            byte[] ciphertext = new byte[compressed.Length];
            byte[] tag = new byte[Pwv2Constants.TagSize];
            using (var gcm = new AesGcm(dataKey.Span, Pwv2Constants.TagSize))
            {
                gcm.Encrypt(nonce, compressed.Span, ciphertext, tag, aad);
            }
            var sealed_ = new RecordComponent
            {
                RecordId = input.RecordId,
                RecordVersion = input.RecordVersion,
                Sealed = new SealedComponent
                {
                    KeyId = wrap.KeyId,
                    WrappedKey = wrap.Public.Encrypt(cardKey.Span, RSAEncryptionPadding.OaepSHA256),
                    Nonce = nonce,
                    Tag = tag,
                    Ciphertext = ciphertext,
                    PinKdf = "",
                },
            };
            try
            {
                using SecretRecord opened = RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin });
                Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Legacy seal did not open.");
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static SecretBuffer TestMaster()
    {
        byte[] master = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            master[i] = (byte)(0x10 + i);
        }
        return SecretBuffer.Copy(master);
    }

    private static void VaultKdfVector()
    {
        // Independent vector (Python hashlib): card 00..1f, master
        // 10..1f, PIN 482916, 120000 iterations.
        byte[] card = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            card[i] = (byte)i;
        }
        using var cardKey = SecretBuffer.Copy(card);
        using SecretBuffer pin = Pin("482916");
        using SecretBuffer master = TestMaster();
        using SecretBuffer derived = RecordPin.DeriveDataKey(
            cardKey, pin.Span, RecordPin.KdfVaultPbkdf2V1, master);
        Assert.Equal(
            "76881b3ac1d0a207c8427dcaabf984ee330a218583c660ab6194431bff92f01e",
            Convert.ToHexString(derived.Span).ToLowerInvariant());
    }

    private static void VaultSealRoundTrip()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        using SecretBuffer master = TestMaster();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId,
                vaultMaster: master);
            try
            {
                Assert.Equal(RecordPin.KdfVaultPbkdf2V1, sealed_.Sealed.PinKdf);
                using SecretBuffer pin = Pin("482916");
                using SecretRecord opened = RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin }, master);
                Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Vault seal did not open.");
                // A wrong master fails the tag like a wrong PIN.
                byte[] wrong = new byte[16];
                wrong[0] = 0xFF;
                using var wrongMaster = SecretBuffer.Copy(wrong);
                Assert.Throws<VaultPinException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin }, wrongMaster));
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void VaultMasterRequired()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        using SecretBuffer master = TestMaster();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId,
                vaultMaster: master);
            try
            {
                using SecretBuffer pin = Pin("482916");
                Assert.Throws<VaultMasterRequiredException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin }));
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
        // Non-vault seals never need the master.
        (SecretInput plain, string vaultId2) = NewInput("482916");
        try
        {
            RecordComponent legacy = RecordCrypto.SealRecord(
                plain, Pwv2Snapshots.UserId, vaultId2, wrap.Public, wrap.KeyId);
            try
            {
                using SecretBuffer pin = Pin("482916");
                using SecretRecord opened = RecordCrypto.OpenRecord(
                    legacy, OpenContext(vaultId2, plain), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin });
                Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Unenrolled seal did not open.");
            }
            finally
            {
                legacy.Sealed.Clear();
            }
        }
        finally
        {
            plain.Clear();
        }
    }

    private static void VaultRotationFallback()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        using SecretBuffer oldMaster = TestMaster();
        byte[] next = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            next[i] = (byte)(0xA0 + i);
        }
        using var newMaster = SecretBuffer.Copy(next);
        using SecretBuffer pin = Pin("482916");
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId,
                vaultMaster: newMaster);
            try
            {
                var context = OpenContext(vaultId, input);
                var pins = new List<SecretBuffer> { pin };
                // Mid-rotation: sealed to the new master, opened under
                // the old primary via the fallback.
                using (SecretRecord opened = RecordCrypto.OpenRecord(
                    sealed_, context, wrap.Resolver(), false, leaseScope.Lease,
                    pins, oldMaster, newMaster))
                {
                    Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Fallback did not open.");
                }
                // Primary hit needs no fallback.
                using (SecretRecord opened = RecordCrypto.OpenRecord(
                    sealed_, context, wrap.Resolver(), false, leaseScope.Lease,
                    pins, newMaster, oldMaster))
                {
                    Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Primary did not open.");
                }
                // Two wrong masters stay a PIN failure, not a fallback hit.
                byte[] third = new byte[16];
                using var thirdMaster = SecretBuffer.Copy(third);
                Assert.Throws<VaultPinException>(() => RecordCrypto.OpenRecord(
                    sealed_, context, wrap.Resolver(), false, leaseScope.Lease,
                    pins, oldMaster, thirdMaster));
                // A missing primary never consults the fallback.
                Assert.Throws<VaultMasterRequiredException>(() => RecordCrypto.OpenRecord(
                    sealed_, context, wrap.Resolver(), false, leaseScope.Lease,
                    pins, null, newMaster));
                // A wrong PIN fails under both masters alike.
                using SecretBuffer wrongPin = Pin("000000");
                var wrongPins = new List<SecretBuffer> { wrongPin };
                Assert.Throws<VaultPinException>(() => RecordCrypto.OpenRecord(
                    sealed_, context, wrap.Resolver(), false, leaseScope.Lease,
                    wrongPins, oldMaster, newMaster));
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
        // Non-vault seals ignore the fallback entirely.
        (SecretInput plain, string vaultId2) = NewInput("482916");
        try
        {
            RecordComponent legacy = RecordCrypto.SealRecord(
                plain, Pwv2Snapshots.UserId, vaultId2, wrap.Public, wrap.KeyId);
            try
            {
                using SecretBuffer pin2 = Pin("482916");
                using SecretRecord opened = RecordCrypto.OpenRecord(
                    legacy, OpenContext(vaultId2, plain), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin2 }, newMaster, oldMaster);
                Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Fallback broke a plain seal.");
            }
            finally
            {
                legacy.Sealed.Clear();
            }
        }
        finally
        {
            plain.Clear();
        }
    }

    private static void MfaRoundTrip()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        using SecretBuffer pin = Pin("482916");
        try
        {
            foreach (var (status, hasMethods) in new[]
            {
                (MfaStatus.Unknown, false), (MfaStatus.NotEnabled, false),
                (MfaStatus.Enabled, false), (MfaStatus.Enabled, true)
            })
            {
                input.Mfa.Status = status;
                if (hasMethods)
                {
                    input.Mfa.Add(MfaMethod.Sms, "ends in 1234"u8);
                    input.Mfa.Add(MfaMethod.Email, "j•••@example.com"u8);
                    input.Mfa.Add(MfaMethod.SecurityKey, []);
                }
                var component = RecordCrypto.SealRecord(input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
                try
                {
                    using var record = RecordCrypto.OpenRecord(component, OpenContext(vaultId, input), wrap.Resolver(),
                        false, leaseScope.Lease, [pin]);
                    Assert.Equal(status, record.Mfa.Status);
                    Assert.Equal(input.Mfa.Methods.Count(), record.Mfa.Methods.Count());
                    foreach (var method in input.Mfa.Methods)
                        Assert.True(input.Mfa.HintUtf8(method).SequenceEqual(record.Mfa.HintUtf8(method)), "MFA hint changed.");
                }
                finally { component.Sealed.Clear(); }
            }
        }
        finally { input.Clear(); }
    }

    private static void BadMfaFields()
    {
        foreach (string json in new[]
        {
            """{"status":"typo","methods":{}}""",
            """{"status":"enabled","status":"enabled","methods":{}}""",
            """{"status":"enabled"}""",
            """{"status":"enabled","methods":{"1":"hint"}}""",
            """{"status":"enabled","methods":{"Sms":"one","Sms":"two"}}""",
            """{"status":"notEnabled","methods":{"Email":""}}""",
            """{"status":"enabled","methods":{"Email":1234}}""",
            "{\"status\":\"enabled\",\"methods\":{\"Email\":\"" + new string('x', 81) + "\"}}"
        })
            Assert.Throws<VaultFormatException>(() => ParseMfa(json));

        static void ParseMfa(string json)
        {
            using var mfa = new AccountMfa();
            var reader = new System.Text.Json.Utf8JsonReader(Encoding.UTF8.GetBytes(json));
            reader.Read();
            RecordCrypto.ReadMfa(ref reader, mfa);
        }
    }

    private static void SealOpenRoundTrip()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                using SecretBuffer pin = Pin("482916");
                using (SecretRecord opened = RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin }))
                {
                    Assert.Equal(input.RecordId, opened.RecordId, "Record ID mismatch.");
                    Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Password mismatch.");
                    Assert.True(opened.PinUtf8.Span.SequenceEqual(pin.Span), "Winning PIN not returned.");
                }
                // The card alone must not open a PIN-bound seal.
                Assert.Throws<VaultAuthException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease));
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
        Assert.Equal(2, wrap.UnwrapCalls, "Expected one card unwrap per open (two opens).");
    }

    private static void WrongPinThrows()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                using SecretBuffer wrong = Pin("000000");
                VaultPinException ex = Assert.Throws<VaultPinException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { wrong }));
                Assert.False(ex.Cancelled, "Total miss reported as cancellation.");
                Assert.Contains(ex.Message, "PIN");
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void TriesEveryCachedPin()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("333333");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                var candidates = new List<SecretBuffer>
                {
                    Pin("111111"), Pin("222222"), Pin("333333"), Pin("444444"),
                };
                try
                {
                    using SecretRecord opened = RecordCrypto.OpenRecord(
                        sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease, candidates);
                    Assert.Equal("s3cr3t-bank", opened.PasswordString(), "Password mismatch.");
                    Assert.True(opened.PinUtf8.Span.SequenceEqual(candidates[2].Span), "Wrong winning PIN.");
                }
                finally
                {
                    foreach (SecretBuffer candidate in candidates)
                    {
                        candidate.Dispose();
                    }
                }
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
        Assert.Equal(1, wrap.UnwrapCalls, "Expected exactly one card unwrap for many PINs.");
    }

    private static void LegacyOpensCardOnly()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        string vaultId = Pwv2Snapshots.RandomId();
        SecretInput input = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, "legacy", "old-secret", "");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                using (SecretRecord opened = RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease))
                {
                    Assert.Equal("old-secret", opened.PasswordString(), "Password mismatch.");
                    Assert.Equal(0, opened.PinUtf8.Length, "Legacy open returned a PIN.");
                }
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void PinBoundEmptyCacheThrowsPinError()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                // An empty candidate list is a PIN-bound seal with zero
                // PINs to try (empty cache), not a legacy seal: it must
                // throw VaultPinException so the caller prompts, never
                // VaultAuthException.
                VaultPinException ex = Assert.Throws<VaultPinException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer>()));
                Assert.False(ex.Cancelled, "Empty cache reported as cancellation.");
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void LegacyTamperStaysAuthError()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        string vaultId = Pwv2Snapshots.RandomId();
        SecretInput input = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, "legacy", "old-secret", "");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                sealed_.Sealed.Ciphertext[0] ^= 0xFF;
                // Must stay VaultAuthException: a PIN error here would
                // send the user down the wrong recovery path.
                Assert.Throws<VaultAuthException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease));
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void TamperWithPinStaysPinError()
    {
        using var wrap = new SpyWrapKey();
        using var leaseScope = new Pwv2Snapshots.LeaseScope();
        (SecretInput input, string vaultId) = NewInput("482916");
        try
        {
            RecordComponent sealed_ = RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId);
            try
            {
                sealed_.Sealed.Ciphertext[0] ^= 0xFF;
                using SecretBuffer pin = Pin("482916");
                // Wrong PIN and tamper are indistinguishable under the
                // tag; the message must name both.
                VaultPinException ex = Assert.Throws<VaultPinException>(() => RecordCrypto.OpenRecord(
                    sealed_, OpenContext(vaultId, input), wrap.Resolver(), false, leaseScope.Lease,
                    new List<SecretBuffer> { pin }));
                Assert.Contains(ex.Message, "tampered");
            }
            finally
            {
                sealed_.Sealed.Clear();
            }
        }
        finally
        {
            input.Clear();
        }
    }

    private static void MalformedPinSealThrows()
    {
        using var wrap = new SpyWrapKey();
        string vaultId = Pwv2Snapshots.RandomId();
        SecretInput input = Pwv2Snapshots.Input(Pwv2Snapshots.RandomId(), 1, "bad", "secret", "");
        try
        {
            input.PinUtf8 = Pin("12345");
            Assert.Throws<VaultFormatException>(() => RecordCrypto.SealRecord(
                input, Pwv2Snapshots.UserId, vaultId, wrap.Public, wrap.KeyId));
        }
        finally
        {
            input.Clear();
        }
    }

    private static void CacheRoundTrip()
    {
        using var cache = OperatingSystem.IsWindows() ? new PinCache() : TestCache();
        using SecretBuffer pin = Pin("123456");
        cache.Add(pin);
        Assert.Equal(1, cache.Count);
        IReadOnlyList<SecretBuffer> snap = cache.Snapshot();
        try
        {
            Assert.Equal(1, snap.Count);
            Assert.True(snap[0].Span.SequenceEqual(pin.Span), "Cached PIN mismatch.");
        }
        finally
        {
            foreach (SecretBuffer entry in snap)
            {
                entry.Dispose();
            }
        }
        Assert.Equal(1, cache.Count, "Snapshot disposal drained the cache.");
    }

    private static void CacheExpiry()
    {
        var clock = new CacheClock();
        using var cache = TestCache(clock);
        using SecretBuffer pin = Pin("123456");
        cache.Add(pin);
        clock.Advance(TimeSpan.FromMinutes(9).Add(TimeSpan.FromSeconds(59)));
        Assert.Equal(1, cache.Count, "PIN expired early.");
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(0, cache.Count, "PIN outlived its TTL.");
        Assert.Equal(0, cache.Snapshot().Count);
    }

    private static void CacheDisabledWhenZero()
    {
        using var cache = TestCache();
        cache.TimeToLive = TimeSpan.Zero;
        using SecretBuffer pin = Pin("123456");
        cache.Add(pin);
        Assert.Equal(0, cache.Count, "TTL 0 cached a PIN.");
    }

    private static void CacheCapEvictsOldest()
    {
        using var cache = TestCache();
        for (int i = 0; i <= PinCache.MaxEntries; i++)
        {
            using SecretBuffer entry = Pin(i.ToString("D6"));
            cache.Add(entry);
        }
        Assert.Equal(PinCache.MaxEntries, cache.Count);
        IReadOnlyList<SecretBuffer> snap = cache.Snapshot();
        try
        {
            byte[] first = PinBytes("000000");
            bool evicted = true;
            foreach (SecretBuffer entry in snap)
            {
                if (entry.Span.SequenceEqual(first))
                {
                    evicted = false;
                }
            }
            Assert.True(evicted, "Oldest PIN survived past the cap.");
        }
        finally
        {
            foreach (SecretBuffer entry in snap)
            {
                entry.Dispose();
            }
        }
    }

    private static void CacheDedupeKeepsEarlierExpiry()
    {
        var clock = new CacheClock();
        using var cache = TestCache(clock);
        using SecretBuffer pin = Pin("123456");
        cache.Add(pin);
        clock.Advance(TimeSpan.FromMinutes(9));
        cache.Add(pin);
        Assert.Equal(1, cache.Count, "Duplicate PIN stored twice.");
        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(0, cache.Count, "Duplicate PIN extended the TTL.");
    }

    private static void CacheClearAndMruOrder()
    {
        using var cache = TestCache();
        using SecretBuffer first = Pin("111111");
        using SecretBuffer second = Pin("222222");
        using SecretBuffer third = Pin("333333");
        cache.Add(first);
        cache.Add(second);
        cache.Add(third);
        IReadOnlyList<SecretBuffer> snap = cache.Snapshot();
        try
        {
            Assert.Equal(3, snap.Count);
            Assert.True(snap[0].Span.SequenceEqual(third.Span), "Snapshot is not most-recent-first.");
            Assert.True(snap[2].Span.SequenceEqual(first.Span), "Snapshot order wrong.");
        }
        finally
        {
            foreach (SecretBuffer entry in snap)
            {
                entry.Dispose();
            }
        }
        cache.Clear();
        Assert.Equal(0, cache.Count);
        Assert.Equal(0, cache.Snapshot().Count);
    }

    private static void CacheRejectsMalformed()
    {
        using var cache = TestCache();
        using SecretBuffer bad = SecretBuffer.FromText("12345");
        Assert.Throws<VaultFormatException>(() => cache.Add(bad));
        Assert.Equal(0, cache.Count);
    }

    private static void CacheTimerErases()
    {
        var clock = new CacheClock();
        var owned = new List<SecretBuffer>();
        using var cache = new PinCache(clock, block => { owned.Add(block); return TestTransform(block); }, TestTransform);
        cache.TimeToLive = TimeSpan.FromSeconds(10);
        using var pin = Pin("123456");
        cache.Add(pin, "first-record");
        clock.Advance(TimeSpan.FromSeconds(4));
        cache.Add(pin, "second-record");
        Assert.False(owned[0].Span[..pin.Length].SequenceEqual(pin.Span), "The cache kept the raw PIN.");

        clock.Advance(TimeSpan.FromSeconds(6));
        Assert.True(owned[0].IsClosed, "The first deadline did not release its buffer without a lookup.");
        Assert.False(owned[1].IsClosed, "The later entry expired too soon.");
        clock.Advance(TimeSpan.FromSeconds(4));
        Assert.True(owned[1].IsClosed, "The timer did not rearm for the later entry.");
    }

    private static void CacheProtectionFailures()
    {
        var clock = new CacheClock();
        bool protect = false, unprotect = false;
        SecretBuffer? stored = null, scratch = null;
        using var cache = new PinCache(clock,
            block => { stored = block; return protect && TestTransform(block); },
            block => { scratch = block; return unprotect && TestTransform(block); });
        using var pin = Pin("123456");

        cache.Add(pin, "seal");
        Assert.True(stored!.IsClosed, "Protect failure retained a buffer.");
        Assert.Equal(0, cache.Count);
        protect = true;
        cache.Add(pin, "seal");
        Assert.Equal(0, cache.Snapshot("another-seal").Count);
        Assert.True(scratch is null, "A lookup decrypted an out-of-scope PIN.");
        Assert.Equal(0, cache.Snapshot("seal").Count);
        Assert.True(stored!.IsClosed && scratch!.IsClosed, "Unprotect failure retained a buffer.");

        unprotect = true;
        cache.Add(pin, "seal");
        cache.TimeToLive = TimeSpan.FromSeconds(1);
        Assert.True(stored!.IsClosed, "Duration change did not remove the previous entry.");
        cache.Add(pin, "seal");
        cache.TimeToLive = TimeSpan.Zero;
        Assert.True(stored!.IsClosed, "Disabling the cache retained the previous entry.");
        Assert.Equal(0, cache.Count);
    }

    private static PinCache TestCache(TimeProvider? clock = null) =>
        new(clock ?? TimeProvider.System, TestTransform, TestTransform);

    // Reversible test transform for exercising ownership and scheduling in the Core runner.
    private static bool TestTransform(SecretBuffer block)
    {
        foreach (ref byte value in block.Span)
            value ^= 0xA5;
        return true;
    }

    private sealed class CacheClock : TimeProvider
    {
        private long _now;
        private ClockTimer? _timer;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _now;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            _timer = new ClockTimer(this, callback, state);
            _timer.Change(dueTime, period);
            return _timer;
        }

        public void Advance(TimeSpan interval)
        {
            _now += interval.Ticks;
            _timer?.RunIfDue();
        }

        private sealed class ClockTimer(CacheClock clock, TimerCallback callback, object? state) : ITimer
        {
            private long? _deadline;

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                Assert.Equal(Timeout.InfiniteTimeSpan, period);
                _deadline = dueTime == Timeout.InfiniteTimeSpan ? null : clock._now + dueTime.Ticks;
                return true;
            }

            public void RunIfDue()
            {
                if (_deadline is { } deadline && deadline <= clock._now)
                {
                    _deadline = null;
                    callback(state);
                }
            }

            public void Dispose() => _deadline = null;
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }

    private static void SettingsDefaultAndClamp()
    {
        var fresh = new AppSettings();
        Assert.Equal(10, fresh.PinCacheMinutes);
        Assert.Equal(10, fresh.EffectivePinCacheMinutes());
        fresh.PinCacheMinutes = 0;
        Assert.Equal(0, fresh.EffectivePinCacheMinutes());
        fresh.PinCacheMinutes = -5;
        Assert.Equal(0, fresh.EffectivePinCacheMinutes());
        fresh.PinCacheMinutes = 500;
        Assert.Equal(120, fresh.EffectivePinCacheMinutes());
    }

    private static void SettingsPersistRoundTrip()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-pin-settings-" + Guid.NewGuid().ToString("N"));
        try
        {
            string path = Path.Combine(dir, "settings.json");
            var settings = new AppSettings { PinCacheMinutes = 25 };
            settings.Save(path);
            Assert.Equal(25, AppSettings.Load(path).PinCacheMinutes);
            string raw = File.ReadAllText(path);
            Assert.False(raw.Contains("123456", StringComparison.Ordinal), "Settings file mentions a PIN.");
            File.WriteAllText(path, "{}");
            Assert.Equal(10, AppSettings.Load(path).PinCacheMinutes, "Legacy settings lost the PIN default.");
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
