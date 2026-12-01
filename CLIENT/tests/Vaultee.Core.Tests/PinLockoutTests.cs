using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class PinLockoutTests
{
    private sealed class XorTestProtector : IDataProtector
    {
        public byte[] Protect(byte[] plaintext)
        {
            byte[] copy = plaintext.ToArray();
            for (int i = 0; i < copy.Length; i++) copy[i] ^= 0x5A;
            return copy;
        }

        public byte[] Unprotect(byte[] protectedBlob)
        {
            byte[] copy = protectedBlob.ToArray();
            for (int i = 0; i < copy.Length; i++) copy[i] ^= 0x5A;
            return copy;
        }
    }

    public static void Register()
    {
        TestRunner.Add("pin-lockout/escalating-lockout-and-persistence", EscalatingLockoutAndPersistence);
        TestRunner.Add("pin-lockout/isolated-per-record-and-per-vault", IsolatedPerRecordAndVault);
        TestRunner.Add("pin-lockout/corrupt-file-fails-closed", CorruptFileFailsClosed);
        TestRunner.Add("pin-lockout/clock-rollback-fails-closed", ClockRollbackFailsClosed);
    }

    private static void EscalatingLockoutAndPersistence()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-pin-lockout-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "pin-lockout.dat");
            var protector = new XorTestProtector();
            DateTimeOffset now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
            var store = new PinLockoutStore(path, protector, () => now);

            for (int i = 1; i <= 4; i++)
            {
                store.RequireNotLocked("vault-1", "rec-1");
                store.RecordFailure("vault-1", "rec-1");
                Assert.Equal(i, store.GetFailedAttempts("vault-1", "rec-1"));
                Assert.Null(store.GetLockedUntilUtc("vault-1", "rec-1"));
            }

            // Fresh instance simulates app restart; failure count must persist.
            var restarted = new PinLockoutStore(path, protector, () => now);
            Assert.Equal(4, restarted.GetFailedAttempts("vault-1", "rec-1"));

            // 5th failure locks for 1 minute.
            var ex5 = Assert.Throws<VaultPinLockoutException>(() => restarted.RecordFailure("vault-1", "rec-1"));
            Assert.Equal(5, ex5.FailedAttempts);
            Assert.Equal(TimeSpan.FromMinutes(1), ex5.RemainingLockout);

            // Immediate check fails closed without advancing counter.
            var active = Assert.Throws<VaultPinLockoutException>(() => restarted.RequireNotLocked("vault-1", "rec-1"));
            Assert.Equal(5, active.FailedAttempts);
            Assert.Equal(5, restarted.GetFailedAttempts("vault-1", "rec-1"));

            // Escalation schedule after expiry: 6 -> 5m, 7 -> 15m, 8 -> 1h, 9 -> 24h, 10 -> 24h.
            TimeSpan[] expected =
            {
                TimeSpan.FromMinutes(5),
                TimeSpan.FromMinutes(15),
                TimeSpan.FromHours(1),
                TimeSpan.FromHours(24),
                TimeSpan.FromHours(24)
            };
            TimeSpan previousWait = TimeSpan.FromMinutes(1);
            for (int idx = 0; idx < expected.Length; idx++)
            {
                now = now + previousWait + TimeSpan.FromSeconds(1);
                restarted.RequireNotLocked("vault-1", "rec-1");
                var ex = Assert.Throws<VaultPinLockoutException>(() => restarted.RecordFailure("vault-1", "rec-1"));
                Assert.Equal(6 + idx, ex.FailedAttempts);
                Assert.Equal(expected[idx], ex.RemainingLockout);
                previousWait = expected[idx];
            }

            // Success after lockout expires clears the persisted counter.
            now = now + TimeSpan.FromHours(24) + TimeSpan.FromSeconds(1);
            restarted.RequireNotLocked("vault-1", "rec-1");
            restarted.RecordSuccess("vault-1", "rec-1");
            Assert.Equal(0, restarted.GetFailedAttempts("vault-1", "rec-1"));
            Assert.Null(restarted.GetLockedUntilUtc("vault-1", "rec-1"));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    private static void IsolatedPerRecordAndVault()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-pin-lockout-iso-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "pin-lockout.dat");
            var protector = new XorTestProtector();
            DateTimeOffset now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
            var store = new PinLockoutStore(path, protector, () => now);

            for (int i = 0; i < 4; i++)
                store.RecordFailure("vault-A", "record-secret-id");
            Assert.Throws<VaultPinLockoutException>(() => store.RecordFailure("vault-A", "record-secret-id"));

            // Different record in same vault and same record in different vault remain unaffected.
            store.RequireNotLocked("vault-A", "other-record");
            store.RequireNotLocked("vault-B", "record-secret-id");

            // Protected file must not contain plaintext record or vault identifiers.
            byte[] raw = File.ReadAllBytes(path);
            string plainJson = Encoding.UTF8.GetString(protector.Unprotect(raw));
            Assert.False(plainJson.Contains("record-secret-id", StringComparison.Ordinal), "Raw record ID leaked into lockout state.");
            Assert.False(plainJson.Contains("vault-A", StringComparison.Ordinal), "Raw vault ID leaked into lockout state.");
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    private static void CorruptFileFailsClosed()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-pin-lockout-bad-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "pin-lockout.dat");
            var protector = new XorTestProtector();
            File.WriteAllBytes(path, protector.Protect(Encoding.UTF8.GetBytes("{not-json")));

            var store = new PinLockoutStore(path, protector);
            Assert.Throws<JsonException>(() => store.RequireNotLocked("vault-1", "rec-1"));
            Assert.Throws<JsonException>(() => store.RecordFailure("vault-1", "rec-1"));

            File.WriteAllBytes(path, Array.Empty<byte>());
            Assert.Throws<InvalidDataException>(() => store.RequireNotLocked("vault-1", "rec-1"));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    private static void ClockRollbackFailsClosed()
    {
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-pin-lockout-clk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "pin-lockout.dat");
            var protector = new XorTestProtector();
            DateTimeOffset now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
            var store = new PinLockoutStore(path, protector, () => now);

            for (int i = 0; i < 4; i++)
                store.RecordFailure("vault-1", "rec-1");
            Assert.Throws<VaultPinLockoutException>(() => store.RecordFailure("vault-1", "rec-1"));

            // Roll system clock backwards by 10 minutes: must stay locked.
            now = now.AddMinutes(-10);
            Assert.Throws<VaultPinLockoutException>(() => store.RequireNotLocked("vault-1", "rec-1"));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }
}
