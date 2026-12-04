using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Vaultee.E2E.Tests.Harness;

// Stable named streams avoid changing fixtures when registration/filter order changes.
internal static class ScenarioData
{
    public static readonly int Seed = ReadSeed();

    private static int ReadSeed()
    {
        string? configured = Environment.GetEnvironmentVariable("VAULTEE_E2E_SEED");
        if (configured is null) return RandomNumberGenerator.GetInt32(int.MaxValue);
        if (int.TryParse(configured, NumberStyles.Integer, CultureInfo.InvariantCulture, out int seed)) return seed;
        throw new InvalidOperationException("VAULTEE_E2E_SEED must be a signed 32-bit integer.");
    }

    private static byte[] Bytes(string name) => SHA256.HashData(
        Encoding.UTF8.GetBytes(Seed.ToString(CultureInfo.InvariantCulture) + "/" + name));

    public static string Token(string name) => Convert.ToHexString(Bytes(name))[..16].ToLowerInvariant();

    // Allocate disjoint ranges to prevent a wrong/old PIN accidentally matching.
    public static string Pin(string name)
    {
        string[] names = ["VaultPin", "WrongPin", "RecordPinA", "RecordPinB", "RecordPinC", "RecordPinNew", "CsvBatchPin", "LockoutPin"];
        int index = Array.IndexOf(names, name);
        if (index < 0) throw new ArgumentException("Unknown PIN role.", nameof(name));
        uint value = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(Bytes(name));
        return (100000 + index * 100000 + value % 100000).ToString("D6", CultureInfo.InvariantCulture);
    }
}
