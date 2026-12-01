// QR encoder for vault recovery phrases: fixed Version 7, EC level M,
// byte mode. A fixed version keeps the implementation small, fully
// specified, and testable bit-for-bit against an independent oracle:
// 45x45 modules, 124 data codewords (122 payload bytes), 4
// Reed-Solomon blocks of 18 EC codewords each, zero remainder bits.
// Twelve BIP39 words encode to at most 107 bytes, always fitting.
namespace Vaultee.Core.Crypto;

public static class VaultQr
{
    public const int Version = 7;
    public const int Size = 45;
    public const int MaxPayloadBytes = 122;
    private const int DataCodewords = 124;
    private const int Blocks = 4;
    private const int DataPerBlock = 31;
    private const int EcPerBlock = 18;

    // Alignment pattern centers for version 7.
    private static readonly int[] AlignCenters = [6, 22, 38];

    // Fixed version-7 version-information bits, computed once.
    private static readonly int VersionBits = VersionInfoBits(Version);

    public static bool[,] Encode(ReadOnlySpan<byte> data)
    {
        int bestMask = 0;
        int bestScore = int.MaxValue;
        bool[,]? best = null;
        for (int mask = 0; mask < 8; mask++)
        {
            bool[,] modules = Encode(data, mask);
            int score = Penalty(modules);
            if (score < bestScore)
            {
                bestScore = score;
                bestMask = mask;
                best = modules;
            }
        }
        return best!;
    }

    public static int AutoMask(ReadOnlySpan<byte> data)
    {
        int bestMask = 0;
        int bestScore = int.MaxValue;
        for (int mask = 0; mask < 8; mask++)
        {
            int score = Penalty(Encode(data, mask));
            if (score < bestScore)
            {
                bestScore = score;
                bestMask = mask;
            }
        }
        return bestMask;
    }

    public static bool[,] Encode(ReadOnlySpan<byte> data, int mask)
    {
        if (mask < 0 || mask > 7)
        {
            throw new ArgumentOutOfRangeException(nameof(mask));
        }
        if (data.Length > MaxPayloadBytes)
        {
            throw new ArgumentException($"Payload exceeds {MaxPayloadBytes} bytes.", nameof(data));
        }
        byte[] codewords = AddErrorCorrection(DataCodewordsBytes(data));
        var modules = new bool[Size, Size];
        var func = new bool[Size, Size];
        DrawFunctionPatterns(modules, func);
        DrawCodewords(modules, func, codewords, mask);
        // Format info must be drawn last: it overwrites the two
        // neighbors of the timing gap that data placement skips, and
        // the dark module.
        DrawFormatBits(modules, func, mask);
        DrawVersionBits(modules, func);
        modules[Size - 8, 8] = true;
        return modules;
    }

    private static byte[] DataCodewordsBytes(ReadOnlySpan<byte> data)
    {
        var bits = new List<bool>(DataCodewords * 8);
        void AppendBits(int value, int count)
        {
            for (int i = count - 1; i >= 0; i--)
            {
                bits.Add(((value >> i) & 1) == 1);
            }
        }
        AppendBits(0b0100, 4); // byte mode
        AppendBits(data.Length, 8); // versions 1-9 use 8 count bits
        foreach (byte b in data)
        {
            AppendBits(b, 8);
        }
        int capacity = DataCodewords * 8;
        int terminator = Math.Min(4, capacity - bits.Count);
        for (int i = 0; i < terminator; i++)
        {
            bits.Add(false);
        }
        while (bits.Count % 8 != 0)
        {
            bits.Add(false);
        }
        byte[] codewords = new byte[DataCodewords];
        for (int i = 0; i < bits.Count; i += 8)
        {
            int codeword = 0;
            for (int j = 0; j < 8; j++)
            {
                codeword = (codeword << 1) | (bits[i + j] ? 1 : 0);
            }
            codewords[i / 8] = (byte)codeword;
        }
        byte pad = 0xEC;
        for (int i = bits.Count / 8; i < codewords.Length; i++)
        {
            codewords[i] = pad;
            pad = pad == 0xEC ? (byte)0x11 : (byte)0xEC;
        }
        return codewords;
    }

    // --- Reed-Solomon over GF(256), generator 0x11D ---

    private static readonly byte[] ExpTable = BuildExpTable();
    private static readonly byte[] LogTable = BuildLogTable();

    private static byte[] BuildExpTable()
    {
        var table = new byte[512];
        int value = 1;
        for (int i = 0; i < 512; i++)
        {
            table[i] = (byte)value;
            value <<= 1;
            if (value >= 256)
            {
                value ^= 0x11D;
            }
        }
        return table;
    }

    private static byte[] BuildLogTable()
    {
        var table = new byte[256];
        for (int i = 0; i < 255; i++)
        {
            table[ExpTable[i]] = (byte)i;
        }
        return table;
    }

    private static byte FieldMultiply(byte x, byte y)
    {
        if (x == 0 || y == 0)
        {
            return 0;
        }
        return ExpTable[LogTable[x] + LogTable[y]];
    }

    private static readonly byte[] RsDivisor = BuildRsDivisor();

    private static byte[] BuildRsDivisor()
    {
        // Generator prod(x + a^i), non-leading coefficients in
        // descending degree order to match the remainder shift loop.
        byte[] divisor = new byte[EcPerBlock + 1];
        divisor[EcPerBlock] = 1;
        int degree = 0;
        for (int i = 0; i < EcPerBlock; i++)
        {
            byte[] next = new byte[EcPerBlock + 1];
            for (int s = EcPerBlock - 1 - degree; s <= EcPerBlock; s++)
            {
                byte shifted = s + 1 <= EcPerBlock ? divisor[s + 1] : (byte)0;
                next[s] = (byte)(shifted ^ FieldMultiply(divisor[s], ExpTable[i]));
            }
            degree++;
            divisor = next;
        }
        byte[] result = new byte[EcPerBlock];
        Array.Copy(divisor, 1, result, 0, EcPerBlock);
        return result;
    }

    private static byte[] RsRemainder(ReadOnlySpan<byte> data)
    {
        byte[] result = new byte[EcPerBlock];
        foreach (byte b in data)
        {
            byte factor = (byte)(b ^ result[0]);
            Array.Copy(result, 1, result, 0, result.Length - 1);
            result[^1] = 0;
            for (int i = 0; i < result.Length; i++)
            {
                result[i] ^= FieldMultiply(RsDivisor[i], factor);
            }
        }
        return result;
    }

    private static byte[] AddErrorCorrection(byte[] data)
    {
        // All four blocks share one length, so interleaving is a
        // plain round-robin over data codewords, then EC codewords.
        var blocks = new byte[Blocks][];
        var ecs = new byte[Blocks][];
        for (int b = 0; b < Blocks; b++)
        {
            blocks[b] = new byte[DataPerBlock];
            Array.Copy(data, b * DataPerBlock, blocks[b], 0, DataPerBlock);
            ecs[b] = RsRemainder(blocks[b]);
        }
        var all = new byte[Blocks * (DataPerBlock + EcPerBlock)];
        int pos = 0;
        for (int i = 0; i < DataPerBlock; i++)
        {
            for (int b = 0; b < Blocks; b++)
            {
                all[pos++] = blocks[b][i];
            }
        }
        for (int i = 0; i < EcPerBlock; i++)
        {
            for (int b = 0; b < Blocks; b++)
            {
                all[pos++] = ecs[b][i];
            }
        }
        return all;
    }

    // --- Matrix ---

    private static void DrawFunctionPatterns(bool[,] modules, bool[,] func)
    {
        DrawFinder(modules, func, 0, 0);
        DrawFinder(modules, func, Size - 7, 0);
        DrawFinder(modules, func, 0, Size - 7);
        for (int i = 8; i < Size - 8; i++)
        {
            bool dark = i % 2 == 0;
            modules[6, i] = dark;
            func[6, i] = true;
            modules[i, 6] = dark;
            func[i, 6] = true;
        }
        foreach (int cy in AlignCenters)
        {
            foreach (int cx in AlignCenters)
            {
                if ((cx == 6 && cy == 6) || (cx == 6 && cy == 38) || (cx == 38 && cy == 6))
                {
                    continue; // finder overlap
                }
                for (int dy = -2; dy <= 2; dy++)
                {
                    for (int dx = -2; dx <= 2; dx++)
                    {
                        bool dark = Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1;
                        modules[cy + dy, cx + dx] = dark;
                        func[cy + dy, cx + dx] = true;
                    }
                }
            }
        }
        // Reserve format, version, and dark-module cells so data
        // placement skips them; the values are drawn afterwards.
        for (int i = 0; i <= 5; i++)
        {
            func[8, i] = true;
            func[i, 8] = true;
        }
        func[8, 7] = true;
        func[7, 8] = true;
        func[8, 8] = true;
        for (int i = 0; i < 8; i++)
        {
            func[8, Size - 1 - i] = true;
        }
        for (int i = 8; i < 15; i++)
        {
            func[Size - 15 + i, 8] = true;
        }
        for (int i = 0; i < 18; i++)
        {
            int a = Size - 11 + i % 3;
            int b = i / 3;
            func[a, b] = true;
            func[b, a] = true;
        }
        func[Size - 8, 8] = true;
    }

    private static void DrawFinder(bool[,] modules, bool[,] func, int x, int y)
    {
        for (int dy = -1; dy <= 7; dy++)
        {
            for (int dx = -1; dx <= 7; dx++)
            {
                int xx = x + dx;
                int yy = y + dy;
                if (xx < 0 || xx >= Size || yy < 0 || yy >= Size)
                {
                    continue;
                }
                int dist = Math.Max(Math.Abs(dx - 3), Math.Abs(dy - 3));
                bool dark = dist != 2 && dist != 4;
                modules[yy, xx] = dark;
                func[yy, xx] = true;
            }
        }
    }

    private static void DrawCodewords(bool[,] modules, bool[,] func, byte[] data, int mask)
    {
        int bit = 0;
        int total = data.Length * 8;
        for (int right = Size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
            {
                right = 5;
            }
            for (int vert = 0; vert < Size; vert++)
            {
                for (int j = 0; j < 2; j++)
                {
                    int x = right - j;
                    bool upward = ((right + 1) & 2) == 0;
                    int y = upward ? Size - 1 - vert : vert;
                    if (func[y, x] || bit >= total)
                    {
                        continue;
                    }
                    bool dark = ((data[bit >> 3] >> (7 - (bit & 7))) & 1) == 1;
                    if (ApplyMask(mask, x, y))
                    {
                        dark = !dark;
                    }
                    modules[y, x] = dark;
                    bit++;
                }
            }
        }
        if (bit != total)
        {
            throw new InvalidOperationException("QR data placement shortfall.");
        }
    }

    private static bool ApplyMask(int mask, int x, int y)
    {
        return mask switch
        {
            0 => (x + y) % 2 == 0,
            1 => y % 2 == 0,
            2 => x % 3 == 0,
            3 => (x + y) % 3 == 0,
            4 => (y / 2 + x / 3) % 2 == 0,
            5 => (x * y) % 2 + (x * y) % 3 == 0,
            6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
            7 => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
            _ => throw new ArgumentOutOfRangeException(nameof(mask)),
        };
    }

    private static void DrawFormatBits(bool[,] modules, bool[,] func, int mask)
    {
        // EC level M = 0b00; 5 data bits + 10 BCH bits, XOR 0x5412.
        int rem = mask;
        for (int i = 0; i < 10; i++)
        {
            rem = (rem << 1) ^ (((rem >> 9) & 1) == 1 ? 0x537 : 0);
        }
        int bits = ((mask << 10) | rem) ^ 0x5412;
        bool Bit(int i) => ((bits >> i) & 1) == 1;
        for (int i = 0; i <= 5; i++)
        {
            modules[i, 8] = Bit(i);
            func[i, 8] = true;
        }
        modules[7, 8] = Bit(6);
        func[7, 8] = true;
        modules[8, 8] = Bit(7);
        func[8, 8] = true;
        modules[8, 7] = Bit(8);
        func[8, 7] = true;
        for (int i = 9; i < 15; i++)
        {
            modules[8, 14 - i] = Bit(i);
            func[8, 14 - i] = true;
        }
        for (int i = 0; i < 8; i++)
        {
            modules[8, Size - 1 - i] = Bit(i);
            func[8, Size - 1 - i] = true;
        }
        for (int i = 8; i < 15; i++)
        {
            modules[Size - 15 + i, 8] = Bit(i);
            func[Size - 15 + i, 8] = true;
        }
    }

    private static int VersionInfoBits(int version)
    {
        int rem = version;
        for (int i = 0; i < 12; i++)
        {
            rem = (rem << 1) ^ (((rem >> 11) & 1) == 1 ? 0x1F25 : 0);
        }
        return (version << 12) | rem;
    }

    private static void DrawVersionBits(bool[,] modules, bool[,] func)
    {
        for (int i = 0; i < 18; i++)
        {
            bool dark = ((VersionBits >> i) & 1) == 1;
            int a = Size - 11 + i % 3;
            int b = i / 3;
            modules[b, a] = dark;
            func[b, a] = true;
            modules[a, b] = dark;
            func[a, b] = true;
        }
    }

    // --- Mask penalty (spec rules N1-N4) ---

    internal static int Penalty(bool[,] modules)
    {
        return PenaltyRuns(modules) + PenaltyBlocks(modules) + PenaltyFinder(modules) + PenaltyBalance(modules);
    }

    // N1: runs of five or more in rows and columns.
    private static int PenaltyRuns(bool[,] modules)
    {
        int size = modules.GetLength(0);
        int score = 0;
        for (int y = 0; y < size; y++)
        {
            int run = 1;
            for (int x = 1; x < size; x++)
            {
                if (modules[y, x] == modules[y, x - 1])
                {
                    run++;
                }
                else
                {
                    if (run >= 5)
                    {
                        score += 3 + (run - 5);
                    }
                    run = 1;
                }
            }
            if (run >= 5)
            {
                score += 3 + (run - 5);
            }
        }
        for (int x = 0; x < size; x++)
        {
            int run = 1;
            for (int y = 1; y < size; y++)
            {
                if (modules[y, x] == modules[y - 1, x])
                {
                    run++;
                }
                else
                {
                    if (run >= 5)
                    {
                        score += 3 + (run - 5);
                    }
                    run = 1;
                }
            }
            if (run >= 5)
            {
                score += 3 + (run - 5);
            }
        }
        return score;
    }

    // N2: 2x2 blocks of one color.
    private static int PenaltyBlocks(bool[,] modules)
    {
        int size = modules.GetLength(0);
        int score = 0;
        for (int y = 0; y < size - 1; y++)
        {
            for (int x = 0; x < size - 1; x++)
            {
                bool cellDark = modules[y, x];
                if (cellDark == modules[y, x + 1] && cellDark == modules[y + 1, x] && cellDark == modules[y + 1, x + 1])
                {
                    score += 3;
                }
            }
        }
        return score;
    }

    // N3: dark finder runs with four light modules before or
    // after (10111010000 or 00001011101).
    private static int PenaltyFinder(bool[,] modules)
    {
        int size = modules.GetLength(0);
        int score = 0;
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x + 10 < size; x++)
            {
                if (FinderPatternAt(modules, y, x, 0, 1))
                {
                    score += 40;
                }
            }
        }
        for (int x = 0; x < size; x++)
        {
            for (int y = 0; y + 10 < size; y++)
            {
                if (FinderPatternAt(modules, y, x, 1, 0))
                {
                    score += 40;
                }
            }
        }
        return score;
    }

    // N4: dark proportion away from half, per five percent.
    private static int PenaltyBalance(bool[,] modules)
    {
        int size = modules.GetLength(0);
        int dark = 0;
        foreach (bool module in modules)
        {
            if (module)
            {
                dark++;
            }
        }
        int total = size * size;
        int steps = (Math.Abs(dark * 20 - total * 10) + total - 1) / total - 1;
        return steps * 10;
    }

    private static readonly bool[] FinderPattern = [true, false, true, true, true, false, true];

    private static bool FinderPatternAt(bool[,] modules, int y, int x, int dy, int dx)
    {
        bool trailer = true;
        for (int i = 0; i < 7; i++)
        {
            trailer &= modules[y + dy * i, x + dx * i] == FinderPattern[i];
        }
        for (int i = 7; i < 11; i++)
        {
            trailer &= !modules[y + dy * i, x + dx * i];
        }
        if (trailer)
        {
            return true;
        }
        bool leader = true;
        for (int i = 0; i < 4; i++)
        {
            leader &= !modules[y + dy * i, x + dx * i];
        }
        for (int i = 4; i < 11; i++)
        {
            leader &= modules[y + dy * i, x + dx * i] == FinderPattern[i - 4];
        }
        return leader;
    }
}
