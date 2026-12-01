// Strict JSON decoding for PWV2: rejects invalid UTF-8, duplicate or
// unknown properties, null required values, trailing data and excessive
// depth in a single pass. Numbers keep their raw text so callers can
// enforce plain-uint64 form (no floats, exponents or signs).
using System.Text;
using System.Text.Json;

namespace Vaultee.Core.Crypto;

public enum StrictKind
{
    Object,
    Array,
    String,
    Number,
    True,
    False,
    Null,
}

public sealed class StrictValue
{
    public StrictKind Kind
    {
        get;
    }
    public List<KeyValuePair<string, StrictValue>>? Object
    {
        get;
    }
    public List<StrictValue>? Array
    {
        get;
    }
    public string? Text
    {
        get;
    }

    private StrictValue(StrictKind kind, List<KeyValuePair<string, StrictValue>>? obj, List<StrictValue>? arr, string? text)
    {
        Kind = kind;
        Object = obj;
        Array = arr;
        Text = text;
    }

    public static StrictValue MakeObject(List<KeyValuePair<string, StrictValue>> members)
    {
        return new StrictValue(StrictKind.Object, members, null, null);
    }

    public static StrictValue MakeArray(List<StrictValue> items)
    {
        return new StrictValue(StrictKind.Array, null, items, null);
    }

    public static StrictValue MakeScalar(StrictKind kind, string? text)
    {
        return new StrictValue(kind, null, null, text);
    }

    // Member lookup; duplicate names were already rejected at parse time.
    public bool TryGet(string name, out StrictValue value)
    {
        foreach (var kv in Object ?? Enumerable.Empty<KeyValuePair<string, StrictValue>>())
        {
            if (kv.Key == name)
            {
                value = kv.Value;
                return true;
            }
        }
        value = null!;
        return false;
    }
}

public static class StrictJson
{
    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

    // Parses one top-level object. Throws VaultFormatException on any
    // structural violation.
    public static StrictValue ParseObject(byte[] utf8, int maxDepth)
    {
        ArgumentNullException.ThrowIfNull(utf8);
        if (utf8.Length == 0)
        {
            throw new VaultFormatException("Empty JSON.");
        }
        try
        {
            StrictUtf8.GetCharCount(utf8);
        }
        catch (DecoderFallbackException ex)
        {
            throw new VaultFormatException("Invalid UTF-8: " + ex.Message);
        }
        var reader = new Utf8JsonReader(utf8, isFinalBlock: true, state: default);
        try
        {
            if (!reader.Read())
            {
                throw new VaultFormatException("Malformed JSON.");
            }
            StrictValue root = ReadValue(ref reader, 0, maxDepth);
            if (root.Kind != StrictKind.Object)
            {
                throw new VaultFormatException("Top-level value must be an object.");
            }
            if (reader.Read())
            {
                throw new VaultFormatException("Trailing data after JSON value.");
            }
            return root;
        }
        catch (JsonException ex)
        {
            throw new VaultFormatException("Malformed JSON: " + ex.Message);
        }
    }

    private static StrictValue ReadValue(ref Utf8JsonReader reader, int depth, int maxDepth)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.StartObject:
                if (depth + 1 > maxDepth)
                {
                    throw new VaultFormatException("JSON exceeds depth limit.");
                }
                return StrictValue.MakeObject(ReadMembers(ref reader, depth + 1, maxDepth));
            case JsonTokenType.StartArray:
                if (depth + 1 > maxDepth)
                {
                    throw new VaultFormatException("JSON exceeds depth limit.");
                }
                var items = new List<StrictValue>();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                {
                    items.Add(ReadValue(ref reader, depth + 1, maxDepth));
                }
                if (reader.TokenType != JsonTokenType.EndArray)
                {
                    throw new VaultFormatException("Malformed JSON.");
                }
                return StrictValue.MakeArray(items);
            case JsonTokenType.String:
                return StrictValue.MakeScalar(StrictKind.String, reader.GetString());
            case JsonTokenType.Number:
                // Raw token text for strict uint64 validation. ValueSpan is
                // valid only until the next Read, so copy it now.
                string raw = Encoding.ASCII.GetString(reader.ValueSpan.ToArray());
                return StrictValue.MakeScalar(StrictKind.Number, raw);
            case JsonTokenType.True:
                return StrictValue.MakeScalar(StrictKind.True, null);
            case JsonTokenType.False:
                return StrictValue.MakeScalar(StrictKind.False, null);
            case JsonTokenType.Null:
                return StrictValue.MakeScalar(StrictKind.Null, null);
            default:
                throw new VaultFormatException("Malformed JSON.");
        }
    }

    private static List<KeyValuePair<string, StrictValue>> ReadMembers(ref Utf8JsonReader reader, int depth, int maxDepth)
    {
        var members = new List<KeyValuePair<string, StrictValue>>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new VaultFormatException("Malformed JSON.");
            }
            string name = reader.GetString() ?? "";
            if (!seen.Add(name))
            {
                throw new VaultFormatException($"Duplicate property {ShortName(name)}.");
            }
            if (!reader.Read())
            {
                throw new VaultFormatException("Malformed JSON.");
            }
            members.Add(new KeyValuePair<string, StrictValue>(name, ReadValue(ref reader, depth, maxDepth)));
        }
        if (reader.TokenType != JsonTokenType.EndObject)
        {
            throw new VaultFormatException("Malformed JSON.");
        }
        return members;
    }

    // Rejects unknown properties; required-field checks stay with callers.
    public static void EnsureKnown(StrictValue obj, ISet<string> known, string what)
    {
        foreach (var kv in obj.Object ?? Enumerable.Empty<KeyValuePair<string, StrictValue>>())
        {
            if (!known.Contains(kv.Key))
            {
                throw new VaultFormatException($"Unknown {what} property {ShortName(kv.Key)}.");
            }
        }
    }

    // Property names come from untrusted bytes and can be megabytes
    // long; error text that reaches reports and UI stays bounded.
    private static string ShortName(string name)
    {
        return name.Length <= 64 ? name : name.Substring(0, 64) + "...";
    }

    public static StrictValue ReqField(StrictValue obj, string field)
    {
        if (!obj.TryGet(field, out StrictValue value))
        {
            throw new VaultFormatException($"Missing field {field}.");
        }
        return value;
    }

    public static string ReqString(StrictValue obj, string field)
    {
        StrictValue value = ReqField(obj, field);
        if (value.Kind != StrictKind.String || value.Text is null)
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        return value.Text;
    }

    // Plain unsigned decimal integers only: no floats, exponents, signs
    // or overflow. All PWV2 counters are positive (revision, index and
    // record versions); zero is rejected like the Go parser.
    public static ulong ReqUint64(StrictValue obj, string field)
    {
        StrictValue value = ReqField(obj, field);
        return ParseUint64(value, field);
    }

    public static ulong ParseUint64(StrictValue value, string field)
    {
        if (value.Kind != StrictKind.Number || value.Text is null)
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        string raw = value.Text.Trim();
        if (raw.Length == 0 || raw.Length > 20)
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        foreach (char ch in raw)
        {
            if (ch < '0' || ch > '9')
            {
                throw new VaultFormatException($"Bad {field}.");
            }
        }
        if (!ulong.TryParse(raw, out ulong parsed) || parsed == 0)
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        return parsed;
    }

    // Envelope/history "version" is exactly the integer 2.
    public static void ReqVersion2(StrictValue obj, string field)
    {
        StrictValue value = ReqField(obj, field);
        if (value.Kind != StrictKind.Number || value.Text is null || value.Text.Trim() != "2")
        {
            throw new VaultFormatException("Unsupported version.");
        }
    }

    public static string ReqLowerHex(StrictValue obj, string field, int hexChars)
    {
        string text = ReqString(obj, field);
        if (!IsLowerHex(text, hexChars))
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        return text;
    }

    public static string ReqOptHash(StrictValue obj, string field)
    {
        string text = ReqString(obj, field);
        if (text.Length != 0 && !IsLowerHex(text, 64))
        {
            throw new VaultFormatException($"Bad {field}.");
        }
        return text;
    }

    public static bool IsLowerHex(string text, int hexChars)
    {
        if (text.Length != hexChars)
        {
            return false;
        }
        foreach (char ch in text)
        {
            bool ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
            if (!ok)
            {
                return false;
            }
        }
        return true;
    }

    // Canonical padded standard Base64 with a decoded-length range.
    // Decoded size is bounded before allocation.
    public static byte[] ReqBase64(StrictValue obj, string field, int minDecoded, int maxDecoded)
    {
        string text = ReqString(obj, field);
        if (text.Length == 0 || text.Length % 4 != 0)
        {
            throw new VaultFormatException($"Bad {field} encoding.");
        }
        if (text.Length / 4 * 3 > maxDecoded + 3)
        {
            throw new VaultFormatException($"Bad {field} length.");
        }
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(text);
        }
        catch (FormatException)
        {
            throw new VaultFormatException($"Bad {field} encoding.");
        }
        if (decoded.Length < minDecoded || decoded.Length > maxDecoded)
        {
            SecureClear.Bytes(decoded);
            throw new VaultFormatException($"Bad {field} length.");
        }
        if (Convert.ToBase64String(decoded) != text)
        {
            SecureClear.Bytes(decoded);
            throw new VaultFormatException($"Noncanonical {field} encoding.");
        }
        return decoded;
    }

    public static byte[] DecodeHexBytes(string hex)
    {
        if (hex.Length == 0)
        {
            return Array.Empty<byte>();
        }
        return Convert.FromHexString(hex);
    }
}
