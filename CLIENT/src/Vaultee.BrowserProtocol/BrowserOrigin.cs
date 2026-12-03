using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Vaultee.BrowserProtocol;

/// <summary>Canonical HTTPS origin for browser record matching.</summary>
public static class BrowserOrigin
{
    private const int MaxUrlLength = 2048;
    private const string Prefix = "https://";

    public static string? FromUrl(string? value)
    {
        if (value is null || value.Length > MaxUrlLength || !value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ||
            value.Any(ch => ch <= 32 || ch is '\\' or '\u007f' or '\ufeff' || char.IsWhiteSpace(ch)))
            return null;

        ReadOnlySpan<char> authority = value.AsSpan(Prefix.Length);
        int suffix = authority.IndexOfAny('/', '?', '#');
        if (suffix >= 0) authority = authority[..suffix];
        if (authority.IsEmpty || authority.Contains('@') || authority.Contains('%')) return null;

        bool ipv6 = authority[0] == '[';
        int hostLength = ipv6 ? authority.IndexOf(']') + 1 : authority.IndexOf(':');
        if (ipv6 && hostLength == 0) return null;
        if (hostLength < 0) hostLength = authority.Length;
        ReadOnlySpan<char> rawHost = authority[..hostLength];
        int port = 443;
        if (hostLength < authority.Length && !ReadPort(authority[hostLength..], out port)) return null;

        if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? parsed) || parsed.Scheme != Uri.UriSchemeHttps ||
            parsed.UserInfo.Length != 0 || parsed.Port != port)
            return null;

        string? host = ipv6 ? CanonicalIpv6(rawHost, parsed) : CanonicalHost(rawHost, parsed);
        if (host is null) return null;
        return port == 443 ? Prefix + host : Prefix + host + ":" + port.ToString(CultureInfo.InvariantCulture);
    }

    private static bool ReadPort(ReadOnlySpan<char> suffix, out int port)
    {
        port = 0;
        if (suffix.Length is < 2 or > 6 || suffix[0] != ':' || suffix[1] == '0') return false;
        foreach (char digit in suffix[1..])
        {
            if (!char.IsAsciiDigit(digit)) return false;
            port = port * 10 + (digit - '0');
        }
        return port <= 65535;
    }

    private static string? CanonicalHost(ReadOnlySpan<char> raw, Uri parsed)
    {
        if (raw.IsEmpty || raw.Length > 253) return null;
        foreach (char ch in raw)
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '.')) return null;

        string host = raw.ToString().ToLowerInvariant();
        string[] labels = host.Split('.');
        foreach (string label in labels)
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-') return null;
            if (label.StartsWith("xn--", StringComparison.Ordinal))
            {
                var idn = new IdnMapping { UseStd3AsciiRules = true };
                try
                {
                    if (!string.Equals(idn.GetAscii(idn.GetUnicode(label)), label, StringComparison.Ordinal)) return null;
                }
                catch (ArgumentException) { return null; }
            }
        }

        string last = labels[^1];
        // WHATWG treats final decimal or hexadecimal labels as IPv4 candidates.
        bool numericEnd = last.All(char.IsAsciiDigit) ||
            (last.StartsWith("0x", StringComparison.Ordinal) && last[2..].All(char.IsAsciiHexDigit));
        if (numericEnd ? parsed.HostNameType != UriHostNameType.IPv4 : parsed.HostNameType != UriHostNameType.Dns)
            return null;
        return string.Equals(host, parsed.IdnHost, StringComparison.Ordinal) ? host : null;
    }

    private static string? CanonicalIpv6(ReadOnlySpan<char> raw, Uri parsed)
    {
        if (parsed.HostNameType != UriHostNameType.IPv6 || raw.Length < 4) return null;
        // Hex groups only. URI parsers differ on scope IDs and embedded IPv4 aliases.
        foreach (char ch in raw[1..^1])
            if (!(char.IsAsciiHexDigit(ch) || ch == ':')) return null;
        if (!IPAddress.TryParse(raw[1..^1], out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetworkV6)
            return null;
        if (!IPAddress.TryParse(parsed.Host, out IPAddress? parsedAddress) || !address.Equals(parsedAddress)) return null;

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        var groups = new string[8];
        for (int i = 0; i < groups.Length; i++)
            groups[i] = BinaryPrimitives.ReadUInt16BigEndian(bytes[(i * 2)..]).ToString("x", CultureInfo.InvariantCulture);
        return "[" + string.Join(":", groups) + "]";
    }
}
