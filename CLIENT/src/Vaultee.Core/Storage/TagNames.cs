// Credential tags (groups): the single normalization point for
// every tag write path. Tags live only in signed record metadata,
// never in the sealed plaintext, so the record dialog, the bulk
// tag operations and the storage validator must agree on what a
// tag may contain. Normalize throws instead of silently changing
// user input.
namespace Vaultee.Core.Storage;

public static class TagNames
{
    public const int MaxTags = 128;
    public const int MaxTagChars = 1024;

    // Free-text field separators. A tag containing one cannot
    // round-trip through the dialog box, so Normalize rejects it
    // instead of letting the next edit split it apart.
    private static readonly char[] Separators = [',', ';', '\r', '\n'];

    // Trim, drop empties and dedupe case-insensitively (first-seen
    // casing wins). Always returns a fresh list. Throws
    // ArgumentException on unrepresentable or over-limit input.
    public static List<string> Normalize(IEnumerable<string?> tags)
    {
        ArgumentNullException.ThrowIfNull(tags);
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string? tag in tags)
        {
            if (tag is null)
                continue;
            string trimmed = tag.Trim();
            if (trimmed.Length == 0)
                continue;
            if (trimmed.Length > MaxTagChars)
                throw new ArgumentException("Tag too long.");
            if (trimmed.IndexOfAny(Separators) >= 0)
                throw new ArgumentException("Tag contains a separator.");
            if (!seen.Add(trimmed))
                continue;
            result.Add(trimmed);
        }
        if (result.Count > MaxTags)
            throw new ArgumentException("Too many tags.");
        return result;
    }

    // Split a free-text field on comma, semicolon or newline, then
    // normalize. Empty input yields no tags.
    public static List<string> Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return new List<string>();
        return Normalize(text.Split(Separators, StringSplitOptions.RemoveEmptyEntries));
    }

    // Canonical display form for the tags box.
    public static string Join(IEnumerable<string> tags)
    {
        ArgumentNullException.ThrowIfNull(tags);
        return string.Join(", ", tags);
    }
}
