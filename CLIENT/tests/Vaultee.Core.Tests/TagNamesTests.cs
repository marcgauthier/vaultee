using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

public static class TagNamesTests
{
    public static void Register()
    {
        TestRunner.Add("tags/normalize-trims-dedupes-and-drops-empties", NormalizeTrimsDedupesAndDropsEmpties);
        TestRunner.Add("tags/normalize-rejects-separators-and-overlimits", NormalizeRejectsBadInput);
        TestRunner.Add("tags/parse-splits-and-joins-roundtrip", ParseSplitsAndJoinRoundtrips);
    }

    private static void NormalizeTrimsDedupesAndDropsEmpties()
    {
        var result = TagNames.Normalize(new[] { "  Work ", "", "   ", null, "work", "Lab", "WORK" });
        Assert.Equal(2, result.Count);
        Assert.Equal("Work", result[0]);
        Assert.Equal("Lab", result[1]);
    }

    private static void NormalizeRejectsBadInput()
    {
        Assert.Throws<ArgumentException>(() => TagNames.Normalize(new[] { "a,b" }));
        Assert.Throws<ArgumentException>(() => TagNames.Normalize(new[] { "a;b" }));
        Assert.Throws<ArgumentException>(() => TagNames.Normalize(new[] { "a\nb" }));
        Assert.Throws<ArgumentException>(() => TagNames.Normalize(new[] { new string('x', TagNames.MaxTagChars + 1) }));
        Assert.Throws<ArgumentException>(() => TagNames.Normalize(
            Enumerable.Range(0, TagNames.MaxTags + 1).Select(i => "tag" + i)));
        // Boundary values stay accepted: exactly MaxTags tags with
        // one at exactly MaxTagChars.
        var boundary = TagNames.Normalize(
            Enumerable.Range(0, TagNames.MaxTags - 1).Select(i => "tag" + i).Prepend(new string('y', TagNames.MaxTagChars)));
        Assert.Equal(TagNames.MaxTags, boundary.Count);
    }

    private static void ParseSplitsAndJoinRoundtrips()
    {
        Assert.Equal(0, TagNames.Parse(null).Count);
        Assert.Equal(0, TagNames.Parse("  ").Count);
        var parsed = TagNames.Parse("Work, Lab;Production\nWork");
        Assert.Equal(3, parsed.Count);
        Assert.Equal("Work", parsed[0]);
        Assert.Equal("Lab", parsed[1]);
        Assert.Equal("Production", parsed[2]);
        Assert.Equal("Work, Lab, Production", TagNames.Join(parsed));
        Assert.Equal("Work, Lab, Production", TagNames.Join(TagNames.Parse(TagNames.Join(parsed))));
    }
}
