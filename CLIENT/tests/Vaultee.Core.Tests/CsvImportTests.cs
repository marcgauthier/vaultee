using Vaultee.Core.Storage;

namespace Vaultee.Core.Tests;

internal static class CsvImportTests
{
    internal static void Register()
    {
        TestRunner.Add("csv/parse-quotes-newlines-and-separators", ParseShapes);
        TestRunner.Add("csv/parse-rejects-oversize-input", ParseCaps);
        TestRunner.Add("csv/suggest-mapping-synonyms", MappingSynonyms);
        TestRunner.Add("csv/preview-duplicates-skips-and-tags", PreviewRules);
    }

    private static void ParseShapes()
    {
        var rows = CsvImport.Parse("Name,Password\r\nAcme,\"p@,ss\"\r\n\"Multi\nline\",x\r\n");
        Assert.Equal(3, rows.Count);
        Assert.Equal("Name", rows[0].Fields[0]);
        Assert.Equal("p@,ss", rows[1].Fields[1]);
        Assert.Equal("Multi\nline", rows[2].Fields[0]);
        Assert.Equal(3, rows[2].LineNumber);

        var escaped = CsvImport.Parse("a,b\n\"say \"\"hi\"\"\",ok\n");
        Assert.Equal("say \"hi\"", escaped[1].Fields[0]);

        var semi = CsvImport.Parse("Name;Password\nAcme;s3cret\n");
        Assert.Equal(2, semi[0].Fields.Length);
        Assert.Equal("s3cret", semi[1].Fields[1]);

        var bom = CsvImport.Parse("\uFEFFName,Password\nAcme,s3cret\n");
        Assert.Equal("Name", bom[0].Fields[0]);

        Assert.Equal(0, CsvImport.Parse("").Count);
        Assert.Equal(0, CsvImport.Parse("\r\n\n").Count);
    }

    private static void ParseCaps()
    {
        Assert.Throws<ArgumentException>(() => CsvImport.Parse(new string('a', CsvImport.MaxCsvBytes + 1)));
        var many = new System.Text.StringBuilder("h\n");
        for (int i = 0; i <= 10000; i++)
            many.Append("r\n");
        Assert.Throws<ArgumentException>(() => CsvImport.Parse(many.ToString()));
        Assert.Throws<ArgumentNullException>(() => CsvImport.Parse(null!));
    }

    private static void MappingSynonyms()
    {
        var map = CsvImport.SuggestMapping(new[] { "Title", "Login", "Pass", "Website", "Comments", "Groups" });
        Assert.Equal(0, map.Name);
        Assert.Equal(1, map.Username);
        Assert.Equal(2, map.Password);
        Assert.Equal(3, map.Url);
        Assert.Equal(4, map.Notes);
        Assert.Equal(5, map.Tags);

        var partial = CsvImport.SuggestMapping(new[] { "account", "secret" });
        Assert.Equal(0, partial.Name);
        Assert.Equal(-1, partial.Password);
        Assert.Equal(-1, partial.Url);
    }

    private static void PreviewRules()
    {
        var vault = new[]
        {
            new CredentialMetadata { RecordId = "aa", Name = "Acme", Url = "https://acme.test", Username = "amy" },
        };
        var rows = CsvImport.Parse("Name,Username,Password,URL,Tags\n" +
            "Acme,amy,newpass,https://acme.test,Work\n" +
            "Beta,bob,secret,,Home;Lab\n" +
            ",nobody,nopass,,\n" +
            "Gamma,gail,,,\n" +
            "Delta,dan,secret,,ok,EXTRA\n");
        var map = new CsvFieldMap(Name: 0, Password: 2, Url: 3, Username: 1, Notes: -1, Tags: 4);
        var preview = CsvImport.BuildPreview(vault, rows, map);

        Assert.Equal(2, preview.Entries.Count);
        Assert.True(preview.Entries[0].Duplicate, "Exact triple match must flag a duplicate.");
        Assert.Equal("Acme", preview.Entries[0].Name);
        Assert.False(preview.Entries[1].Duplicate, "Unknown triple must be new.");
        Assert.Equal(2, preview.Entries[1].Tags.Count);

        Assert.Equal(3, preview.Skipped.Count);
        Assert.True(preview.Skipped.Any(s => s.LineNumber == 4), "Missing name must skip row 4.");
        Assert.True(preview.Skipped.Any(s => s.LineNumber == 5), "Missing password must skip row 5.");
        Assert.True(preview.Skipped.Any(s => s.LineNumber == 6), "Overlong row must skip row 6.");
        foreach (var skipped in preview.Skipped)
            Assert.False(skipped.Reason.Contains("secret", StringComparison.OrdinalIgnoreCase), "Skip reasons must not echo values.");
    }
}
