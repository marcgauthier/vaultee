using System.Text;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public sealed record CsvFieldMap(int Name, int Password, int Url = -1, int Username = -1, int Notes = -1, int Tags = -1);

public sealed record CsvRow(int LineNumber, string[] Fields);

public sealed record CsvEntry(int LineNumber, string Name, string Url, string Username, string Password, string Notes, IReadOnlyList<string> Tags, bool Duplicate);

public sealed record CsvSkipped(int LineNumber, string Reason);

public sealed record CsvPreview(IReadOnlyList<CsvEntry> Entries, IReadOnlyList<CsvSkipped> Skipped);

// Local CSV importer core: dependency-free RFC-4180-style
// parsing (quotes, escaped quotes, embedded newlines, BOM),
// header-driven column mapping, and duplicate/validation
// preview. Skip reasons name the problem and row number, never
// cell values.
public static class CsvImport
{
    // Whole-file guard (characters read); row and field caps back it.
    public const int MaxCsvBytes = 8 * 1024 * 1024;
    public const int MaxCsvRows = Pwv2Limits.MaxRecords;
    public const int MaxCsvFields = 64;

    public static IReadOnlyList<CsvRow> Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > MaxCsvBytes)
            throw new ArgumentException($"CSV files larger than {MaxCsvBytes} characters are not supported.");
        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];
        char separator = DetectSeparator(text);
        var rows = new List<CsvRow>();
        var fields = new List<string>();
        var cell = new StringBuilder();
        bool inQuotes = false, cellStarted = false;
        int line = 1, rowStartLine = 1;
        void EndCell()
        {
            fields.Add(cell.ToString());
            cell.Clear();
            cellStarted = false;
            if (fields.Count > MaxCsvFields)
                throw new ArgumentException($"Row {rowStartLine} has more than {MaxCsvFields} fields.");
        }
        void EndRow(bool hasContent)
        {
            if (hasContent || fields.Count > 0)
            {
                EndCell();
                rows.Add(new CsvRow(rowStartLine, fields.ToArray()));
                fields.Clear();
                if (rows.Count > MaxCsvRows)
                    throw new ArgumentException($"CSV files with more than {MaxCsvRows} rows are not supported.");
            }
        }
        bool lineHasContent = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        cell.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                    lineHasContent = true;
                    cellStarted = true;
                }
                else if (c == '\r' || c == '\n')
                {
                    cell.Append('\n');
                    if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                        i++;
                    line++;
                    lineHasContent = true;
                }
                else
                {
                    cell.Append(c);
                    lineHasContent = true;
                    cellStarted = true;
                }
            }
            else if (c == '"')
            {
                inQuotes = true;
                lineHasContent = true;
                cellStarted = true;
            }
            else if (c == separator)
            {
                EndCell();
                lineHasContent = true;
            }
            else if (c == '\r' || c == '\n')
            {
                EndRow(lineHasContent);
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                    i++;
                line++;
                rowStartLine = line;
                lineHasContent = false;
            }
            else
            {
                cell.Append(c);
                lineHasContent = true;
                cellStarted = true;
            }
        }
        if (inQuotes)
            throw new ArgumentException($"Row {rowStartLine} has an unterminated quoted field.");
        EndRow(lineHasContent || cellStarted || fields.Count > 0);
        return rows;
    }

    private static char DetectSeparator(string text)
    {
        int commas = 0, semicolons = 0, tabs = 0;
        bool inQuotes = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '"')
                inQuotes = !inQuotes;
            else if (!inQuotes)
            {
                if (c == ',') commas++;
                else if (c == ';') semicolons++;
                else if (c == '\t') tabs++;
                else if (c == '\r' || c == '\n') break;
            }
        }
        if (semicolons > commas && semicolons >= tabs) return ';';
        if (tabs > commas && tabs > semicolons) return '\t';
        return ',';
    }

    private static readonly string[] NameWords = ["name", "title", "account", "entry"];
    private static readonly string[] PasswordWords = ["password", "pass", "passwd", "pwd"];
    private static readonly string[] UrlWords = ["url", "website", "site", "link", "address"];
    private static readonly string[] UsernameWords = ["username", "user", "login", "email"];
    private static readonly string[] NotesWords = ["notes", "note", "comments", "comment"];
    private static readonly string[] TagsWords = ["tags", "tag", "groups", "group", "labels", "label"];

    public static CsvFieldMap SuggestMapping(string[] headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        int Find(string[] words)
        {
            for (int i = 0; i < headers.Length; i++)
                if (words.Contains(headers[i].Trim(), StringComparer.OrdinalIgnoreCase))
                    return i;
            return -1;
        }
        return new CsvFieldMap(Find(NameWords), Find(PasswordWords), Find(UrlWords), Find(UsernameWords), Find(NotesWords), Find(TagsWords));
    }

    public static CsvPreview BuildPreview(IEnumerable<CredentialMetadata> vault, IReadOnlyList<CsvRow> rows, CsvFieldMap map)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(map);
        if (map.Name < 0 || map.Password < 0)
            throw new ArgumentException("Map at least the Name and Password columns.");
        var entries = new List<CsvEntry>();
        var skipped = new List<CsvSkipped>();
        if (rows.Count == 0)
            return new CsvPreview(entries, skipped);
        int width = rows[0].Fields.Length;
        var known = vault.Select(v => Key(v.Name, v.Username, v.Url)).ToHashSet(StringComparer.Ordinal);
        foreach (var row in rows.Skip(1))
        {
            if (row.Fields.Length > width)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row has more fields than the header row."));
                continue;
            }
            string Cell(int index) => index < 0 || index >= row.Fields.Length ? "" : row.Fields[index];
            string name = Cell(map.Name).Trim();
            string password = Cell(map.Password);
            string url = Cell(map.Url).Trim();
            string username = Cell(map.Username).Trim();
            string notes = Cell(map.Notes);
            if (name.Length == 0)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row is missing a name."));
                continue;
            }
            if (password.Length == 0)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row is missing a password."));
                continue;
            }
            if (Encoding.UTF8.GetByteCount(name) > Pwv2Limits.MaxNameField ||
                Encoding.UTF8.GetByteCount(url) > Pwv2Limits.MaxNameField ||
                Encoding.UTF8.GetByteCount(username) > Pwv2Limits.MaxNameField)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row has a name, address, or username that is too long."));
                continue;
            }
            if (Encoding.UTF8.GetByteCount(password) > Pwv2Limits.MaxPasswordField)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row has a password that is too long."));
                continue;
            }
            if (Encoding.UTF8.GetByteCount(notes) > Pwv2Limits.MaxNotesField)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row has notes that are too long."));
                continue;
            }
            List<string> tags;
            try
            {
                tags = TagNames.Parse(Cell(map.Tags));
            }
            catch (ArgumentException)
            {
                skipped.Add(new CsvSkipped(row.LineNumber, "Row has invalid tags."));
                continue;
            }
            entries.Add(new CsvEntry(row.LineNumber, name, url, username, password, notes, tags,
                known.Contains(Key(name, username, url))));
        }
        return new CsvPreview(entries, skipped);
    }

    private static string Key(string name, string username, string url) =>
        name.Trim().ToUpperInvariant() + "\0" + username.Trim().ToUpperInvariant() + "\0" + url.Trim().ToUpperInvariant();
}
