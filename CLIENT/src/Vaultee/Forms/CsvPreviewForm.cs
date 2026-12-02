using System.Drawing;
using Vaultee.Core.Storage;

namespace Vaultee.Forms;

// Reviews parsed CSV rows before import: new entries default to
// selected, duplicates default to skipped, and invalid rows are
// listed with row numbers and reasons (never values). Null
// Selected means cancellation.
public sealed class CsvPreviewForm : Form
{
    private readonly ImageList rowSpacing = new() { ImageSize = new Size(1, 32) };
    private readonly ListView list = new()
    {
        Dock = DockStyle.Fill,
        View = View.Details,
        FullRowSelect = true,
        MultiSelect = false,
        CheckBoxes = true,
        BorderStyle = BorderStyle.None,
        HideSelection = false
    };
    private readonly Label summary = new() { AutoSize = true };
    private readonly Button okButton = new() { Text = "Import selected", Name = "PrimaryAction", Width = 140 };
    private readonly CsvPreview preview;

    public IReadOnlyList<CsvEntry>? Selected
    {
        get; private set;
    }

    public CsvPreviewForm(CsvPreview preview)
    {
        ArgumentNullException.ThrowIfNull(preview);
        FormAppearance.Initialize(this);
        this.preview = preview;

        Text = "Import from CSV — review entries";
        ClientSize = new Size(780, 560);
        MinimizeBox = false;

        list.SmallImageList = rowSpacing;
        FormAppearance.StyleList(list);
        list.Columns.Add("Status", 90);
        list.Columns.Add("Line", 56);
        list.Columns.Add("Name", 150);
        list.Columns.Add("App/URL", 150);
        list.Columns.Add("Username", 115);
        list.Columns.Add("Tags", 120);
        list.ItemCheck += (_, e) => BeginInvoke(UpdateOkState);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(24, 8, 24, 20)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        summary.ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted;
        layout.Controls.Add(summary, 0, 0);
        layout.Controls.Add(list, 0, 1);

        var skipped = new TextBox
        {
            AccessibleName = "Skipped rows",
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Height = 80,
            Text = preview.Skipped.Count == 0
                ? "Skipped rows: none."
                : "Skipped rows:" + Environment.NewLine + string.Join(Environment.NewLine,
                    preview.Skipped.Select(s => $"Line {s.LineNumber}: {s.Reason}"))
        };
        layout.Controls.Add(skipped, 0, 2);

        var actions = FormAppearance.Actions();
        actions.Controls.Add(new Button { Text = "Cancel", DialogResult = DialogResult.Cancel });
        actions.Controls.Add(okButton);
        okButton.Click += (_, _) => AcceptSelection();
        layout.Controls.Add(actions, 0, 3);
        Controls.Add(layout);

        int fresh = 0, duplicates = 0;
        foreach (var entry in preview.Entries)
        {
            if (entry.Duplicate) duplicates++;
            else fresh++;
            var row = new ListViewItem(new[]
            {
                entry.Duplicate ? "Duplicate" : "New",
                entry.LineNumber.ToString(),
                entry.Name,
                entry.Url,
                entry.Username,
                string.Join(", ", entry.Tags)
            })
            {
                Tag = entry,
                Checked = !entry.Duplicate,
                BackColor = FormAppearance.RowBackground(list.Items.Count)
            };
            list.Items.Add(row);
        }

        FormAppearance.Heading(
            this,
            "Review CSV entries",
            "Duplicates already in the vault import as separate entries when selected.");
        summary.Text = $"{fresh} new · {duplicates} duplicates · {preview.Skipped.Count} skipped.";
        UpdateOkState();
    }

    private void UpdateOkState()
    {
        okButton.Enabled = list.Items.Cast<ListViewItem>().Any(i => i.Checked);
    }

    private void AcceptSelection()
    {
        var selected = list.Items.Cast<ListViewItem>()
            .Where(i => i.Checked)
            .Select(i => (CsvEntry)i.Tag!)
            .ToList();
        if (selected.Count == 0)
            return;
        Selected = selected;
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        list.Items.Clear();
        base.OnFormClosed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            rowSpacing.Dispose();
        base.Dispose(disposing);
    }
}
