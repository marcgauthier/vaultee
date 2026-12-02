using System.Drawing;
using Vaultee.Core.Storage;

namespace Vaultee.Forms;

// Maps CSV header columns to vault fields before import. Name
// and Password are required; the rest may be ignored. Null
// Mapping means cancellation.
public sealed class CsvMappingForm : Form
{
    private readonly Button okButton = new() { Text = "Continue", Name = "PrimaryAction", Width = 100 };
    private readonly ComboBox[] boxes = new ComboBox[6];

    public CsvFieldMap? Mapping
    {
        get; private set;
    }

    public CsvMappingForm(string[] headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        FormAppearance.Initialize(this);
        Text = "Import from CSV — map columns";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(520, 430);
        MinimizeBox = false;
        MaximizeBox = false;

        var suggestion = CsvImport.SuggestMapping(headers);
        int[] suggested = [suggestion.Name, suggestion.Password, suggestion.Url, suggestion.Username, suggestion.Notes, suggestion.Tags];
        string[] labels = ["Name (required):", "Password (required):", "App/URL:", "Username:", "Notes:", "Tags:"];
        string[] names = ["Name column", "Password column", "URL column", "Username column", "Notes column", "Tags column"];

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            Padding = new Padding(24, 12, 24, 20)
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < labels.Length; i++)
        {
            var box = new ComboBox
            {
                AccessibleName = names[i],
                Dock = DockStyle.Fill,
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            box.Items.Add("(ignore)");
            foreach (string header in headers)
                box.Items.Add(header);
            box.SelectedIndex = suggested[i] >= 0 ? suggested[i] + 1 : 0;
            box.SelectedIndexChanged += (_, _) => UpdateOkState();
            boxes[i] = box;
            int row = grid.RowCount++;
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.Controls.Add(new Label { Text = labels[i], AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
            grid.Controls.Add(box, 1, row);
        }

        var actions = FormAppearance.Actions();
        actions.Controls.Add(new Button { Text = "Cancel", DialogResult = DialogResult.Cancel });
        actions.Controls.Add(okButton);
        okButton.Click += (_, _) =>
        {
            Mapping = new CsvFieldMap(
                boxes[0].SelectedIndex - 1, boxes[1].SelectedIndex - 1, boxes[2].SelectedIndex - 1,
                boxes[3].SelectedIndex - 1, boxes[4].SelectedIndex - 1, boxes[5].SelectedIndex - 1);
            DialogResult = DialogResult.OK;
            Close();
        };
        int actionRow = grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(actions, 0, actionRow);
        grid.SetColumnSpan(actions, 2);
        Controls.Add(grid);
        FormAppearance.Heading(this, "Map CSV columns", "The first row is the header. Name and Password are required.");
        UpdateOkState();
    }

    private void UpdateOkState()
    {
        okButton.Enabled = boxes[0].SelectedIndex > 0 && boxes[1].SelectedIndex > 0;
    }
}
