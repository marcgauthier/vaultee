using Vaultee.Core.Storage;

namespace Vaultee.Forms;

// Single group-name prompt for the New/Rename group actions.
// Validates through TagNames so only names that round-trip
// through the record dialog can leave here.
public sealed class GroupNameDialog : Form
{
    private readonly TextBox _txtName = new() { Dock = DockStyle.Fill };

    public string? GroupName
    {
        get; private set;
    }

    public GroupNameDialog(string title, string prompt, string initial)
    {
        FormAppearance.Initialize(this);
        Text = title;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(380, 150);
        MinimizeBox = false;
        MaximizeBox = false;
        _txtName.AccessibleName = "Group name";
        _txtName.Text = initial;
        _txtName.MaxLength = TagNames.MaxTagChars;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            Padding = new Padding(24, 12, 24, 20),
        };
        grid.Controls.Add(new Label { Text = prompt, AutoSize = true }, 0, 0);
        grid.Controls.Add(_txtName, 0, 1);
        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "OK", DialogResult = DialogResult.None, Width = 90 };
        btnOk.Click += OnOk;
        bottom.Controls.Add(btnCancel);
        bottom.Controls.Add(btnOk);
        grid.Controls.Add(bottom, 0, 2);
        Controls.Add(grid);
    }

    private void OnOk(object? sender, EventArgs e)
    {
        string name;
        try
        {
            name = TagNames.Normalize([_txtName.Text]).SingleOrDefault() ?? "";
        }
        catch (ArgumentException)
        {
            name = "";
        }
        if (name.Length == 0)
        {
            MessageBox.Show(this, "Enter a group name up to 1024 characters, without commas or semicolons.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        GroupName = name;
        DialogResult = DialogResult.OK;
        Close();
    }
}
