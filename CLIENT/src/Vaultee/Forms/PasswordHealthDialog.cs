using System.Drawing;
using System.Windows.Forms;
using Vaultee.Core.Crypto;

namespace Vaultee.Forms;

// Advisory weak-password warning shown when saving a new or
// changed password that looks weak. Shows quality reasons only,
// never the password. DialogResult: OK = save anyway,
// Yes = generate a replacement, Cancel = back to editing.
public sealed class PasswordHealthDialog : Form
{
    public PasswordHealthDialog(PasswordHealthResult health)
    {
        ArgumentNullException.ThrowIfNull(health);
        FormAppearance.Initialize(this);
        Text = "Weak password";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(520, 360);
        MinimizeBox = false;
        MaximizeBox = false;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            Padding = new Padding(24, 12, 24, 20)
        };
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        string quality = health.Quality.ToString().ToLowerInvariant();
        var reasons = new Label
        {
            Text = $"This password looks {quality}:\n• " + string.Join("\n• ", health.Reasons),
            AutoSize = true,
            Dock = DockStyle.Fill,
            MaximumSize = new Size(460, 0)
        };
        var note = new Label
        {
            Text = "Vaultee never blocks saving: some accounts cannot be changed right away. " +
                "When you can, use a longer password that is unique to this account.",
            AutoSize = true,
            Dock = DockStyle.Fill,
            MaximumSize = new Size(460, 0),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        var body = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, AutoSize = true };
        body.Controls.Add(reasons);
        body.Controls.Add(note);
        grid.Controls.Add(body, 0, 1);

        var back = new Button { Text = "Back to editing", DialogResult = DialogResult.Cancel, Width = 120 };
        var generate = new Button { Text = "Generate…", Name = "PrimaryAction", DialogResult = DialogResult.Yes, Width = 110 };
        var save = new Button { Text = "Save anyway", DialogResult = DialogResult.OK, Width = 110 };
        var actions = FormAppearance.Actions();
        actions.Controls.Add(back);
        actions.Controls.Add(generate);
        actions.Controls.Add(save);
        grid.Controls.Add(actions, 0, 2);
        Controls.Add(grid);
        FormAppearance.Heading(this, "Weak password", "This password may be easy to guess.");
        AcceptButton = back;
        CancelButton = back;
    }
}
