using Vaultee.Core.Storage;

namespace Vaultee.Forms;

// Portable-export consent for TPM-backed vaults: a generated export
// code (recommended) or a user password, with the handling warning
// up front. Choosing here is the per-export consent; the secret
// itself is collected afterwards. Not a secret form: no secret is
// ever typed or shown on it.
public sealed class PortableExportChoiceForm : Form
{
    internal ExportSecretKind? Choice { get; private set; }

    public PortableExportChoiceForm()
    {
        FormAppearance.Initialize(this);
        Text = "Portable export";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(520, 410);
        // Auto-size: label text scales with DPI while MaximumSize wrap
        // widths are raw pixels, so fixed heights clip the action row
        // above 100%. Grow to fit the content at any DPI.
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        MinimumSize = new Size(560, 0);
        MinimizeBox = false;
        MaximizeBox = false;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Padding = new Padding(24, 12, 24, 20),
        };
        grid.Controls.Add(new Label
        {
            Text = "A portable export opens on any computer. It still needs the recovery phrase and each record PIN, " +
                "but anyone holding the file can attack a weak password offline. Store the file and the secret separately, " +
                "and delete the file after importing.",
            AutoSize = true,
            MaximumSize = new Size(460, 0),
        }, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var code = new RadioButton { Text = "Generated export code (recommended)", AutoSize = true, Checked = true };
        grid.Controls.Add(code, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label
        {
            Text = "Twelve random words shown once. Write them down; they cannot be recovered later.",
            AutoSize = true,
            MaximumSize = new Size(440, 0),
        }, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var password = new RadioButton { Text = "My own password", AutoSize = true };
        grid.Controls.Add(password, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label
        {
            Text = "At least 12 characters. Short or reused passwords let anyone with the file guess it offline.",
            AutoSize = true,
            MaximumSize = new Size(440, 0),
        }, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "OK", Width = 90 };
        btnOk.Click += (_, _) =>
        {
            Choice = code.Checked ? ExportSecretKind.GeneratedCode : ExportSecretKind.UserPassword;
            DialogResult = DialogResult.OK;
            Close();
        };
        bottom.Controls.Add(btnCancel);
        bottom.Controls.Add(btnOk);
        grid.Controls.Add(bottom, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(grid);
        FormAppearance.Heading(this, "Move this vault to another computer", "Choose how to protect the portable file.");
    }
}
