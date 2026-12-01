using System.Drawing;
using System.Windows.Forms;
using Vaultee.Core.Crypto;
using Vaultee.Services;

namespace Vaultee.Forms;

// Standalone password generator dialog.
public sealed class GenerateDialog : SecretForm
{
    private readonly ClipboardService _clipboard;
    private readonly NumericUpDown _numLength = new() { Minimum = 4, Maximum = 64, Width = 70 };
    private readonly CheckBox _chkUpper = new() { Text = "A–Z", Checked = true, AutoSize = true };
    private readonly CheckBox _chkLower = new() { Text = "a–z", Checked = true, AutoSize = true };
    private readonly CheckBox _chkDigits = new() { Text = "0–9", Checked = true, AutoSize = true };
    private readonly CheckBox _chkSpecial = new() { Text = "Special", Checked = true, AutoSize = true };
    private readonly SecretTextBox _txtResult = new() { ReadOnly = true, Width = 320 };

    public string? GeneratedPassword
    {
        get; private set;
    }

    public GenerateDialog(ClipboardService clipboard, int defaultLength)
    {
        FormAppearance.Initialize(this);
        _clipboard = clipboard;
        _txtResult.AccessibleName = "Generated password";
        Text = "Generate password";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(496, 340);
        MinimizeBox = false;
        MaximizeBox = false;

        _numLength.Value = Math.Min(Math.Max(defaultLength, 4), 64);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, Padding = new Padding(24, 12, 24, 20) };
        layout.RowCount = 4;
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var row1 = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = true };
        row1.Controls.Add(new Label { Text = "Length:", AutoSize = true });
        row1.Controls.Add(_numLength);
        row1.Controls.Add(_chkUpper);
        row1.Controls.Add(_chkLower);
        row1.Controls.Add(_chkDigits);
        row1.Controls.Add(_chkSpecial);
        layout.Controls.Add(row1, 0, 0);
        _txtResult.Dock = DockStyle.Fill;
        _txtResult.MinimumSize = new Size(0, 38);
        layout.Controls.Add(_txtResult, 0, 1);

        var buttons = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "Use", Width = 90 };
        btnOk.Click += OnUse;
        var btnCopy = new Button { Text = "Copy", Width = 90 };
        btnCopy.Click += (s, e) => _clipboard.Copy(_txtResult.Text);
        var btnGenerate = new Button { Text = "Generate", Width = 90 };
        btnGenerate.Click += (s, e) => Generate();
        buttons.Controls.Add(btnCancel);
        buttons.Controls.Add(btnOk);
        buttons.Controls.Add(btnCopy);
        buttons.Controls.Add(btnGenerate);
        layout.Controls.Add(buttons, 0, 3);
        Controls.Add(layout);
        FormAppearance.Heading(this, "Create a strong password", "Choose its length and character types, then generate a new password.");

        _ = Handle;
        Generate();
    }

    private void Generate()
    {
        try
        {
            _txtResult.Text = PasswordGenerator.Generate(new GeneratorOptions(
                Length: (int)_numLength.Value,
                Upper: _chkUpper.Checked,
                Lower: _chkLower.Checked,
                Digits: _chkDigits.Checked,
                Special: _chkSpecial.Checked));
        }
        catch (ArgumentException ex)
        {
            MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void OnUse(object? sender, EventArgs e)
    {
        if (_txtResult.Text.Length == 0)
        {
            MessageBox.Show(this, "Generate a password first.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        GeneratedPassword = _txtResult.Text;
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void ClearSecretControls()
    {
        _txtResult.Text = "";
        GeneratedPassword = null;
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        if (DialogResult != DialogResult.OK)
            GeneratedPassword = null;
        _txtResult.Text = "";
        base.OnFormClosed(e);
    }
}
