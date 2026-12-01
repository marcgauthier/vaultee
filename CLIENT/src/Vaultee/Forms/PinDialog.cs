using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using Vaultee.Core.Crypto;
using Vaultee.Services;

namespace Vaultee.Forms;

public enum PinDialogMode
{
    // New binding: the PIN is typed twice and must match.
    Create,
    // Existing binding: the PIN is typed once to open.
    Access,
}

// 6-digit record-PIN entry (not the smart-card PIN). Holds only the
// typed PIN; text is cleared from app-owned controls on close. The
// result transfers to the caller, which owns and clears it.
public sealed class PinDialog : SecretForm
{
    private readonly PinDialogMode _mode;
    private readonly SecretTextBox _txtPin = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true, MaxLength = RecordPin.Length };
    private readonly SecretTextBox _txtConfirm = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true, MaxLength = RecordPin.Length };
    private readonly Label _lblInfo = new() { AutoSize = true, MaximumSize = new System.Drawing.Size(360, 0) };

    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public SecretBuffer? Result
    {
        get; set;
    }

    public PinDialog(PinDialogMode mode, string recordName)
    {
        FormAppearance.Initialize(this);
        _mode = mode;
        _txtPin.AccessibleName = "Record PIN";
        _txtConfirm.AccessibleName = "Confirm record PIN";
        _ = Handle; // Capture exclusion must succeed before populating secret controls.
        string name = recordName.Length <= 48 ? recordName : recordName[..48] + "…";
        Text = mode == PinDialogMode.Create ? "Set record PIN" : "Record PIN required";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(416, mode == PinDialogMode.Create ? 350 : 280);
        MinimizeBox = false;
        MaximizeBox = false;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            Padding = new Padding(24, 12, 24, 20),
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AddRow(grid, "Record PIN:", _txtPin);
        if (mode == PinDialogMode.Create)
        {
            AddRow(grid, "Confirm PIN:", _txtConfirm);
            _lblInfo.Text = $"Choose a 6-digit PIN for '{name}'. It will be asked before this record opens. " +
                "A forgotten PIN cannot be recovered — the record becomes unopenable.";
        }
        else
        {
            _lblInfo.Text = $"Enter the 6-digit PIN for '{name}'.";
        }
        _txtPin.KeyPress += DigitsOnly;
        _txtConfirm.KeyPress += DigitsOnly;

        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "OK", Width = 90 };
        btnOk.Click += OnOk;
        bottom.Controls.Add(btnCancel);
        bottom.Controls.Add(btnOk);

        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(_lblInfo, 0, grid.RowCount);
        grid.SetColumnSpan(_lblInfo, 2);
        grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(bottom, 0, grid.RowCount);
        grid.SetColumnSpan(bottom, 2);
        Controls.Add(grid);
        FormAppearance.Heading(this, mode == PinDialogMode.Create ? "Protect this item" : "Unlock this item", "Use the six-digit PIN for this password or note.");
    }

    private static void AddRow(TableLayoutPanel grid, string label, Control control)
    {
        int row = grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
        grid.Controls.Add(control, 1, row);
    }

    private static void DigitsOnly(object? sender, KeyPressEventArgs e)
    {
        if (!char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9'))
        {
            e.Handled = true;
        }
    }

    private void OnOk(object? sender, EventArgs e)
    {
        SessionSecurity.RequireUnlocked();
        byte[] utf8 = Encoding.UTF8.GetBytes(_txtPin.Text);
        try
        {
            RecordPin.ValidatePin(utf8);
        }
        catch (VaultFormatException)
        {
            CryptographicOperations.ZeroMemory(utf8);
            MessageBox.Show(this, "The record PIN must be exactly 6 digits.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
        if (_mode == PinDialogMode.Create && !string.Equals(_txtPin.Text, _txtConfirm.Text, StringComparison.Ordinal))
        {
            MessageBox.Show(this, "The two PINs do not match.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        try
        {
            Result = SecretBuffer.FromText(_txtPin.Text);
        }
        catch
        {
            Result = null;
            throw;
        }
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void ClearSecretControls()
    {
        _txtPin.Text = "";
        _txtConfirm.Text = "";
        if (Result is not null)
        {
            Result.Dispose();
            Result = null;
        }
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        if (DialogResult != DialogResult.OK)
        {
            Result?.Dispose();
            Result = null;
        }
        _txtPin.Text = "";
        _txtConfirm.Text = "";
        base.OnFormClosed(e);
    }
}
