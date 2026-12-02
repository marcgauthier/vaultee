using Vaultee.Core.Crypto;
using Vaultee.Services;

namespace Vaultee.Forms;

// Export-password entry for portable vault files. Creation mode asks
// twice and enforces the minimum length; entry mode asks once. Holds
// only the typed password; text is cleared from app-owned controls on
// close. The result transfers to the caller, which owns and clears it.
public sealed class ExportPasswordForm : SecretForm
{
    public const int MinPasswordLength = 12;
    private const int MaxPasswordLength = 128;

    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<string>? ErrorHandler { get; set; }

    private readonly SecretTextBox _txtFirst = new()
    {
        Dock = DockStyle.Fill,
        UseSystemPasswordChar = true,
        MaxLength = MaxPasswordLength,
    };
    private readonly SecretTextBox _txtSecond = new()
    {
        Dock = DockStyle.Fill,
        UseSystemPasswordChar = true,
        MaxLength = MaxPasswordLength,
    };
    private readonly bool _requireConfirmation;

    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public SecretBuffer? Result
    {
        get; set;
    }

    private readonly int _minLength;

    public ExportPasswordForm(bool requireConfirmation, int minLength = MinPasswordLength)
    {
        _minLength = Math.Clamp(minLength, MinPasswordLength, MaxPasswordLength);
        _requireConfirmation = requireConfirmation;
        FormAppearance.Initialize(this);
        _ = Handle; // Capture exclusion must succeed before populating secret controls.
        Text = "Export password";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(480, requireConfirmation ? 300 : 240);
        MinimizeBox = false;
        MaximizeBox = false;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            Padding = new Padding(24, 12, 24, 20),
        };
        grid.Controls.Add(new Label
        {
            Text = requireConfirmation
                ? $"Choose an export password of at least {_minLength} characters. It protects the portable file until it is imported and deleted."
                : "Enter the export password for the portable file you are importing.",
            AutoSize = true,
            MaximumSize = new Size(420, 0),
        }, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _txtFirst.AccessibleName = "Export password";
        grid.Controls.Add(_txtFirst, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        if (requireConfirmation)
        {
            _txtSecond.AccessibleName = "Confirm export password";
            grid.Controls.Add(_txtSecond, 0, grid.RowCount++);
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        }

        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "OK", Width = 90 };
        btnOk.Click += OnOk;
        bottom.Controls.Add(btnCancel);
        bottom.Controls.Add(btnOk);
        grid.Controls.Add(bottom, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(grid);
        FormAppearance.Heading(this, requireConfirmation ? "Protect the portable file" : "Open the portable file",
            requireConfirmation ? "Type the password twice." : "Type the password once.");
    }

    private void NotifyError(string message)
    {
        if (ErrorHandler is null)
            MessageBox.Show(this, message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        else
            ErrorHandler(message);
    }

    private void OnOk(object? sender, EventArgs e)
    {
        DialogLifetime.ThrowIfCancellationRequested();
        if (_requireConfirmation && _txtFirst.Text.Length < _minLength)
        {
            NotifyError($"The export password must be at least {_minLength} characters.");
            return;
        }
        if (_requireConfirmation && _txtFirst.Text != _txtSecond.Text)
        {
            NotifyError("The two passwords do not match.");
            return;
        }
        SecretBuffer result = SecretBuffer.FromText(_txtFirst.Text);
        try
        {
            Result = result;
        }
        catch
        {
            result.Dispose();
            Result = null;
            throw;
        }
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void ClearSecretControls()
    {
        _txtFirst.Text = "";
        _txtSecond.Text = "";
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
        _txtFirst.Text = "";
        _txtSecond.Text = "";
        base.OnFormClosed(e);
    }
}
