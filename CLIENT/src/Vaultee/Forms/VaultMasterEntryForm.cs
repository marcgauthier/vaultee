using System.Windows.Forms;
using Vaultee.Core.Crypto;
using Vaultee.Services;

namespace Vaultee.Forms;

// 12-word vault-master entry (new-device enrollment or blob repair).
// Checksum-validated: unknown words, wrong counts and bad checksums
// stay on the form with a warning. Holds only the typed phrase; text
// is cleared from app-owned controls on close. The result transfers
// to the caller, which owns and clears it.
public sealed class VaultMasterEntryForm : SecretForm
{
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<string>? ErrorHandler { get; set; }

    private readonly SecretTextBox _txtPhrase = new()
    {
        Dock = DockStyle.Fill,
        Multiline = true,
        AcceptsReturn = true,
        ScrollBars = ScrollBars.Vertical,
        MaxLength = 512,
    };
    private readonly Label _lblInfo = new() { AutoSize = true, MaximumSize = new System.Drawing.Size(420, 0) };

    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    public SecretBuffer? Result
    {
        get; set;
    }

    private readonly CancellationToken? unlockAttempt;
    internal override CancellationToken DialogLifetime => unlockAttempt ?? base.DialogLifetime;

    public VaultMasterEntryForm() : this(null, false) { }

    internal VaultMasterEntryForm(CancellationToken? unlockAttempt, bool authorizeRecovery, string secretLabel = "recovery phrase")
    {
        this.unlockAttempt = unlockAttempt;
        FormAppearance.Initialize(this);
        _ = Handle; // Capture exclusion must succeed before populating secret controls.
        Text = "Vault master required";
        _txtPhrase.AccessibleName = char.ToUpperInvariant(secretLabel[0]) + secretLabel[1..];
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(480, 360);
        MinimizeBox = false;
        MaximizeBox = false;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            Padding = new Padding(24, 12, 24, 20),
        };
        _lblInfo.Text = authorizeRecovery
            ? "The enrolled signing key could not authorize this action. Enter the current local vault's 12-word recovery phrase to authorize recovery, or cancel."
            : $"Enter the 12-word {secretLabel} for the vault you are importing.";
        grid.Controls.Add(_lblInfo, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(_txtPhrase, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "OK", Width = 90 };
        btnOk.Click += OnOk;
        bottom.Controls.Add(btnCancel);
        bottom.Controls.Add(btnOk);
        grid.Controls.Add(bottom, 0, grid.RowCount++);
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(grid);
        FormAppearance.Heading(this, authorizeRecovery ? "Authorize vault recovery" : "Restore your vault", $"Enter your {secretLabel} to continue.");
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
        SecretBuffer entropy;
        try
        {
            entropy = VaultMnemonic.ToEntropy(_txtPhrase.Text);
        }
        catch (VaultFormatException ex)
        {
            NotifyError(ex.Message);
            return;
        }
        try
        {
            Result = entropy;
        }
        catch
        {
            entropy.Dispose();
            Result = null;
            throw;
        }
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void ClearSecretControls()
    {
        _txtPhrase.Text = "";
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
        _txtPhrase.Text = "";
        base.OnFormClosed(e);
    }
}
