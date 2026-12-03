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

// Typed record PINs stay in locked buffers. The caller owns the accepted result.
public sealed class PinDialog : SecretForm
{
    private readonly CancellationToken _lifetime;
    private readonly CancellationToken _session;
    private readonly bool _duringUnlock;
    private readonly bool _vaultPin;
    private readonly SecurePinField _pin;
    private readonly SecurePinField? _confirm;
    private readonly Label _lblInfo = new() { AutoSize = true, MaximumSize = new System.Drawing.Size(360, 0) };
    private readonly Label _error = new() { Name = "PinError", AutoSize = true, Visible = false, AccessibleRole = AccessibleRole.Alert };
    private SecretBuffer? _result;

    internal override CancellationToken DialogLifetime => _lifetime;

    public PinDialog(PinDialogMode mode, string recordName) : this(mode, recordName, false) { }

    internal PinDialog(PinDialogMode mode, string recordName, bool vaultPin, CancellationToken? unlockAttempt = null)
    {
        _vaultPin = vaultPin;
        _duringUnlock = unlockAttempt.HasValue;
        _session = _duringUnlock ? default : SessionSecurity.OperationToken;
        _lifetime = unlockAttempt ?? BrowserDialogScope.GetLifetime();
        string pinName = vaultPin ? "Vault PIN" : "Record PIN";
        FormAppearance.Initialize(this);
        _pin = new SecurePinField(_lifetime) { Dock = DockStyle.Fill, AccessibleName = pinName };
        if (mode == PinDialogMode.Create)
            _confirm = new SecurePinField(_lifetime) { Dock = DockStyle.Fill, AccessibleName = "Confirm " + pinName.ToLowerInvariant() };
        _ = Handle; // Capture exclusion must succeed before populating secret controls.
        string name = recordName.Length <= 48 ? recordName : recordName[..48] + "…";
        Text = mode == PinDialogMode.Create ? $"Set {pinName.ToLowerInvariant()}" : $"{pinName} required";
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
        AddRow(grid, pinName + ":", _pin);
        if (_confirm is not null)
        {
            AddRow(grid, "Confirm PIN:", _confirm);
            _lblInfo.Text = $"Choose a 6-digit PIN for '{name}'. It will be asked before this record opens. " +
                "A forgotten PIN cannot be recovered — the record becomes unopenable.";
        }
        else
        {
            _lblInfo.Text = $"Enter the 6-digit PIN for '{name}'.";
        }
        if (vaultPin)
            _lblInfo.Text = mode == PinDialogMode.Create
                ? "Choose and confirm the six-digit PIN that authorizes your TPM vault key."
                : "Enter the six-digit PIN that authorizes your TPM vault key.";
        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        var btnOk = new Button { Text = "OK", Width = 90 };
        btnOk.Click += OnOk;
        if (_confirm is null)
            _pin.Completed += (_, _) => { if (!IsDisposed && !Disposing) btnOk.PerformClick(); };
        else
        {
            _pin.Completed += (_, _) => { if (!IsDisposed && !Disposing) _confirm.Focus(); };
            _confirm.Completed += (_, _) => { if (!IsDisposed && !Disposing) btnOk.PerformClick(); };
        }
        bottom.Controls.Add(btnCancel);
        bottom.Controls.Add(btnOk);

        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(_lblInfo, 0, grid.RowCount);
        grid.SetColumnSpan(_lblInfo, 2);
        grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(_error, 0, grid.RowCount);
        grid.SetColumnSpan(_error, 2);
        grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(bottom, 0, grid.RowCount);
        grid.SetColumnSpan(bottom, 2);
        Controls.Add(grid);
        FormAppearance.Heading(this,
            vaultPin ? (mode == PinDialogMode.Create ? "Set your TPM vault PIN" : "Unlock your TPM vault")
                : (mode == PinDialogMode.Create ? "Protect this item" : "Unlock this item"),
            vaultPin ? "Use the six-digit PIN for this vault." : "Use the six-digit PIN for this password or note.");
    }

    private static void AddRow(TableLayoutPanel grid, string label, Control control)
    {
        int row = grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
        grid.Controls.Add(control, 1, row);
    }

    private void OnOk(object? sender, EventArgs e)
    {
        if (_lifetime.IsCancellationRequested)
        {
            AbortSecret();
            return;
        }
        if (!_pin.IsComplete)
        {
            ShowError(_vaultPin ? "The vault PIN must be exactly 6 digits." : "The record PIN must be exactly 6 digits.", _pin);
            return;
        }
        if (_confirm is not null && !_pin.Matches(_confirm))
        {
            _confirm.Clear();
            ShowError("The two PINs do not match.", _confirm);
            return;
        }
        _result = _pin.TakePin();
        _confirm?.Clear();
        DialogResult = DialogResult.OK;
        Close();
    }

    private void ShowError(string message, SecurePinField field)
    {
        _error.Text = message;
        _error.Visible = true;
        field.Focus();
        AccessibilityNotifyClients(AccessibleEvents.SystemAlert, -1);
    }

    internal SecretBuffer? TakeResult()
    {
        SecretBuffer? result = null;
        void Transfer()
        {
            result = _result;
            _result = null;
        }
        if (DialogResult == DialogResult.OK && (_duringUnlock
                ? SessionSecurity.TryRunDuringUnlock(_lifetime, Transfer)
                : SessionSecurity.TryRunWhileCurrent(_session, () => { if (!_lifetime.IsCancellationRequested) Transfer(); })) && result is not null)
            return result;
        ClearSecretControls();
        return null;
    }

    private void ClearFields()
    {
        _pin.Clear();
        _confirm?.Clear();
    }

    protected override void ClearSecretControls()
    {
        ClearFields();
        _result?.Dispose();
        _result = null;
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        if (DialogResult == DialogResult.OK && !_lifetime.IsCancellationRequested)
            ClearFields();
        else
            ClearSecretControls();
        base.OnFormClosed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            ClearSecretControls();
            _pin.Dispose();
            _confirm?.Dispose();
        }
        base.Dispose(disposing);
    }
}
