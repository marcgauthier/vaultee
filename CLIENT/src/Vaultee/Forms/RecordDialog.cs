using System.Drawing;
using System.Text;
using System.Windows.Forms;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;

using Vaultee.Services;

namespace Vaultee.Forms;

public enum RecordMode
{
    Add,
    Edit,
    View,
}

// Add / replace / view dialog for one password record. Holds only the
// selected record's secrets; text is cleared from app-owned controls on
// close. The result is caller-owned sealed input, cleared after staging.
public sealed class RecordDialog : SecretForm
{
    private readonly RecordMode _mode;
    private readonly bool _note;
    private readonly SecretRecord? _original;
    private readonly byte[] _originalPasswordHash;
    private readonly ClipboardService _clipboard;
    private readonly int _defaultLength;
    private readonly AccountMfaFields? _mfa;

    private readonly SecretTextBox _txtName = new() { Dock = DockStyle.Fill };
    private readonly SecretTextBox _txtUrl = new() { Dock = DockStyle.Fill };
    private readonly SecretTextBox _txtUser = new() { Dock = DockStyle.Fill };
    private readonly SecretTextBox _txtPass = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true };
    private readonly SecretTextBox _txtNotes = new() { Dock = DockStyle.Fill, Multiline = true, AcceptsReturn = true, Height = 60 };
    // Plain box: tags are organizational metadata shown in the
    // sidebar, not secrets, so copy/paste stays available.
    private readonly TextBox _txtTags = new() { Dock = DockStyle.Fill };
    // Age-reminder limit for this credential (password records
    // only): policy default, never remind, or a custom day count.
    // Plain controls: the limit is signed metadata, not a secret.
    private readonly ComboBox _cboLimit = new() { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly NumericUpDown _numLimit = new() { Minimum = 1, Maximum = 3650, Width = 90, Visible = false };
    private readonly Button _btnShow = new() { Text = "Show", Name = "InlineAction", Width = 62, AccessibleName = "Show password" };
    private readonly System.Windows.Forms.Timer _hideTimer = new();
    private bool _passwordVisible;
    private readonly Label _lblInfo = new() { AutoSize = true };
    private readonly Button _btnOk = new() { Text = "OK", DialogResult = DialogResult.None, Width = 90 };

    public SecretInput? Result
    {
        get; private set;
    }

    public RecordDialog(RecordMode mode, SecretRecord? record, ClipboardService clipboard, int defaultLength, bool secureNote = false, int revealSeconds = 15, int policyMaxAgeDays = PasswordAgeReport.DefaultMaxAgeDays)
        : this(mode, record, clipboard, defaultLength, secureNote, revealSeconds, false, policyMaxAgeDays)
    {
    }

    internal RecordDialog(RecordMode mode, SecretRecord? record, ClipboardService clipboard, int defaultLength,
        bool secureNote, int revealSeconds, bool hasCompromisedSigner, int policyMaxAgeDays = PasswordAgeReport.DefaultMaxAgeDays)
        : this(mode, record, clipboard, defaultLength, secureNote, TimeSpan.FromSeconds(Math.Clamp(revealSeconds, 1, 300)), hasCompromisedSigner, policyMaxAgeDays)
    {
    }

    internal RecordDialog(RecordMode mode, SecretRecord? record, ClipboardService clipboard, int defaultLength,
        bool secureNote, TimeSpan revealTimeout, bool hasCompromisedSigner = false, int policyMaxAgeDays = PasswordAgeReport.DefaultMaxAgeDays)
    {
        FormAppearance.Initialize(this);
        _hideTimer.Interval = Math.Max(1, (int)Math.Min(int.MaxValue, Math.Ceiling(revealTimeout.TotalMilliseconds)));
        _hideTimer.Tick += (_, _) => HidePassword();
        _note = secureNote || record?.IsSecureNote == true;
        _txtName.AccessibleName = "Name";
        _txtUrl.AccessibleName = "App/URL";
        _txtUser.AccessibleName = "Username";
        _txtPass.AccessibleName = _note ? "Title" : "Password";
        _txtNotes.AccessibleName = _note ? "Content" : "Notes";
        _txtTags.AccessibleName = "Tags";
        _cboLimit.AccessibleName = "Change limit";
        _numLimit.AccessibleName = "Custom limit (days)";
        int policy = Math.Clamp(policyMaxAgeDays, 1, 3650);
        _cboLimit.Items.Add($"Use policy default ({policy} days)");
        _cboLimit.Items.Add("Never remind");
        _cboLimit.Items.Add("Custom…");
        _cboLimit.SelectedIndex = 0;
        _cboLimit.SelectedIndexChanged += (_, _) => _numLimit.Visible = _cboLimit.SelectedIndex == 2;
        _mode = mode;
        _original = record;
        _originalPasswordHash = record is null ? Array.Empty<byte>() : System.Security.Cryptography.SHA256.HashData(record.PasswordUtf8.Span);
        _ = Handle; // Capture exclusion must succeed before populating secret controls.
        _clipboard = clipboard;
        _defaultLength = defaultLength;

        Text = mode switch
        {
            RecordMode.Add => "Add password",
            RecordMode.Edit => "Replace password",
            _ => "View password",
        };
        if (_note)
            Text = mode == RecordMode.Add ? "Add secure note" : mode == RecordMode.Edit ? "Edit secure note" : "View secure note";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(576, (_note ? 480 : 720) + 34 + (hasCompromisedSigner ? 52 : 0));
        MinimizeBox = false;
        MaximizeBox = false;

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            ColumnCount = 2,
            Padding = new Padding(24, 12, 24, 20),
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        if (hasCompromisedSigner)
        {
            bool highContrast = SystemInformation.HighContrast;
            var warning = new Label
            {
                Name = "CompromisedSignerWarning",
                Text = "Signing key marked compromised. This saved copy matches the one retained when the key was revoked.",
                AutoSize = true,
                Dock = DockStyle.Fill,
                MaximumSize = new Size(512, 0),
                Padding = new Padding(8),
                Margin = new Padding(0, 0, 0, 8),
                ForeColor = highContrast ? SystemColors.InfoText : Color.FromArgb(255, 220, 120),
                BackColor = highContrast ? SystemColors.Info : Color.FromArgb(65, 48, 12)
            };
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            grid.Controls.Add(warning, 0, grid.RowCount++);
            grid.SetColumnSpan(warning, 2);
        }

        var btnCopy = new Button { Text = "Copy", Name = _note ? "" : "InlineAction", Width = 62 };
        btnCopy.Click += (sender, args) => _clipboard.Copy(_note ? _txtNotes.Text : _txtPass.Text);
        var btnGenerate = new Button { Text = "Generate…", Name = "InlineAction", Width = 84 };
        btnGenerate.Click += OnGenerate;
        _btnShow.Click += (s, e) =>
        {
            if (_passwordVisible)
            {
                HidePassword();
                return;
            }
            _passwordVisible = true;
            SessionSecurity.RequireUnlocked();
            _txtPass.UseSystemPasswordChar = false;
            _btnShow.Text = "Hide";
            _btnShow.AccessibleName = "Hide password";
            _hideTimer.Stop();
            _hideTimer.Start();
        };
        var passwordRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 4, Margin = Padding.Empty
        };
        passwordRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        passwordRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        passwordRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        passwordRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        if (!_note)
        {
            passwordRow.Controls.Add(_txtPass, 0, 0);
            if (mode != RecordMode.View) passwordRow.Controls.Add(btnGenerate, 1, 0);
            passwordRow.Controls.Add(_btnShow, 2, 0);
            passwordRow.Controls.Add(btnCopy, 3, 0);
        }

        int notesRow;
        if (_note)
        {
            _txtName.Text = "Secure note";
            _txtPass.UseSystemPasswordChar = false;
            _txtNotes.Height = 180;
            AddRow(grid, "Title:", _txtPass);
            AddRow(grid, "Content:", _txtNotes);
            notesRow = grid.RowCount - 1;
            AddRow(grid, "Tags:", _txtTags);
        }
        else
        {
            AddRow(grid, "Name:", _txtName);
            AddRow(grid, "App/URL:", _txtUrl);
            AddRow(grid, "Username:", _txtUser);
            AddRow(grid, "Password:", passwordRow);
            _mfa = new AccountMfaFields(record?.Mfa, mode == RecordMode.View);
            AddRow(grid, "Account MFA", _mfa);
            AddRow(grid, "Notes:", _txtNotes);
            notesRow = grid.RowCount - 1;
            AddRow(grid, "Tags:", _txtTags);
            var limitRow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = Padding.Empty };
            _cboLimit.Width = 240;
            limitRow.Controls.Add(_cboLimit);
            limitRow.Controls.Add(_numLimit);
            AddRow(grid, "Change limit:", limitRow);
        }

        var bottom = FormAppearance.Actions();
        var btnCancel = new Button { Text = mode == RecordMode.View ? "Close" : "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
        bottom.Controls.Add(btnCancel);
        if (mode != RecordMode.View)
        {
            bottom.Controls.Add(_btnOk);
            _btnOk.Click += OnOk;
        }
        if (_note) bottom.Controls.Add(btnCopy);

        _txtNotes.ScrollBars = ScrollBars.Vertical;
        _txtNotes.MinimumSize = new Size(0, 96);
        grid.RowStyles[notesRow] = new RowStyle(SizeType.Percent, 100);
        _lblInfo.Visible = record is not null;
        _lblInfo.ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted;
        int infoRow = grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(_lblInfo, 0, infoRow);
        grid.SetColumnSpan(_lblInfo, 2);
        int actionRow = grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(bottom, 0, actionRow);
        grid.SetColumnSpan(bottom, 2);
        Controls.Add(grid);
        FormAppearance.Heading(this, _note ? "Secure note" : "Password details",
            mode == RecordMode.View ? "View this item and copy what you need." : "Keep your sign-in details together in your vault.");

        if (record is not null)
        {
            _txtName.Text = record.Name;
            _txtUrl.Text = record.Url;
            _txtUser.Text = record.Username;
            _txtPass.Text = record.PasswordString();
            _txtNotes.Text = record.NotesString();
            _txtTags.Text = TagNames.Join(record.Tags);
            _lblInfo.Text = $"Created {record.Created:yyyy-MM-dd} · " +
                $"Password changed {record.PasswordChanged:yyyy-MM-dd}";
            _cboLimit.SelectedIndex = record.PasswordMaxAgeDays switch { 0 => 1, > 0 => 2, _ => 0 };
            if (record.PasswordMaxAgeDays is > 0 and int custom)
                _numLimit.Value = Math.Clamp(custom, 1, 3650);
        }
        if (mode == RecordMode.View)
        {
            _txtName.ReadOnly = true;
            _txtUrl.ReadOnly = true;
            _txtUser.ReadOnly = true;
            _txtPass.ReadOnly = true;
            _txtNotes.ReadOnly = true;
            _txtTags.ReadOnly = true;
            _cboLimit.Enabled = false;
            _numLimit.Enabled = false;
            // The numeric limit keeps an inner edit box: mark it
            // read-only so View mode exposes no editable text.
            foreach (var inner in _numLimit.Controls.OfType<TextBox>())
                inner.ReadOnly = true;
        }
    }

    private static void AddRow(TableLayoutPanel grid, string label, Control control)
    {
        int row = grid.RowCount++;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
        grid.Controls.Add(control, 1, row);
    }

    private void OnGenerate(object? sender, EventArgs e)
    {
        using var dlg = new GenerateDialog(_clipboard, _defaultLength);
        if (dlg.ShowDialog(this) == DialogResult.OK && dlg.GeneratedPassword is not null)
        {
            _txtPass.Text = dlg.GeneratedPassword;
        }
    }

    private void OnOk(object? sender, EventArgs e)
    {
        if (_note && string.IsNullOrWhiteSpace(_txtNotes.Text))
        {
            MessageBox.Show(this, "Note content is required.");
            return;
        }
        if (string.IsNullOrWhiteSpace(_txtName.Text))
        {
            MessageBox.Show(this, "Name is required.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        if (_txtPass.Text.Length == 0)
        {
            MessageBox.Show(this, _note ? "Title is required." : "Password is required.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        List<string> tags;
        try
        {
            tags = TagNames.Parse(_txtTags.Text);
        }
        catch (ArgumentException)
        {
            MessageBox.Show(this, "Tags are too long or too many. Use comma-separated names up to 1024 characters each, at most 128 tags.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        SessionSecurity.RequireUnlocked();
        if (!ConfirmPasswordHealth())
            return;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var entered = Vaultee.Core.Crypto.SecretBuffer.FromText(_txtPass.Text);
        byte[] digest = System.Security.Cryptography.SHA256.HashData(entered.Span);
        bool passwordChanged = _mode == RecordMode.Add || _original is null || !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(digest, _originalPasswordHash);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(digest);
        var result = new SecretInput
        {
            IsSecureNote = _note,
            RecordId = _original?.RecordId ?? Guid.NewGuid().ToString("N"),
            Name = _txtName.Text.Trim(),
            Url = _txtUrl.Text.Trim(),
            Username = _txtUser.Text,
            Tags = tags,
            Created = _original?.Created ?? now,
            PasswordChanged = passwordChanged ? now : _original!.PasswordChanged,
            Modified = now,
            PasswordMaxAgeDays = _note ? null : _cboLimit.SelectedIndex switch { 1 => 0, 2 => (int)_numLimit.Value, _ => (int?)null },
        };
        try
        {
            result.PasswordUtf8 = entered.Clone();
            result.NotesUtf8 = Vaultee.Core.Crypto.SecretBuffer.FromText(_txtNotes.Text);
            _mfa?.SaveTo(result.Mfa);
            if (!TryAttachPin(result))
            {
                result.Clear();
                return;
            }
            Result = result;
        }
        catch { result.Clear(); throw; }
        DialogResult = DialogResult.OK;
        Close();
    }

    // Advisory weak-password check for new or changed passwords
    // (password records only). Returns false to keep the dialog
    // open for editing. Never blocks saving: the user can always
    // save anyway, since some accounts cannot be changed at once.
    private bool ConfirmPasswordHealth()
    {
        if (_note)
            return true;
        while (true)
        {
            if (!PasswordChangedFromOriginal(_txtPass.Text))
                return true;
            var health = PasswordHealth.Evaluate(
                _txtPass.Text, _txtName.Text.Trim(), _txtUrl.Text.Trim(), _txtUser.Text);
            if (health.Quality >= PasswordQuality.Good)
                return true;
            using var warn = new PasswordHealthDialog(health);
            var choice = warn.ShowDialog(this);
            if (choice == DialogResult.Cancel)
                return false;
            if (choice == DialogResult.OK)
                return true;
            using var generator = new GenerateDialog(_clipboard, _defaultLength);
            if (generator.ShowDialog(this) != DialogResult.OK || generator.GeneratedPassword is null)
                return false;
            _txtPass.Text = generator.GeneratedPassword;
        }
    }

    private bool PasswordChangedFromOriginal(string text)
    {
        if (_mode == RecordMode.Add || _original is null)
            return true;
        using var candidate = SecretBuffer.FromText(text);
        byte[] digest = System.Security.Cryptography.SHA256.HashData(candidate.Span);
        try
        {
            return !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(digest, _originalPasswordHash);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(digest);
        }
    }

    // PIN binding for the new seal: edits of PIN-bound records reuse
    // the opening PIN silently; new records and edits of legacy
    // card-only records ask for a fresh PIN, typed twice.
    private bool TryAttachPin(SecretInput result)
    {
        if (_original?.PinUtf8.Length == RecordPin.Length)
        {
            result.PinUtf8 = _original.PinUtf8.Clone();
            return true;
        }
        using var pinDlg = new PinDialog(PinDialogMode.Create, _txtName.Text.Trim());
        if (pinDlg.ShowDialog(this) != DialogResult.OK || pinDlg.TakeResult() is not { } pin)
        {
            return false;
        }
        result.PinUtf8 = pin;
        return true;
    }

    private void HidePassword()
    {
        _hideTimer.Stop();
        _passwordVisible = false;
        _txtPass.UseSystemPasswordChar = !_note;
        _btnShow.Text = "Show";
        _btnShow.AccessibleName = "Show password";
    }

    protected override void ClearSecretControls()
    {
        HidePassword();
        _txtPass.Text = "";
        _txtNotes.Text = "";
        _mfa?.ClearHints();
        Result?.Clear();
        Result = null;
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        HidePassword();
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_originalPasswordHash);
        if (DialogResult != DialogResult.OK)
        {
            Result?.Clear();
            Result = null;
        }
        _txtPass.Text = "";
        _txtNotes.Text = "";
        _mfa?.ClearHints();
        base.OnFormClosed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _mfa?.ClearHints();
            _hideTimer.Stop();
            _hideTimer.Dispose();
        }
        base.Dispose(disposing);
    }
}
