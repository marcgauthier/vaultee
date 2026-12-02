using System.Drawing;
using System.Text;
using System.Windows.Forms;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;

namespace Vaultee.Forms;

internal sealed class AccountMfaFields : TableLayoutPanel
{
    private readonly ComboBox status = new()
    {
        Name = "MfaStatus", AccessibleName = "Account MFA status",
        DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill
    };
    private readonly TableLayoutPanel methods = new()
    {
        Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Margin = Padding.Empty
    };
    private readonly Panel details = new() { Dock = DockStyle.Fill, AutoScroll = true, Height = 158 };
    private readonly Dictionary<MfaMethod, (CheckBox Selected, SecretTextBox Hint)> fields = new();

    internal AccountMfaFields(AccountMfa? saved, bool readOnly)
    {
        AutoSize = true;
        Dock = DockStyle.Fill;
        ColumnCount = 1;
        ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        status.Items.AddRange(["Unknown", "Not enabled", "Enabled"]);
        status.SelectedIndex = (int)(saved?.Status ?? MfaStatus.Unknown);
        status.Enabled = !readOnly;
        Controls.Add(status, 0, 0);
        Controls.Add(details, 0, 1);
        details.Controls.Add(methods);
        methods.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        methods.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        AddMethod(MfaMethod.Sms, "Text message (SMS)", "e.g. ends in 1234", saved, readOnly);
        AddMethod(MfaMethod.PhoneCall, "Phone call", "e.g. work phone", saved, readOnly);
        AddMethod(MfaMethod.Email, "Email", "e.g. j•••@example.com", saved, readOnly);
        AddMethod(MfaMethod.AuthenticatorApp, "Authenticator app", "e.g. Google Authenticator on work phone", saved, readOnly);
        AddMethod(MfaMethod.SecurityKey, "Security key", "e.g. spare key in safe", saved, readOnly);
        AddMethod(MfaMethod.Other, "Other", "Optional identifying hint", saved, readOnly);
        bool hasSavedMethods = fields.Values.Any(field => field.Selected.Checked);
        if (readOnly && !hasSavedMethods)
            details.Controls.Add(new Label { Text = "No methods recorded.", Dock = DockStyle.Top });
        if (!readOnly)
        {
            var hintHelp = new Label
            {
                Text = "Use identifying hints only. Keep setup and recovery codes separate.",
                AutoSize = true, Dock = DockStyle.Fill
            };
            methods.Controls.Add(hintHelp, 0, methods.RowCount);
            methods.SetColumnSpan(hintHelp, 2);
        }
        details.Visible = status.SelectedIndex == (int)MfaStatus.Enabled;
        status.SelectedIndexChanged += (_, _) => details.Visible = status.SelectedIndex == (int)MfaStatus.Enabled;
    }

    private void AddMethod(MfaMethod method, string label, string placeholder, AccountMfa? saved, bool readOnly)
    {
        bool selected = saved?.Methods.Contains(method) == true;
        if (readOnly && !selected)
            return;
        var check = new CheckBox
        {
            Text = label, Name = $"MfaMethod{method}", AutoSize = true,
            Anchor = AnchorStyles.Left, Checked = selected, Enabled = !readOnly
        };
        var hint = new SecretTextBox
        {
            Name = $"MfaHint{method}", AccessibleName = $"{label} hint",
            PlaceholderText = readOnly ? "" : placeholder, MaxLength = AccountMfa.MaxHintLength,
            Dock = DockStyle.Fill, ReadOnly = readOnly, Enabled = selected
        };
        if (selected)
            hint.Text = Encoding.UTF8.GetString(saved!.HintUtf8(method));
        check.CheckedChanged += (_, _) => hint.Enabled = check.Checked;
        int row = methods.RowCount++;
        methods.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        methods.Controls.Add(check, 0, row);
        methods.Controls.Add(hint, 1, row);
        fields.Add(method, (check, hint));
    }

    internal void SaveTo(AccountMfa destination)
    {
        destination.Status = (MfaStatus)status.SelectedIndex;
        if (destination.Status != MfaStatus.Enabled)
            return;
        foreach (var (method, field) in fields)
        {
            if (!field.Selected.Checked)
                continue;
            using var hint = SecretBuffer.FromText(field.Hint.Text.Trim());
            destination.Add(method, hint.Span);
        }
    }

    internal void ClearHints()
    {
        foreach (var field in fields.Values)
            field.Hint.Clear();
    }
}
