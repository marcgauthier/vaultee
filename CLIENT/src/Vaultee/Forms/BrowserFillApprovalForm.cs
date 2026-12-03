using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Vaultee.BrowserProtocol;
using Vaultee.Services;

namespace Vaultee.Forms;

// Prepared for the reviewed fill dispatcher. No browser command opens this form.
internal sealed class BrowserFillApprovalForm : SecretForm
{
    private readonly CancellationTokenSource expiration;
    private readonly CancellationTokenSource lifetime;
    private readonly List<TextBox> details = [];
    private readonly Button allow = new() { Text = "Allow fill", Name = "AllowFill" };
    private readonly Button cancel = new() { Text = "Cancel", DialogResult = DialogResult.Cancel };
    internal bool Approved { get; private set; }
    internal override CancellationToken DialogLifetime => lifetime.Token;

    internal BrowserFillApprovalForm(BrowserLoginApproval approval, string profileLabel, string extensionId,
        CancellationToken operation, TimeProvider? clock = null)
    {
        if (string.IsNullOrEmpty(approval.ClaimedOrigin) ||
            BrowserOrigin.FromUrl(approval.ClaimedOrigin) != approval.ClaimedOrigin ||
            extensionId.Length != 32 || extensionId.Any(ch => ch is < 'a' or > 'p') ||
            string.IsNullOrWhiteSpace(profileLabel))
            throw new InvalidDataException("Invalid browser fill approval context.");
        RequireText(profileLabel, 128, rejectFormat: true);
        RequireText(approval.Name, 256);
        RequireText(approval.Username, 1024);
        var session = SessionSecurity.OperationToken;
        operation.ThrowIfCancellationRequested();
        expiration = new CancellationTokenSource(TimeSpan.FromMinutes(2), clock ?? TimeProvider.System);
        lifetime = CancellationTokenSource.CreateLinkedTokenSource(session, operation, expiration.Token);

        FormAppearance.Initialize(this);
        Text = "Vaultee — Approve website fill";
        ClientSize = new Size(664, 528);
        ShowInTaskbar = false;
        MaximizeBox = false;
        MinimizeBox = false;
        var body = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false,
            AutoScroll = true, Padding = new Padding(20),
        };
        AddDetail(body, "Website claimed by paired browser", approval.ClaimedOrigin);
        AddDetail(body, "Browser profile (user label)", profileLabel);
        AddDetail(body, "Extension ID", extensionId);
        AddDetail(body, "Credential", DisplayText(approval.Name));
        AddDetail(body, "Username", DisplayText(approval.Username));
        body.Controls.Add(new Label
        {
            Text = "Verify the website before approving. Vaultee will require the existing record authorization. The website can read filled values.",
            AutoSize = true, MaximumSize = new Size(608, 0), UseMnemonic = false,
        });
        var actions = FormAppearance.Actions();
        actions.Controls.AddRange([allow, cancel]);
        body.Controls.Add(actions);
        Controls.Add(body);
        CancelButton = cancel;
        allow.Click += (_, _) =>
        {
            if (lifetime.IsCancellationRequested || SessionSecurity.IsLocked) { AbortSecret(); return; }
            Approved = true;
            DialogResult = DialogResult.OK;
            Close();
        };
        Shown += (_, _) => cancel.Focus();
    }

    // The owner must already be foreground. Do not steal focus from a browser
    // or bypass Windows foreground restrictions to solicit approval.
    internal static bool Confirm(Form owner, BrowserLoginApproval approval, string profileLabel,
        string extensionId, CancellationToken operation)
    {
        if (!owner.IsHandleCreated || owner.IsDisposed || owner.InvokeRequired || !owner.Visible ||
            owner.WindowState == FormWindowState.Minimized || !owner.ContainsFocus ||
            GetForegroundWindow() == IntPtr.Zero ||
            GetAncestor(GetForegroundWindow(), 3) != GetAncestor(owner.Handle, 3))
            throw new InvalidOperationException("Bring Vaultee forward to review the browser fill.");
        using var dialog = new BrowserFillApprovalForm(approval, profileLabel, extensionId, operation);
        var result = dialog.ShowDialog(owner);
        dialog.lifetime.Token.ThrowIfCancellationRequested();
        SessionSecurity.RequireUnlocked();
        return result == DialogResult.OK && dialog.Approved;
    }

    private void AddDetail(FlowLayoutPanel body, string caption, string value)
    {
        body.Controls.Add(new Label { Text = caption, AutoSize = true, UseMnemonic = false });
        var field = new TextBox
        {
            Text = value, ReadOnly = true, Width = 608, AccessibleName = caption,
            RightToLeft = RightToLeft.No,
        };
        details.Add(field);
        body.Controls.Add(field);
    }

    private static void RequireText(string text, int maxBytes, bool rejectFormat = false)
    {
        if (new UTF8Encoding(false, true).GetByteCount(text) > maxBytes ||
            text.EnumerateRunes().Any(rune => Rune.GetUnicodeCategory(rune) == UnicodeCategory.Control ||
                rejectFormat && Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format))
            throw new InvalidDataException("Invalid browser fill approval text.");
    }

    private static string DisplayText(string text)
    {
        var output = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes())
            if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format || rune.Value is 0x2028 or 0x2029)
                output.Append("\\u{").Append(rune.Value.ToString("X", CultureInfo.InvariantCulture)).Append('}');
            else output.Append(rune.ToString());
        return output.ToString();
    }

    protected override void ClearSecretControls()
    {
        Approved = false;
        ClearDetails();
    }

    private void ClearDetails()
    {
        foreach (var field in details) field.Clear();
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        ClearDetails();
        base.OnFormClosed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Approved = false;
            ClearDetails();
            lifetime.Dispose();
            expiration.Dispose();
        }
        base.Dispose(disposing);
    }

    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
}
