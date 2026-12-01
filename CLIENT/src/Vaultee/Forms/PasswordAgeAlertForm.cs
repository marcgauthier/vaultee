using Vaultee.Services;

namespace Vaultee.Forms;

// Compact non-activating toast near the system tray warning about overdue/due-soon passwords.
// Shows aggregate counts only (never account names or secrets) and closes immediately on session lock.
public sealed class PasswordAgeAlertForm : Form
{
    private readonly System.Windows.Forms.Timer slideTimer = new() { Interval = 15 };
    private readonly System.Windows.Forms.Timer dismissTimer = new();
    private readonly Icon badgeIcon;
    private readonly int targetY;
    private bool hovered;

    protected override bool ShowWithoutActivation => true;

    public PasswordAgeAlertForm(
        int overdueCount,
        int dueSoonCount,
        int limitDays,
        Action onRenew,
        TimeSpan? autoDismiss = null)
    {
        FormAppearance.Initialize(this);
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        ClientSize = new Size(376, 166);
        Padding = new Padding(14, 12, 14, 12);

        badgeIcon = FormAppearance.CreateAppIcon(28);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
            Margin = Padding.Empty
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var header = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = false,
            Margin = Padding.Empty
        };
        var badge = new PictureBox
        {
            Size = new Size(24, 24),
            SizeMode = PictureBoxSizeMode.Zoom,
            Image = badgeIcon.ToBitmap(),
            BackColor = Color.Transparent,
            Margin = new Padding(0, 2, 8, 0),
            TabStop = false
        };
        Disposed += (_, _) => badge.Image?.Dispose();
        var titleFont = new Font(Font.FontFamily, 10.5f, FontStyle.Bold);
        Disposed += (_, _) => titleFont.Dispose();
        var title = new Label
        {
            Name = "AlertTitle",
            Text = "Password renewal needed",
            Font = titleFont,
            AutoSize = true,
            Margin = new Padding(0, 3, 0, 0)
        };
        header.Controls.Add(badge);
        header.Controls.Add(title);
        root.Controls.Add(header, 0, 0);

        var body = new Label
        {
            Name = "AlertMessage",
            Text = BuildMessage(overdueCount, dueSoonCount, limitDays),
            AutoSize = true,
            MaximumSize = new Size(332, 0),
            Margin = new Padding(0, 6, 0, 6),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        root.Controls.Add(body, 0, 1);

        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Margin = Padding.Empty
        };
        var dismissButton = new Button { Text = "Dismiss", AutoSize = true };
        dismissButton.Click += (_, _) => Close();
        var renewButton = new Button { Text = "Renew now…", Name = "PrimaryAction", AutoSize = true };
        renewButton.Click += (_, _) =>
        {
            Close();
            onRenew();
        };
        actions.Controls.Add(dismissButton);
        actions.Controls.Add(renewButton);
        root.Controls.Add(actions, 0, 2);
        Controls.Add(root);

        var workArea = (Screen.PrimaryScreen ?? Screen.AllScreens[0]).WorkingArea;
        int x = Math.Max(workArea.Left, workArea.Right - Width - 16);
        targetY = Math.Max(workArea.Top, workArea.Bottom - Height - 16);
        Location = new Point(x, workArea.Bottom);

        Paint += (_, e) =>
        {
            using var pen = new Pen(SystemInformation.HighContrast ? SystemColors.WindowFrame : FormAppearance.Accent, 2);
            e.Graphics.DrawRectangle(pen, 1, 1, Width - 2, Height - 2);
        };

        slideTimer.Tick += (_, _) =>
        {
            int nextY = Math.Max(targetY, Top - 24);
            Top = nextY;
            if (nextY <= targetY)
                slideTimer.Stop();
        };

        TimeSpan lifetime = autoDismiss ?? TimeSpan.FromSeconds(12);
        dismissTimer.Interval = Math.Max(50, (int)Math.Min(int.MaxValue, lifetime.TotalMilliseconds));
        dismissTimer.Tick += (_, _) =>
        {
            if (!hovered)
                Close();
        };

        void WireHover(Control control)
        {
            control.MouseEnter += (_, _) => hovered = true;
            control.MouseLeave += (_, _) => hovered = ClientRectangle.Contains(PointToClient(Cursor.Position));
            foreach (Control child in control.Controls)
                WireHover(child);
        }
        WireHover(this);

        SessionSecurity.Locked += OnSessionLocked;
        Shown += (_, _) =>
        {
            slideTimer.Start();
            dismissTimer.Start();
        };
    }

    internal int TargetTop => targetY;

    internal static string BuildMessage(int overdueCount, int dueSoonCount, int limitDays)
    {
        if (overdueCount > 0 && dueSoonCount > 0)
            return $"{overdueCount} password(s) past your {limitDays}-day limit and {dueSoonCount} due soon. Please renew them.";
        if (overdueCount > 0)
            return $"{overdueCount} password(s) past your {limitDays}-day limit. Please renew them.";
        return $"{dueSoonCount} password(s) approaching your {limitDays}-day limit. Renew soon.";
    }

    private void OnSessionLocked(object? sender, EventArgs e)
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) BeginInvoke(Close);
        else Close();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            SessionSecurity.Locked -= OnSessionLocked;
            slideTimer.Stop();
            slideTimer.Dispose();
            dismissTimer.Stop();
            dismissTimer.Dispose();
            badgeIcon.Dispose();
        }
        base.Dispose(disposing);
    }
}
