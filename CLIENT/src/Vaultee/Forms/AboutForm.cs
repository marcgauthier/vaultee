using System.Diagnostics;

namespace Vaultee.Forms;

// Displays Vaultee logo, copyright, GPLv3 license notice, and repository link.
public sealed class AboutForm : Form
{
    internal const string HelpManualUrl = "https://github.com/marcgauthier/vaultee/blob/main/docs/MANUAL.md";

    public AboutForm()
    {
        FormAppearance.Initialize(this);
        Text = "About Vaultee — License";
        ClientSize = new Size(448, 430);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 5,
            Padding = new Padding(24, 18, 24, 16)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var logo = FormAppearance.CreateLogoBox(this, new Size(270, 90));
        logo.Anchor = AnchorStyles.None;
        logo.Margin = new Padding(0, 0, 0, 8);
        layout.Controls.Add(logo, 0, 0);

        string version = typeof(AboutForm).Assembly.GetName().Version?.ToString() ?? "1.0.0.0";
        var versionLabel = new Label
        {
            Name = "VersionLabel",
            Text = $"Vaultee {version}",
            AutoSize = true,
            Anchor = AnchorStyles.None,
            Margin = new Padding(0, 0, 0, 8)
        };
        layout.Controls.Add(versionLabel, 0, 1);

        var noticeFont = new Font(Font.FontFamily, 8.75f);
        Disposed += (_, _) => noticeFont.Dispose();
        var notice = new Label
        {
            Name = "LicenseNotice",
            Text = UnlockForm.CopyrightText + "\n\n" + UnlockForm.LicenseText,
            Font = noticeFont,
            AutoSize = true,
            TextAlign = ContentAlignment.MiddleCenter,
            Anchor = AnchorStyles.None,
            MaximumSize = new Size(390, 0),
            Margin = new Padding(0, 4, 0, 8),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        layout.Controls.Add(notice, 0, 2);

        var repoLink = new LinkLabel
        {
            Name = "RepositoryLink",
            Text = UnlockForm.RepositoryDisplay,
            Font = noticeFont,
            AutoSize = true,
            Anchor = AnchorStyles.None,
            Margin = new Padding(0, 2, 0, 12)
        };
        if (!SystemInformation.HighContrast)
        {
            var linkColor = Color.FromArgb(116, 174, 255);
            repoLink.LinkColor = linkColor;
            repoLink.VisitedLinkColor = linkColor;
            repoLink.ActiveLinkColor = FormAppearance.Ink;
        }
        repoLink.LinkClicked += (_, _) => OpenUrl(this, UnlockForm.RepositoryUrl);
        layout.Controls.Add(repoLink, 0, 3);

        var actions = FormAppearance.Actions();
        var closeButton = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        actions.Controls.Add(closeButton);
        layout.Controls.Add(actions, 0, 4);

        Controls.Add(layout);
        CancelButton = closeButton;
    }

    internal static bool TryStartProcess(string url)
    {
        try
        {
            using var _ = Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static void OpenUrl(IWin32Window owner, string url)
    {
        if (!TryStartProcess(url))
            MessageBox.Show(owner, "Unable to open the browser for " + url, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}
