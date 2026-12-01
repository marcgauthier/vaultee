using Vaultee.Services;

namespace Vaultee.Forms;

// Per-user installation confirmation dialog shown for /install.
public sealed class InstallForm : Form
{
    private readonly CheckBox startWithWindows;

    public bool StartWithWindows => startWithWindows.Checked;

    internal InstallForm(UserInstaller.Paths paths)
    {
        FormAppearance.Initialize(this);
        Text = "Install Vaultee";
        ClientSize = new Size(480, 440);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 5,
            Padding = new Padding(24, 18, 24, 18)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var logo = FormAppearance.CreateLogoBox(this, new Size(270, 90));
        logo.Anchor = AnchorStyles.None;
        logo.Margin = new Padding(0, 0, 0, 10);
        layout.Controls.Add(logo, 0, 0);

        var intro = new Label
        {
            Text = "Install Vaultee for the current Windows user (no administrator privileges required).",
            AutoSize = true,
            MaximumSize = new Size(424, 0),
            Margin = new Padding(0, 0, 0, 10)
        };
        layout.Controls.Add(intro, 0, 1);

        var details = new Label
        {
            Name = "InstallPaths",
            Text =
                $"Application folder:\n{paths.InstallDirectory}\n\n" +
                $"Vault data folder:\n{paths.DataDirectory}\n\n" +
                "Creates a Start Menu shortcut and registers Vaultee in Installed Apps for your user account.",
            AutoSize = true,
            MaximumSize = new Size(424, 0),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        layout.Controls.Add(details, 0, 2);

        startWithWindows = new CheckBox
        {
            Name = "StartWithWindows",
            Text = "Start Vaultee automatically when Windows starts",
            AutoSize = true,
            Checked = false,
            Margin = new Padding(0, 8, 0, 12)
        };
        layout.Controls.Add(startWithWindows, 0, 3);

        var actions = FormAppearance.Actions();
        var cancelButton = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var installButton = new Button { Text = "Install", Name = "PrimaryAction", DialogResult = DialogResult.OK };
        actions.Controls.Add(cancelButton);
        actions.Controls.Add(installButton);
        layout.Controls.Add(actions, 0, 4);

        Controls.Add(layout);
        AcceptButton = installButton;
        CancelButton = cancelButton;
    }
}
