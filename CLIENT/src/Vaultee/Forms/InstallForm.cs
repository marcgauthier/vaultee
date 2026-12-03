using Vaultee.Services;

namespace Vaultee.Forms;

// Machine-wide installation confirmation dialog shown for /install.
// Requires elevation (checked before this dialog opens).
public sealed class InstallForm : Form
{
    private readonly CheckBox startWithWindows;
    private readonly CheckBox removeLegacy;
    private readonly CheckBox configureCfa;

    public bool StartWithWindows => startWithWindows.Checked;
    public bool RemoveLegacy => removeLegacy.Visible && removeLegacy.Checked;
    public bool ConfigureCfa => configureCfa.Enabled && configureCfa.Checked;

    internal InstallForm(UserInstaller.Paths paths, bool legacyDetected, bool cfaAvailable)
    {
        FormAppearance.Initialize(this);
        Text = "Install Vaultee";
        ClientSize = new Size(480, 580);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 7,
            Padding = new Padding(24, 18, 24, 18)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var logo = FormAppearance.CreateLogoBox(this, new Size(270, 90));
        logo.Anchor = AnchorStyles.None;
        logo.Margin = new Padding(0, 0, 0, 10);
        layout.Controls.Add(logo, 0, 0);

        var intro = new Label
        {
            Text = "Install Vaultee for all users on this computer (administrator privileges required).",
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
                $"Vault data stays per user under their own profile.\n\n" +
                "Creates a Start Menu shortcut for all users and registers Vaultee in Installed Apps.",
            AutoSize = true,
            MaximumSize = new Size(424, 0),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        layout.Controls.Add(details, 0, 2);

        removeLegacy = new CheckBox
        {
            Name = "RemoveLegacy",
            Text = "Remove the previous per-user install (vault data is preserved)",
            AutoSize = true,
            Checked = true,
            Visible = legacyDetected,
            Margin = new Padding(0, 8, 0, 4)
        };
        layout.Controls.Add(removeLegacy, 0, 3);

        startWithWindows = new CheckBox
        {
            Name = "StartWithWindows",
            Text = "Start Vaultee automatically when Windows starts (all users)",
            AutoSize = true,
            Checked = false,
            Margin = new Padding(0, 8, 0, 4)
        };
        layout.Controls.Add(startWithWindows, 0, 4);

        configureCfa = new CheckBox
        {
            Name = "ConfigureCfa",
            Text = "Protect my vault folder with Controlled Folder Access",
            AutoSize = true,
            Checked = false,
            Enabled = cfaAvailable,
            Margin = new Padding(0, 4, 0, 0)
        };
        var cfaNote = new Label
        {
            Name = "CfaNote",
            Text = cfaAvailable
                ? $"Adds {paths.DataDirectory} to protected folders, allows this app, and turns enforcement on if it is off."
                : "Unavailable: Windows Defender is not managing Controlled Folder Access on this device.",
            AutoSize = true,
            MaximumSize = new Size(424, 0),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted,
            Margin = new Padding(20, 0, 0, 12)
        };
        var cfaBlock = new TableLayoutPanel { ColumnCount = 1, AutoSize = true, Dock = DockStyle.Fill };
        cfaBlock.Controls.Add(configureCfa);
        cfaBlock.Controls.Add(cfaNote);
        layout.Controls.Add(cfaBlock, 0, 5);

        var actions = FormAppearance.Actions();
        var cancelButton = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var installButton = new Button { Text = "Install", Name = "PrimaryAction", DialogResult = DialogResult.OK };
        actions.Controls.Add(cancelButton);
        actions.Controls.Add(installButton);
        layout.Controls.Add(actions, 0, 6);

        Controls.Add(layout);
        AcceptButton = installButton;
        CancelButton = cancelButton;
    }
}
