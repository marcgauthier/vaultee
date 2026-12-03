using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Services;

namespace Vaultee.Forms;
public sealed class SettingsForm : Form
{
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<string>? ErrorHandler { get; set; }

    public SettingsForm(AppController controller) : this(controller, LoginHelper.SetLaunchAtLogin)
    {
    }

    internal SettingsForm(AppController controller, Action<bool> setLaunchAtLogin)
    {
        FormAppearance.Initialize(this);
        Text = "Certificates and preferences";
        ClientSize = new Size(656, 560);
        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            AutoScroll = true,
            Padding = new Padding(24, 12, 24, 20)
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 235));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.RowCount = 11;
        for (int row = 0; row < 11; row++) grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(grid);
        FormAppearance.Heading(this, "Certificates & preferences", "Choose your vault certificates and how Vaultee locks.");
        var certificates = controller.AvailableCertificates();
        ComboBox Pick(string label, string? selected, Func<X509Certificate2, bool> filter, bool retainMissing = false)
        {
            var box = new ComboBox
            {
                AccessibleName = label,
                Dock = DockStyle.Fill,
                DropDownStyle = ComboBoxStyle.DropDownList,
                DisplayMember = "Text",
                ValueMember = "Id"
            };
            box.Items.Add(new Item("None", null));
            foreach (var cert in certificates)
                if (filter(cert))
                {
                    box.Items.Add(new Item(CertificateSelector.DisplayName(cert), cert.Thumbprint));
                }

            box.SelectedIndex = 0;
            for (int i = 0; i < box.Items.Count; i++)
                if (((Item)box.Items[i]!).Id == selected)
                    box.SelectedIndex = i;
            if (retainMissing && selected is not null && box.SelectedIndex == 0)
                box.SelectedIndex = box.Items.Add(new Item("Configured certificate (unavailable)", selected));
            grid.Controls.Add(new Label { Text = label, AutoSize = true });
            grid.Controls.Add(box);
            return box;
        }

        ComboBox enc = null!, sign = null!, recovery = null!;
        try
        {
            enc = Pick("Encryption", controller.Settings.EncThumbprint, CertificateSelector.IsEncryptionCandidate);
            sign = Pick("Signing", controller.Settings.SignThumbprint, CertificateSelector.IsSigningCandidate);
            recovery = Pick("Recovery (optional)", controller.Settings.RecoveryThumbprint, CertificateSelector.IsEncryptionCandidate, retainMissing: true);
        }
        finally
        {
            foreach (var cert in certificates)
                cert.Dispose();
        }
        bool hardwareBound = controller.RequiresHardwareEnrollment && controller.Store.Exists;
        if (hardwareBound)
        {
            enc.Enabled = sign.Enabled = recovery.Enabled = false;
            enc.AccessibleDescription = sign.AccessibleDescription = recovery.AccessibleDescription = "Assigned during hardware enrollment.";
        }
        string pqFingerprint;
        try
        {
            pqFingerprint = controller.Store.Exists
                ? controller.Store.Load().Identity.PqSigningKeyId ?? "Not enrolled"
                : "No vault yet";
        }
        catch (Exception)
        {
            pqFingerprint = "Unavailable";
        }
        var pqBox = new TextBox
        {
            AccessibleName = "Post-quantum key fingerprint",
            Dock = DockStyle.Fill,
            ReadOnly = true,
            Text = pqFingerprint
        };
        grid.Controls.Add(new Label { Text = "Post-quantum key", AutoSize = true });
        grid.Controls.Add(pqBox);
        var ttl = new NumericUpDown
        {
            Name = "PinCacheMinutes",
            Minimum = 0,
            Maximum = 120,
            Value = controller.Settings.EffectivePinCacheMinutes()
        };
        grid.Controls.Add(new Label { Text = "PIN cache minutes", AutoSize = true });
        grid.Controls.Add(ttl);
        var idle = new NumericUpDown { Name = "IdleLockMinutes", Minimum = 1, Maximum = 120, Value = controller.Settings.EffectiveIdleLockMinutes() };
        grid.Controls.Add(new Label { Text = "Lock after idle minutes", AutoSize = true });
        grid.Controls.Add(idle);
        var maxAge = new NumericUpDown
        {
            Name = "PasswordMaxAgeDays",
            AccessibleName = "Password change limit (days)",
            Minimum = 1,
            Maximum = 3650,
            Value = controller.Settings.EffectivePasswordMaxAgeDays()
        };
        grid.Controls.Add(new Label { Text = "Password change limit (days)", AutoSize = true });
        grid.Controls.Add(maxAge);
        var reveal = new NumericUpDown
        {
            Name = "PasswordRevealSeconds",
            AccessibleName = "Show password timeout (seconds)",
            Minimum = 1,
            Maximum = 300,
            Value = controller.Settings.EffectivePasswordRevealSeconds()
        };
        grid.Controls.Add(new Label { Text = "Show password timeout (seconds)", AutoSize = true });
        grid.Controls.Add(reveal);
        bool machineLaunch = LoginHelper.IsMachineLaunchAtLogin();
        var launch = new CheckBox
        {
            Text = machineLaunch
                ? "Launch at Windows login (enabled for all users by the administrator)"
                : "Launch at Windows login",
            Checked = machineLaunch || controller.Settings.LaunchAtLogin,
            Enabled = !machineLaunch,
            AutoSize = true
        };
        grid.Controls.Add(launch, 0, 8);
        grid.SetColumnSpan(launch, 2);
        bool machineBrowserDisabled = BrowserIntegrationPolicy.IsDisabledByMachinePolicy;
        var browserEnabled = new CheckBox
        {
            Name = "BrowserIntegrationEnabled",
            Text = machineBrowserDisabled
                ? "Enable browser integration (disabled for all users by the administrator)"
                : "Enable browser integration (optional, off by default)",
            Checked = !machineBrowserDisabled && controller.Settings.BrowserIntegrationEnabled,
            Enabled = !machineBrowserDisabled,
            AutoSize = true
        };
        grid.Controls.Add(browserEnabled, 0, 9);
        grid.SetColumnSpan(browserEnabled, 2);
        var save = new Button
        {
            Text = "Save",
            AutoSize = true
        };
        var actions = FormAppearance.Actions();
        {
            var browser = new Button { Text = "Browser integration", AutoSize = true };
            browser.Click += (_, _) =>
            {
                if (SessionSecurity.IsLocked) return;
                using var dialog = new BrowserPairingForm(controller);
                dialog.ShowDialog(this);
            };
            actions.Controls.Add(browser);
        }
        actions.Controls.Add(new Button { Text = "Cancel", DialogResult = DialogResult.Cancel });
        actions.Controls.Add(save);
        grid.Controls.Add(actions, 0, 10);
        grid.SetColumnSpan(actions, 2);
        void NotifyError(string message)
        {
            if (ErrorHandler is null)
                MessageBox.Show(this, message);
            else
                ErrorHandler(message);
        }
        save.Click += (_, _) =>
        {
            if (!hardwareBound && ((Item)enc.SelectedItem!).Id is null)
            {
                NotifyError("Select a hardware-backed encryption certificate (smart card or TPM).");
                return;
            }
            if (!hardwareBound && ((Item)sign.SelectedItem!).Id is null)
            {
                NotifyError("Select a hardware-backed signing certificate (smart card or TPM).");
                return;
            }

            if (!hardwareBound)
            {
                controller.Settings.EncThumbprint = ((Item)enc.SelectedItem!).Id;
                controller.Settings.SignThumbprint = ((Item)sign.SelectedItem!).Id;
                controller.Settings.RecoveryThumbprint = ((Item)recovery.SelectedItem!).Id;
            }
            controller.Settings.PinCacheMinutes = (int)ttl.Value;
            controller.Settings.IdleLockMinutes = (int)idle.Value;
            controller.Settings.PasswordMaxAgeDays = (int)maxAge.Value;
            controller.Settings.PasswordRevealSeconds = (int)reveal.Value;
            if (!machineBrowserDisabled)
                controller.Settings.BrowserIntegrationEnabled = browserEnabled.Checked;
            controller.ReloadCertificates();
            if (!machineLaunch && launch.Checked != controller.Settings.LaunchAtLogin)
                setLaunchAtLogin(launch.Checked);
            if (!machineLaunch)
                controller.Settings.LaunchAtLogin = launch.Checked;
            controller.SaveSettings();
            DialogResult = DialogResult.OK;
            Close();
        };
    }

    private sealed record Item(string Text, string? Id)
    {
        public override string ToString() => Text;
    }
}
