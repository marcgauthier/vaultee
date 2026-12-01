using Vaultee.Services;

namespace Vaultee.Forms;
public sealed class FirstRunForm : Form
{
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<string>? ErrorHandler { get; set; }

    public FirstRunForm(AppController controller)
    {
        FormAppearance.Initialize(this);
        Text = "Vaultee — create or import a local vault";
        ClientSize = new Size(544, 360);
        MaximizeBox = false;
        var panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(24, 12, 24, 24),
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            AutoScroll = true
        };
        Controls.Add(panel);
        panel.Controls.Add(new Label { Text = "Select your smart-card certificates, then create or import a vault. Older vault storage is left untouched.", AutoSize = true, MaximumSize = new Size(480, 0) });
        void NotifyError(string message)
        {
            if (ErrorHandler is null)
                MessageBox.Show(this, message);
            else
                ErrorHandler(message);
        }
        void Button(string text, Action action)
        {
            var button = new Button
            {
                Text = text,
                AutoSize = true,
                Width = 250
            };
            panel.Controls.Add(button);
            button.Click += (_, _) =>
            {
                try
                {
                    action();
                }
                catch (RecoveryCertificateUnavailableException ex)
                {
                    NotifyError(ex.Message);
                }
                catch (RevocationCheckPendingException ex)
                {
                    NotifyError(ex.Message);
                }
                catch (SmartCardMonitoringException ex)
                {
                    NotifyError(ex.Message);
                }
                catch (Exception)
                {
                    NotifyError("The operation failed. Check the selected certificates, card and file; existing data was retained.");
                }
            };
        }

        FormAppearance.Heading(this, "Welcome to Vaultee", "Your passwords and notes, stored on this computer.");
        Button("Certificates…", () =>
        {
            using var settings = new SettingsForm(controller);
            settings.ShowDialog(this);
        });
        Button("Create vault", () =>
        {
            controller.RequireSelectedKeyMonitoring();
            if (!controller.CertificatesReady)
                throw new InvalidOperationException();
            if (!Vaultee.Core.Certificates.CertificateSelector.TestRsaOaepSha256(controller.EncCert!) || !Vaultee.Core.Certificates.CertificateSelector.TestRsaPssSha256(controller.SignCert!))
                throw new InvalidOperationException();
            var phrase = controller.CreateVault();
            using var sheet = new RecoverySheetForm(phrase);
            sheet.ShowDialog(this);
            DialogResult = DialogResult.OK;
            Close();
        });
        Button("Import vault…", () =>
        {
            if (MainForm.ImportVault(this, controller))
            {
                DialogResult = DialogResult.OK;
                Close();
            }
        });
    }
}
