using Vaultee.Services;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Forms;
public sealed class FirstRunForm : Form
{
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<string>? ErrorHandler { get; set; }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Func<string, string, MessageBoxButtons, DialogResult>? ConfirmHandler { get; set; }

    private const string TpmRecoveryWarning = "Without a recovery card, losing the TPM key or vault PIN can make your vault and its TPM-bound exports unreadable. " +
        "A portable export (export code or password) can still move the vault to another computer, but handle that file as a full secret copy. Continue?";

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
        DialogResult Confirm(string text, string caption, MessageBoxButtons buttons) =>
            ConfirmHandler is null
                ? MessageBox.Show(this, text, caption, buttons, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2)
                : ConfirmHandler(text, caption, buttons);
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
                catch (TpmUnavailableException ex)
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
        if (controller.RequiresHardwareEnrollment)
        {
            panel.Controls[0].Text = "Choose how to protect your vault.";
            var card = new RadioButton { Text = "PKI card via USB reader", AutoSize = true, Checked = true };
            var tpm = new RadioButton { Text = "TPM-backed private store", AutoSize = true };
            panel.Controls.Add(card);
            panel.Controls.Add(tpm);
            if (!PqSignatures.IsSupported)
                panel.Controls.Add(new Label { Text = "Post-quantum signatures are unavailable on this computer; new vaults use classical signatures only.", AutoSize = true, MaximumSize = new Size(480, 0) });
            Button("Create vault", () =>
            {
                if (tpm.Checked)
                    TpmVaultKey.RequireAvailable();
                if (!SelectEnrollmentCertificates(controller, tpm.Checked))
                    return;
                string phrase;
                if (tpm.Checked)
                {
                    if (controller.Settings.RecoveryThumbprint is null &&
                        Confirm(TpmRecoveryWarning, "TPM recovery", MessageBoxButtons.YesNo) != DialogResult.Yes)
                        return;
                    using var dialog = new PinDialog(PinDialogMode.Create, "your TPM vault", vaultPin: true);
                    if (dialog.ShowDialog(this) != DialogResult.OK || dialog.TakeResult() is not { } pin)
                        return;
                    using (pin)
                        phrase = controller.CreateTpmVault(pin);
                }
                else
                {
                    phrase = controller.CreateCardVault();
                }
                using var sheet = new RecoverySheetForm(phrase);
                sheet.ShowDialog(this);
                DialogResult = DialogResult.OK;
                Close();
            });
            Button("Restore from backup…", () =>
            {
                bool isTpm = tpm.Checked;
                VaultHardwareBinding hardware;
                if (isTpm)
                {
                    TpmVaultKey.RequireAvailable();
                    if (!SelectEnrollmentCertificates(controller, true))
                        return;
                    if (controller.Settings.RecoveryThumbprint is null &&
                        Confirm(TpmRecoveryWarning, "TPM recovery", MessageBoxButtons.YesNo) != DialogResult.Yes)
                        return;
                    using var dialog = new PinDialog(PinDialogMode.Create, "your TPM vault", vaultPin: true);
                    if (dialog.ShowDialog(this) != DialogResult.OK || dialog.TakeResult() is not { } pin)
                        return;
                    using (pin)
                        hardware = controller.PrepareTpmEnrollment(pin);
                }
                else
                {
                    if (!SelectEnrollmentCertificates(controller, false))
                        return;
                    hardware = controller.RequireCardEnrollment();
                }
                // Resealing records to the new enrollment prompts for each
                // record PIN; without a prompt delegate the import fails.
                controller.PinPrompt = name =>
                {
                    using var pinDlg = new PinDialog(PinDialogMode.Access, name);
                    return pinDlg.ShowDialog(this) == DialogResult.OK ? pinDlg.TakeResult() : null;
                };
                try
                {
                    if (!MainForm.ImportVaultFresh(this, controller, hardware))
                    {
                        if (isTpm)
                            controller.DiscardTpmEnrollment(hardware);
                        return;
                    }
                }
                catch
                {
                    if (isTpm)
                        controller.DiscardTpmEnrollment(hardware);
                    throw;
                }
                finally
                {
                    controller.PinPrompt = null;
                }
                DialogResult = DialogResult.OK;
                Close();
            });
            return;
        }
        Button("Certificates…", () =>
        {
            using var settings = new SettingsForm(controller);
            settings.ShowDialog(this);
        });
        Button("Create vault", () =>
        {
            controller.RequireSelectedKeyMonitoring();
            if (!controller.CertificatesReady)
            {
                NotifyError("Select usable smart-card or TPM certificates first (Certificates…).");
                return;
            }
            if (!Vaultee.Core.Certificates.CertificateSelector.TestRsaOaepSha256(controller.EncCert!) || !Vaultee.Core.Certificates.CertificateSelector.TestRsaPssSha256(controller.SignCert!))
                throw new InvalidOperationException();
            var phrase = controller.CreateVault();
            using var sheet = new RecoverySheetForm(phrase);
            sheet.ShowDialog(this);
            DialogResult = DialogResult.OK;
            Close();
        });
        Button("Restore from backup…", () =>
        {
            controller.PinPrompt = name =>
            {
                using var pinDlg = new PinDialog(PinDialogMode.Access, name);
                return pinDlg.ShowDialog(this) == DialogResult.OK ? pinDlg.TakeResult() : null;
            };
            try
            {
                if (MainForm.ImportVault(this, controller))
                {
                    DialogResult = DialogResult.OK;
                    Close();
                }
            }
            finally
            {
                controller.PinPrompt = null;
            }
        });
    }

    private bool SelectEnrollmentCertificates(AppController controller, bool tpm)
    {
        using var form = new Form { Text = tpm ? "Optional recovery card" : "Insert your PKI card", ClientSize = new Size(560, 380) };
        FormAppearance.Initialize(form);
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown,
            WrapContents = false, AutoScroll = true, Padding = new Padding(16) };
        form.Controls.Add(panel);
        panel.Controls.Add(new Label { AutoSize = true, MaximumSize = new Size(510, 0), Text = tpm
            ? "Insert an independent recovery card and refresh to select it, or continue."
            : "Insert your PKI card in the USB reader, then refresh. Keep only the primary card inserted when creating the vault." });
        ComboBox Pick(string label)
        {
            panel.Controls.Add(new Label { Text = label, AutoSize = true });
            var box = new ComboBox { AccessibleName = label, Width = 480, DropDownStyle = ComboBoxStyle.DropDownList };
            panel.Controls.Add(box);
            return box;
        }
        var encryption = tpm ? null : Pick("Encryption certificate");
        var signing = tpm ? null : Pick("Signing certificate");
        var recovery = Pick("Recovery card (optional)");
        var refresh = new Button { Text = "Refresh certificates", AutoSize = true };
        var next = new Button { Text = "Continue", AutoSize = true, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        void Populate()
        {
            encryption?.Items.Clear();
            signing?.Items.Clear();
            recovery.Items.Clear();
            recovery.Items.Add(new CertificateChoice("None", null));
            var certificates = controller.AvailableCertificates();
            try
            {
                foreach (var cert in certificates)
                {
                    if (!AppController.IsCardCertificate(cert))
                        continue;
                    var choice = new CertificateChoice(CertificateSelector.DisplayName(cert), cert.Thumbprint);
                    if (CertificateSelector.IsEncryptionCandidate(cert))
                    {
                        encryption?.Items.Add(choice);
                        recovery.Items.Add(choice);
                    }
                    if (CertificateSelector.IsSigningCandidate(cert))
                        signing?.Items.Add(choice);
                }
            }
            finally
            {
                foreach (var cert in certificates) cert.Dispose();
            }
            if (encryption is { Items.Count: > 0 }) encryption.SelectedIndex = 0;
            if (signing is { Items.Count: > 0 }) signing.SelectedIndex = 0;
            recovery.SelectedIndex = 0;
            next.Enabled = tpm || (encryption?.SelectedItem is not null && signing?.SelectedItem is not null);
        }
        refresh.Click += (_, _) => Populate();
        panel.Controls.Add(refresh);
        panel.Controls.Add(next);
        panel.Controls.Add(cancel);
        form.AcceptButton = next;
        form.CancelButton = cancel;
        Populate();
        if (form.ShowDialog(this) != DialogResult.OK)
            return false;
        controller.Settings.EncThumbprint = (encryption?.SelectedItem as CertificateChoice)?.Thumbprint;
        controller.Settings.SignThumbprint = (signing?.SelectedItem as CertificateChoice)?.Thumbprint;
        controller.Settings.RecoveryThumbprint = (recovery.SelectedItem as CertificateChoice)?.Thumbprint;
        controller.ReloadCertificates();
        return true;
    }

    private sealed record CertificateChoice(string Label, string? Thumbprint)
    {
        public override string ToString() => Label;
    }
}
