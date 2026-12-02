using System.Drawing;
using Vaultee.Services;

namespace Vaultee.Forms;

internal sealed class BackupStatusForm : SecretForm
{
    private readonly Label summary = new() { Dock = DockStyle.Fill, Padding = new Padding(24, 12, 24, 12) };
    internal event EventHandler? VerifyRequested;

    internal BackupStatusForm(BackupStatus? backup)
    {
        FormAppearance.Initialize(this);
        Text = "Backup status";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(550, 345);
        var actions = FormAppearance.Actions();
        actions.Dock = DockStyle.Bottom;
        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var verify = new Button { Text = "Verify backup…", AutoSize = true };
        verify.Click += (_, _) => VerifyRequested?.Invoke(this, EventArgs.Empty);
        actions.Controls.Add(close);
        actions.Controls.Add(verify);
        Controls.Add(summary);
        Controls.Add(actions);
        CancelButton = close;
        FormAppearance.Heading(this, "Backup status", "Check an encrypted export without changing the live vault.");
        ShowStatus(backup);
    }

    internal void ShowStatus(BackupStatus? backup)
    {
        if (backup is null)
        {
            summary.Text = "No backup recorded on this PC.";
            return;
        }
        string requirements = backup.Protection switch
        {
            BackupProtection.Tpm when backup.RecoveryCardIncluded => "Original TPM key and its vault PIN, or the configured recovery card and its PIN.",
            BackupProtection.Tpm => "Original TPM key and its vault PIN are required for this export.",
            BackupProtection.Card when backup.RecoveryCardIncluded => "Matching smart card or the configured recovery card, with its PIN.",
            BackupProtection.Card => "Matching smart-card keys for the archive and its entries, with their PINs.",
            BackupProtection.GeneratedCode => "Generated 12-word export code.",
            BackupProtection.Password => "User-chosen export password.",
            _ => throw new InvalidOperationException("Unknown backup protection.")
        };
        string verification = backup.VerifiedAt is { } verified
            ? $"All records verified {verified.LocalDateTime:g}"
            : "Not yet verified";
        string signer = backup.RequiresPq
            ? "source signing certificate, verified PQ fingerprint, and ML-DSA support"
            : "source signing certificate";
        summary.Text = $"Latest export {backup.ExportedAt.LocalDateTime:g}\n{verification}\n\n" +
            $"Required to open the backup\n{requirements}\n" +
            $"Vault recovery phrase, record PINs, and the {signer}.\n\n" +
            "A restore test on a separate PC or Windows profile also checks destination enrollment and saving.";
    }

    internal void ShowVerification(BackupVerification result)
    {
        string detail = !result.MatchesLatest ? " This result applies to the selected file for this run only."
            : !result.StatusSaved ? " The verification date could not be saved." : "";
        MessageBox.Show(this, $"All records verified ({result.RecordCount} checked).{detail}",
            Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
    }
}
