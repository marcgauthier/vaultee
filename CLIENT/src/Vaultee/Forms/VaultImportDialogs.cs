using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Forms;
internal interface IVaultImportDialogs
{
    string? SelectFile(Form owner);
    X509Certificate2? SelectSigner(Form owner, X509Certificate2? selectedSigner);
    SecretBuffer? ReadPhrase(Form owner);
    SecretBuffer? ReadExportSecret(Form owner, ExportSecretKind kind);
    bool ConfirmPqFingerprint(Form owner, string fingerprintHex);
    bool ConfirmReplacement(Form owner, LocalVaultSnapshot candidate, bool existingVault = true);
    IReadOnlyList<MergeChoice>? SelectMergePlan(Form owner, LocalVaultSnapshot candidate, IReadOnlyList<MergeRow> rows);
}

internal sealed class VaultImportDialogs : IVaultImportDialogs
{
    internal Func<IWin32Window, string, string, MessageBoxButtons, MessageBoxIcon, MessageBoxDefaultButton, DialogResult> ConfirmMessage =
        (owner, text, caption, buttons, icon, defaultButton) => MessageBox.Show(owner, text, caption, buttons, icon, defaultButton);

    public string? SelectFile(Form owner)
    {
        using var file = new OpenFileDialog
        {
            Filter = "Encrypted vault|*.vaultee"
        };
        return file.ShowDialog(owner) == DialogResult.OK ? file.FileName : null;
    }

    public SecretBuffer? ReadPhrase(Form owner) => ReadPhrase(owner, null, false);

    public SecretBuffer? ReadExportSecret(Form owner, ExportSecretKind kind)
    {
        if (kind == ExportSecretKind.GeneratedCode)
        {
            using var form = new VaultMasterEntryForm(null, false, "export code");
            if (form.ShowDialog(owner) != DialogResult.OK)
                return null;
            var result = form.Result;
            form.Result = null;
            return result;
        }
        using var password = new ExportPasswordForm(requireConfirmation: false);
        if (password.ShowDialog(owner) != DialogResult.OK)
            return null;
        var secret = password.Result;
        password.Result = null;
        return secret;
    }

    public X509Certificate2? SelectSigner(Form owner, X509Certificate2? selectedSigner)
    {
        if (selectedSigner is not null)
        {
            var choice = ConfirmMessage(owner,
                "Use the currently selected signing certificate to verify this archive? Choose No to browse for the independently trusted source certificate.",
                "Choose archive signing certificate", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
            if (choice == DialogResult.Cancel)
                return null;
            if (choice == DialogResult.Yes)
                return new X509Certificate2(selectedSigner);
        }

        using var dialog = new OpenFileDialog
        {
            Title = "Select the independently trusted source signing certificate",
            Filter = "Public certificates (*.cer)|*.cer",
            CheckFileExists = true
        };
        if (dialog.ShowDialog(owner) != DialogResult.OK)
            return null;
        using var file = new FileStream(dialog.FileName, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 or > 65536)
            throw new InvalidDataException("Invalid source certificate size.");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return CertificateSelector.LoadPublicCertificate(bytes);
    }

    internal static SecretBuffer? ReadPhrase(Form owner, CancellationToken? unlockAttempt, bool authorizeRecovery)
    {
        using var phrase = new VaultMasterEntryForm(unlockAttempt, authorizeRecovery);
        if (phrase.ShowDialog(owner) != DialogResult.OK)
            return null;
        var result = phrase.Result;
        phrase.Result = null;
        return result;
    }

    public bool ConfirmPqFingerprint(Form owner, string fingerprintHex) => ConfirmMessage(owner,
        $"This archive carries post-quantum signatures from key:\n{fingerprintHex}\n\nConfirm this fingerprint through a trusted source (the source computer's Settings) before importing.",
        "Confirm archive PQ key", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;

    public bool ConfirmReplacement(Form owner, LocalVaultSnapshot candidate, bool existingVault = true) => ConfirmMessage(owner, existingVault
            ? $"Import vault {candidate.Identity.VaultId} from {candidate.Created:u} with {candidate.Records.Count} items? Existing items will be replaced after an encrypted local backup is saved."
            : $"Import vault {candidate.Identity.VaultId} from {candidate.Created:u} with {candidate.Records.Count} items? This computer has no vault yet; the import will be enrolled to the selected hardware.",
        "Import vault", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.OK;

    public IReadOnlyList<MergeChoice>? SelectMergePlan(Form owner, LocalVaultSnapshot candidate, IReadOnlyList<MergeRow> rows)
    {
        using var preview = new MergePreviewForm(candidate, rows);
        return preview.ShowDialog(owner) == DialogResult.OK ? preview.Plan : null;
    }
}
