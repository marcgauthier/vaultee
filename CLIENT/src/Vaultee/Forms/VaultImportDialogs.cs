using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Forms;
internal interface IVaultImportDialogs
{
    string? SelectFile(Form owner);
    SecretBuffer? ReadPhrase(Form owner);
    bool ConfirmReplacement(Form owner, LocalVaultSnapshot candidate);
}

internal sealed class VaultImportDialogs : IVaultImportDialogs
{
    public string? SelectFile(Form owner)
    {
        using var file = new OpenFileDialog
        {
            Filter = "Encrypted vault|*.vaultee"
        };
        return file.ShowDialog(owner) == DialogResult.OK ? file.FileName : null;
    }

    public SecretBuffer? ReadPhrase(Form owner)
    {
        using var phrase = new VaultMasterEntryForm();
        if (phrase.ShowDialog(owner) != DialogResult.OK)
            return null;
        var result = phrase.Result;
        phrase.Result = null;
        return result;
    }

    public bool ConfirmReplacement(Form owner, LocalVaultSnapshot candidate) => MessageBox.Show(owner, $"Import vault {candidate.Identity.VaultId} from {candidate.Created:u} with {candidate.Records.Count} items? Existing items will be replaced after an encrypted local backup is saved.", "Import vault", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.OK;
}
