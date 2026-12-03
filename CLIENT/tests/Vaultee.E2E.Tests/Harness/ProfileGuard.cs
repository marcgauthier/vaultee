namespace Vaultee.E2E.Tests.Harness;

// Guards the operator's real vault directory. The suite always starts
// with no vault (any existing one is moved aside) and restores it
// afterwards, even on failure. A leftover backup from a crashed run
// refuses to start until a human inspects it.
internal static class ProfileGuard
{
    private static readonly string VaultDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Vaultee");

    private static readonly string BackupDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Vaultee.e2e-backup");

    public static string VaultDirectory => VaultDir;

    public static void Backup()
    {
        if (Directory.Exists(BackupDir))
            throw new InvalidOperationException(
                $"A previous E2E run left a backup behind: {BackupDir}. " +
                $"Inspect it, restore it to {VaultDir} if it holds a real vault, then delete it and re-run.");
        if (Directory.Exists(VaultDir))
            Directory.Move(VaultDir, BackupDir);
    }

    public static void Restore()
    {
        try
        {
            if (Directory.Exists(VaultDir))
                Directory.Delete(VaultDir, recursive: true);
            if (Directory.Exists(BackupDir))
                Directory.Move(BackupDir, VaultDir);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"E2E profile restore failed ({ex.Message}). Live: {VaultDir}. Backup: {BackupDir}. " +
                "Restore by hand before running Vaultee again.", ex);
        }
    }
}
