using Microsoft.Win32;

namespace Vaultee.Services;

// Machine-wide Windows installer/uninstaller (/install and /uninstall).
// Requires elevation; installs the single-file executable into Program Files,
// registers machine Start Menu, uninstall, and Run entries, and optionally
// protects the installing user's vault folder with Controlled Folder Access.
// Vault data stays per-user and is never created, moved, or deleted here:
// the app owns its profile files on first run as the user.
internal sealed class MachineInstaller
{
    private const string UninstallSubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Vaultee";
    private const string PublisherName = "Marc Gauthier";

    internal sealed record MachineEnvironmentHooks(
        Func<bool> IsElevated,
        Action<string, string, string> CreateShortcut,
        Action<UserInstaller.Paths, string, int> RegisterUninstall,
        Action UnregisterUninstall,
        Action<bool, string?> SetMachineLaunchAtLogin,
        Action<string> DeleteFileOrSchedule,
        Func<bool> IsCfaManageable,
        Action<string, string> ConfigureCfa,
        Action<string, string> RemoveCfa);

    internal static UserInstaller.Paths DefaultPaths()
    {
        string installDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Vaultee");
        var (localAppData, _) = InteractiveUser.ResolveRoots();
        return new UserInstaller.Paths(
            installDir,
            Path.Combine(installDir, "Vaultee.exe"),
            Path.Combine(localAppData, "Vaultee"),
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
                "Programs", "Vaultee.lnk"));
    }

    internal static MachineEnvironmentHooks DefaultHooks() => new(
        Elevation.IsElevated,
        UserInstaller.CreateWindowsShortcut,
        WriteUninstallRegistry,
        DeleteUninstallRegistry,
        LoginHelper.SetMachineLaunchAtLogin,
        UserInstaller.DeleteOrScheduleSelfRemoval,
        DefenderCfa.IsManageable,
        DefenderCfa.Protect,
        DefenderCfa.Remove);

    internal static bool HasLegacyInstall(UserInstaller.Paths legacyPaths) =>
        File.Exists(legacyPaths.InstalledExePath);

    internal static void Install(
        string sourceExePath,
        bool startWithWindows,
        bool configureCfa,
        bool removeLegacy,
        UserInstaller.Paths? paths = null,
        UserInstaller.Paths? legacyPaths = null,
        MachineEnvironmentHooks? hooks = null)
    {
        var h = hooks ?? DefaultHooks();
        if (!h.IsElevated())
            throw new InvalidOperationException("Administrator privileges are required to install Vaultee for all users.");
        string fullSource = UserInstaller.ValidateSourceExe(sourceExePath);

        var p = paths ?? DefaultPaths();

        if (removeLegacy)
        {
            var legacy = legacyPaths ?? UserInstaller.DefaultPaths();
            RemoveLegacyInstall(legacy, h);
        }

        Directory.CreateDirectory(p.InstallDirectory);

        string fullDest = Path.GetFullPath(p.InstalledExePath);
        UserInstaller.CopyExecutable(fullSource, p.InstallDirectory, fullDest);

        h.CreateShortcut(p.StartMenuShortcutPath, fullDest, p.InstallDirectory);

        int sizeKb = Math.Max(1, (int)Math.Ceiling(new FileInfo(fullDest).Length / 1024.0));
        string version = typeof(MachineInstaller).Assembly.GetName().Version?.ToString() ?? "1.0.0.0";
        h.RegisterUninstall(p, version, sizeKb);

        h.SetMachineLaunchAtLogin(startWithWindows, fullDest);

        if (configureCfa && h.IsCfaManageable())
            h.ConfigureCfa(p.DataDirectory, fullDest);
    }

    internal static void Uninstall(
        UserInstaller.Paths? paths = null,
        UserInstaller.Paths? legacyPaths = null,
        MachineEnvironmentHooks? hooks = null)
    {
        var h = hooks ?? DefaultHooks();
        if (!h.IsElevated())
            throw new InvalidOperationException("Administrator privileges are required to uninstall Vaultee.");

        var p = paths ?? DefaultPaths();

        h.SetMachineLaunchAtLogin(false, null);
        h.UnregisterUninstall();

        if (File.Exists(p.StartMenuShortcutPath))
            File.Delete(p.StartMenuShortcutPath);

        try
        {
            h.RemoveCfa(p.DataDirectory, Path.GetFullPath(p.InstalledExePath));
        }
        catch
        {
            // Best-effort: uninstall must not fail on Defender state.
        }

        if (File.Exists(p.InstalledExePath))
            h.DeleteFileOrSchedule(p.InstalledExePath);

        var legacy = legacyPaths ?? UserInstaller.DefaultPaths();
        RemoveLegacyInstall(legacy, h);
    }

    // Removes a legacy per-user install's program files. Vault data is
    // preserved; the old per-user registry entries live in the user's own
    // hive, which an elevated installer cannot reliably reach, so they are
    // left for Windows to report as orphaned.
    private static void RemoveLegacyInstall(UserInstaller.Paths legacy, MachineEnvironmentHooks h)
    {
        if (!HasLegacyInstall(legacy))
            return;
        if (File.Exists(legacy.StartMenuShortcutPath))
            File.Delete(legacy.StartMenuShortcutPath);
        h.DeleteFileOrSchedule(legacy.InstalledExePath);
    }

    private static void WriteUninstallRegistry(UserInstaller.Paths paths, string version, int sizeKb)
    {
        using var key = Registry.LocalMachine.CreateSubKey(UninstallSubKey, writable: true)
            ?? throw new InvalidOperationException("Cannot register Vaultee in the machine Uninstall registry key.");
        key.SetValue("DisplayName", "Vaultee", RegistryValueKind.String);
        key.SetValue("Publisher", PublisherName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", version, RegistryValueKind.String);
        key.SetValue("InstallLocation", paths.InstallDirectory, RegistryValueKind.String);
        key.SetValue("DisplayIcon", paths.InstalledExePath + ",0", RegistryValueKind.String);
        key.SetValue("UninstallString", $"\"{paths.InstalledExePath}\" /uninstall", RegistryValueKind.String);
        key.SetValue("URLInfoAbout", "https://github.com/marcgauthier/vaultee", RegistryValueKind.String);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        key.SetValue("EstimatedSize", sizeKb, RegistryValueKind.DWord);
    }

    private static void DeleteUninstallRegistry()
    {
        Registry.LocalMachine.DeleteSubKeyTree(UninstallSubKey, throwOnMissingSubKey: false);
    }
}
