using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

// Per-user Windows installer/uninstaller (/install and /uninstall).
// Installs the single-file executable into %LOCALAPPDATA%\Programs\Vaultee while
// keeping vault data and preferences in %LOCALAPPDATA%\Vaultee.
internal sealed class UserInstaller
{
    private const string UninstallSubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Vaultee";
    private const string PublisherName = "Marc Gauthier";

    internal sealed record Paths(
        string InstallDirectory,
        string InstalledExePath,
        string DataDirectory,
        string StartMenuShortcutPath);

    internal sealed record EnvironmentHooks(
        Action<string, string, string> CreateShortcut,
        Action<Paths, string, int> RegisterUninstall,
        Action UnregisterUninstall,
        Action<bool, string?> SetLaunchAtLogin,
        Action<string> DeleteFileOrSchedule);

    internal static Paths DefaultPaths(string? localAppDataRoot = null, string? roamingAppDataRoot = null)
    {
        string localAppData = localAppDataRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appData = roamingAppDataRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string installDir = Path.Combine(localAppData, "Programs", "Vaultee");
        return new Paths(
            installDir,
            Path.Combine(installDir, "Vaultee.exe"),
            Path.Combine(localAppData, "Vaultee"),
            Path.Combine(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Vaultee.lnk"));
    }

    internal static EnvironmentHooks DefaultHooks() => new(
        CreateWindowsShortcut,
        WriteUninstallRegistry,
        DeleteUninstallRegistry,
        LoginHelper.SetLaunchAtLogin,
        DeleteOrScheduleSelfRemoval);

    internal static string ValidateSourceExe(string? sourceExePath)
    {
        if (string.IsNullOrWhiteSpace(sourceExePath))
            throw new InvalidOperationException("Missing application executable path.");
        string fullSource = Path.GetFullPath(sourceExePath);
        if (!File.Exists(fullSource))
            throw new FileNotFoundException("Application executable not found.", fullSource);
        string sourceName = Path.GetFileName(fullSource);
        if (!sourceName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            sourceName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Run the published Vaultee.exe single-file executable to install.");
        return fullSource;
    }

    internal static void CopyExecutable(string fullSource, string installDirectory, string fullDest)
    {
        if (!string.Equals(fullSource, fullDest, StringComparison.OrdinalIgnoreCase))
        {
            string tempDest = Path.Combine(installDirectory, ".Vaultee.install-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.Copy(fullSource, tempDest, overwrite: false);
                File.Move(tempDest, fullDest, overwrite: true);
            }
            catch
            {
                try { if (File.Exists(tempDest)) File.Delete(tempDest); } catch { }
                throw;
            }
        }
    }

    internal static void Install(
        string sourceExePath,
        bool startWithWindows,
        Paths? paths = null,
        EnvironmentHooks? hooks = null)
    {
        string fullSource = ValidateSourceExe(sourceExePath);

        var p = paths ?? DefaultPaths();
        var h = hooks ?? DefaultHooks();

        Directory.CreateDirectory(p.InstallDirectory);
        Directory.CreateDirectory(p.DataDirectory);

        string fullDest = Path.GetFullPath(p.InstalledExePath);
        CopyExecutable(fullSource, p.InstallDirectory, fullDest);

        h.CreateShortcut(p.StartMenuShortcutPath, fullDest, p.InstallDirectory);

        int sizeKb = Math.Max(1, (int)Math.Ceiling(new FileInfo(fullDest).Length / 1024.0));
        string version = typeof(UserInstaller).Assembly.GetName().Version?.ToString() ?? "1.0.0.0";
        h.RegisterUninstall(p, version, sizeKb);

        h.SetLaunchAtLogin(startWithWindows, fullDest);

        string settingsPath = Path.Combine(p.DataDirectory, "local-settings.json");
        var settings = AppSettings.Load(settingsPath);
        settings.LaunchAtLogin = startWithWindows;
        settings.Save(settingsPath);
    }

    internal static void Uninstall(Paths? paths = null, EnvironmentHooks? hooks = null)
    {
        var p = paths ?? DefaultPaths();
        var h = hooks ?? DefaultHooks();

        h.SetLaunchAtLogin(false, null);
        h.UnregisterUninstall();

        if (File.Exists(p.StartMenuShortcutPath))
            File.Delete(p.StartMenuShortcutPath);

        string settingsPath = Path.Combine(p.DataDirectory, "local-settings.json");
        if (File.Exists(settingsPath))
        {
            try
            {
                var settings = AppSettings.Load(settingsPath);
                if (settings.LaunchAtLogin)
                {
                    settings.LaunchAtLogin = false;
                    settings.Save(settingsPath);
                }
            }
            catch
            {
                // Preserve user data files on uninstall even if preferences are unreadable.
            }
        }

        if (File.Exists(p.InstalledExePath))
            h.DeleteFileOrSchedule(p.InstalledExePath);
    }

    private static void WriteUninstallRegistry(Paths paths, string version, int sizeKb)
    {
        using var key = Registry.CurrentUser.CreateSubKey(UninstallSubKey, writable: true)
            ?? throw new InvalidOperationException("Cannot register Vaultee in per-user Uninstall registry key.");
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
        Registry.CurrentUser.DeleteSubKeyTree(UninstallSubKey, throwOnMissingSubKey: false);
    }

    // Deferred self-removal script: the running uninstaller cannot delete its
    // own exe, so a hidden PowerShell process waits for it to exit (bounded),
    // then deletes the exe with retries and removes the directory when empty.
    // Single-quoted literals: only embedded ' needs doubling.
    internal static string SelfRemovalCommand(string fullExe, string directory, int processId)
    {
        string exe = fullExe.Replace("'", "''");
        string dir = directory.Replace("'", "''");
        return $"Wait-Process -Id {processId} -Timeout 300 -ErrorAction SilentlyContinue; " +
            $"for ($i = 0; $i -lt 10; $i++) {{ try {{ Remove-Item -LiteralPath '{exe}' -Force -ErrorAction Stop; break }} " +
            "catch { Start-Sleep -Seconds 1 } }; " +
            $"if ((Test-Path -LiteralPath '{dir}') -and @(Get-ChildItem -LiteralPath '{dir}' -Force).Count -eq 0) " +
            $"{{ Remove-Item -LiteralPath '{dir}' -Force }}";
    }

    internal static void DeleteOrScheduleSelfRemoval(string exePath)
    {
        string fullExe = Path.GetFullPath(exePath);
        string? running = Environment.ProcessPath;
        if (running is not null && string.Equals(Path.GetFullPath(running), fullExe, StringComparison.OrdinalIgnoreCase))
        {
            string dir = Path.GetDirectoryName(fullExe)!;
            var start = new ProcessStartInfo("powershell.exe")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            start.ArgumentList.Add("-NoProfile");
            start.ArgumentList.Add("-NonInteractive");
            start.ArgumentList.Add("-ExecutionPolicy");
            start.ArgumentList.Add("Bypass");
            start.ArgumentList.Add("-Command");
            start.ArgumentList.Add(SelfRemovalCommand(fullExe, dir, Environment.ProcessId));
            using var _ = Process.Start(start);
            return;
        }

        File.Delete(fullExe);
        string? installDir = Path.GetDirectoryName(fullExe);
        if (installDir is not null && Directory.Exists(installDir) && !Directory.EnumerateFileSystemEntries(installDir).Any())
            Directory.Delete(installDir);
    }

    internal static void CreateWindowsShortcut(string shortcutPath, string targetExePath, string workingDirectory)
    {
        string? folder = Path.GetDirectoryName(shortcutPath);
        if (!string.IsNullOrEmpty(folder))
            Directory.CreateDirectory(folder);

        var link = (IShellLinkW)new ShellLink();
        try
        {
            Marshal.ThrowExceptionForHR(link.SetPath(targetExePath));
            Marshal.ThrowExceptionForHR(link.SetWorkingDirectory(workingDirectory));
            Marshal.ThrowExceptionForHR(link.SetDescription("Vaultee local password vault"));
            Marshal.ThrowExceptionForHR(link.SetIconLocation(targetExePath, 0));
            var file = (IPersistFile)link;
            Marshal.ThrowExceptionForHR(file.Save(shortcutPath, true));
        }
        finally
        {
            if (Marshal.IsComObject(link))
                Marshal.ReleaseComObject(link);
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        int GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        int GetIDList(out IntPtr ppidl);
        int SetIDList(IntPtr pidl);
        int GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        int SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        int GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        int SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        int GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        int SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        int GetHotkey(out ushort pwHotkey);
        int SetHotkey(ushort wHotkey);
        int GetShowCmd(out int piShowCmd);
        int SetShowCmd(int iShowCmd);
        int GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        int SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        int SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        int Resolve(IntPtr hwnd, uint fFlags);
        int SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010B-0000-0000-C000-000000000046")]
    private interface IPersistFile
    {
        int GetClassID(out Guid pClassID);
        int IsDirty();
        int Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        int Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        int SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        int GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }
}
