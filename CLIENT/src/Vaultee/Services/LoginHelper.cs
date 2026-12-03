using System.Windows.Forms;
using Microsoft.Win32;

namespace Vaultee.Services;

// Optional launch-at-login via the per-user Run key.
public static class LoginHelper
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "Vaultee";

    public static void SetLaunchAtLogin(bool enable)
        => SetLaunchAtLogin(enable, null);

    public static void SetLaunchAtLogin(bool enable, string? executablePath)
        => SetLaunch(Registry.CurrentUser, enable, executablePath, "Cannot open the Run registry key.");

    // Machine-wide launch entry managed by the installer (admin only).
    public static void SetMachineLaunchAtLogin(bool enable, string? executablePath)
        => SetLaunch(Registry.LocalMachine, enable, executablePath, "Cannot open the machine Run registry key.");

    public static bool IsMachineLaunchAtLogin()
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(RunKey, writable: false);
        return key?.GetValue(ValueName) is not null;
    }

    private static void SetLaunch(RegistryKey hive, bool enable, string? executablePath, string error)
    {
        using RegistryKey? key = hive.OpenSubKey(RunKey, writable: true)
            ?? throw new InvalidOperationException(error);
        if (enable)
        {
            string? path = string.IsNullOrWhiteSpace(executablePath)
                ? Environment.ProcessPath ?? Application.ExecutablePath
                : Path.GetFullPath(executablePath);
            if (!string.IsNullOrEmpty(path))
            {
                key.SetValue(ValueName, "\"" + path + "\"");
            }
        }
        else
        {
            key.DeleteValue(ValueName, throwOnMissingValue: false);
        }
    }

    public static bool IsLaunchAtLogin()
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKey, writable: false);
        return key?.GetValue(ValueName) is not null;
    }
}
