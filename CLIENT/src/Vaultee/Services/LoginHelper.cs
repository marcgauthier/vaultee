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
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true)
            ?? throw new InvalidOperationException("Cannot open the Run registry key.");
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
