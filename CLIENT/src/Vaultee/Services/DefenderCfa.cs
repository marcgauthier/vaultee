using System.Diagnostics;

namespace Vaultee.Services;

// Optional Controlled Folder Access protection for the vault folder,
// configured through the inbox Defender cmdlets (no new dependencies).
// Add/Remove-MpPreference edit only Vaultee's entries; enforcement is
// enabled only when CFA is currently Disabled, and removal never touches
// global CFA state.
internal static class DefenderCfa
{
    internal static bool IsManageable()
    {
        try
        {
            return RunPs("Get-MpPreference | Out-Null") == 0;
        }
        catch
        {
            return false;
        }
    }

    internal static void Protect(string folder, string exePath)
    {
        if (RunPs(BuildProtectCommand(folder, exePath)) != 0)
            throw new InvalidOperationException("Could not configure Controlled Folder Access.");
    }

    internal static void Remove(string folder, string exePath)
    {
        try
        {
            RunPs(BuildRemoveCommand(folder, exePath));
        }
        catch
        {
            // Best-effort: uninstall must not fail on Defender state.
        }
    }

    internal static string BuildProtectCommand(string folder, string exePath) =>
        "$m = (Get-MpPreference).EnableControlledFolderAccess; " +
        $"Add-MpPreference -ControlledFolderAccessProtectedFolders {Quote(folder)}; " +
        $"Add-MpPreference -ControlledFolderAccessAllowedApplications {Quote(exePath)}; " +
        "if ($m -eq 0) { Set-MpPreference -EnableControlledFolderAccess Enabled }";

    internal static string BuildRemoveCommand(string folder, string exePath) =>
        $"try {{ Remove-MpPreference -ControlledFolderAccessProtectedFolders {Quote(folder)} -ErrorAction SilentlyContinue }} catch {{ }}; " +
        $"try {{ Remove-MpPreference -ControlledFolderAccessAllowedApplications {Quote(exePath)} -ErrorAction SilentlyContinue }} catch {{ }}";

    private static string Quote(string value) => "'" + value.Replace("'", "''") + "'";

    private static int RunPs(string command)
    {
        using var process = Process.Start(new ProcessStartInfo("powershell.exe",
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " + command)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
        }) ?? throw new InvalidOperationException("Could not start PowerShell.");
        if (!process.WaitForExit(120000))
        {
            try { process.Kill(); } catch { }
            throw new TimeoutException("Defender configuration timed out.");
        }
        return process.ExitCode;
    }
}
