using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace Vaultee.Services;

// Resolves the interactive (console) user's profile folders so a machine-wide
// install touches the right per-user locations even under over-shoulder
// elevation, where environment variables point at the admin account. Falls
// back to the current process environment when no console session exists
// (services, remote shells) or lookup fails.
internal static class InteractiveUser
{
    internal static (string LocalAppData, string RoamingAppData) ResolveRoots()
    {
        try
        {
            uint session = WTSGetActiveConsoleSessionId();
            if (session != 0xFFFFFFFF &&
                WTSQuerySessionInformationW(IntPtr.Zero, session, WTSUserName, out IntPtr buffer, out _) &&
                buffer != IntPtr.Zero)
            {
                try
                {
                    string? profile = FindProfile(Marshal.PtrToStringUni(buffer));
                    if (profile is not null)
                        return (Path.Combine(profile, "AppData", "Local"), Path.Combine(profile, "AppData", "Roaming"));
                }
                finally
                {
                    WTSFreeMemory(buffer);
                }
            }
        }
        catch
        {
        }
        return (
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
    }

    private static string? FindProfile(string? user)
    {
        if (string.IsNullOrEmpty(user))
            return null;
        using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", false);
        if (list is null)
            return null;
        foreach (string sid in list.GetSubKeyNames())
        {
            try
            {
                string account = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).ToString();
                if (!account.Equals(user, StringComparison.OrdinalIgnoreCase) &&
                    !account.EndsWith("\\" + user, StringComparison.OrdinalIgnoreCase))
                    continue;
                using var key = list.OpenSubKey(sid, false);
                string? path = key?.GetValue("ProfileImagePath") as string;
                if (!string.IsNullOrEmpty(path) && Directory.Exists(path))
                    return path;
            }
            catch
            {
            }
        }
        return null;
    }

    private const int WTSUserName = 5;

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int infoClass, out IntPtr buffer, out uint bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);
}
