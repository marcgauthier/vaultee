using System.Security.Principal;

namespace Vaultee.Services;

// Machine-wide installation requires elevation.
internal static class Elevation
{
    internal static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
