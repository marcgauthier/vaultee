using System.Security.Principal;
using Microsoft.Win32;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Machine-wide install/uninstall roundtrip through the real installer
// UI. Runs only elevated with VAULTEE_E2E_INSTALL=1 on a disposable
// VM, using the published single-file build (build\Vaultee.exe).
internal static class InstallTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/install-uninstall-roundtrip", InstallUninstallRoundtrip);
    }

    private static void InstallUninstallRoundtrip()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new TestSkippedException("Run elevated with VAULTEE_E2E_INSTALL=1 for install tests.");
        if (Environment.GetEnvironmentVariable("VAULTEE_E2E_INSTALL") != "1")
            throw new TestSkippedException("Set VAULTEE_E2E_INSTALL=1 for install tests.");
        string publish = PublishedExe();
        string installed = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Vaultee", "Vaultee.exe");
        if (File.Exists(installed))
            throw new InvalidOperationException($"A previous install is still present: {installed}.");
        AppDriver.Stop();

        using (var installer = AppDriver.LaunchAdditional(publish, "/install"))
        {
            var form = UiQuery.FindWindow("Install Vaultee", Step);
            UiQuery.ClickButton(form, "Install", Step);
            VaultFlows.AnswerMessage("Vaultee installed", "No");
            if (!installer.WaitForExit(60000))
                throw new InvalidOperationException("Installer did not exit.");
        }
        Assert.True(File.Exists(installed), "Installed executable missing.");
        string shortcut = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), "Programs", "Vaultee.lnk");
        Assert.True(File.Exists(shortcut), "Start Menu shortcut missing.");
        using (var key = Registry.LocalMachine.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Vaultee"))
            Assert.True(key?.GetValue("DisplayName") as string == "Vaultee", "Uninstall entry missing.");

        using (var uninstaller = AppDriver.LaunchAdditional(installed, "/uninstall"))
        {
            VaultFlows.AnswerMessage("Uninstall Vaultee", "Yes");
            VaultFlows.AnswerMessage("Uninstall Vaultee", "OK");
            if (!uninstaller.WaitForExit(60000))
                throw new InvalidOperationException("Uninstaller did not exit.");
        }
        Thread.Sleep(2000);
        Assert.False(File.Exists(installed), "Uninstall left the executable behind.");
        Assert.True(File.Exists(Path.Combine(ProfileGuard.VaultDirectory, "vault.vlt")),
            "Uninstall deleted vault data.");
    }

    private static string PublishedExe()
    {
        string root = AppContext.BaseDirectory;
        for (int i = 0; i < 6; i++)
            root = Path.GetDirectoryName(root.TrimEnd(Path.DirectorySeparatorChar))
                ?? throw new InvalidOperationException("Cannot locate the repository root.");
        string exe = Path.Combine(root, "build", "Vaultee.exe");
        if (!File.Exists(exe))
            throw new InvalidOperationException($"Published build not found: {exe}. Run build.bat first.");
        return exe;
    }
}
