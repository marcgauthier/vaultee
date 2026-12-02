using System.Diagnostics;
using System.Windows.Forms;
using Microsoft.Win32;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee;

internal static class Program
{
    // Single application instance.
    private const string MutexName = @"Global\Vaultee-7d2f9a41-single-instance";

    internal static (bool Install, bool Uninstall, bool StartHidden) ParseArgs(string[] args) => (
        args.Any(a => a.Equals("/install", StringComparison.OrdinalIgnoreCase) || a.Equals("--install", StringComparison.OrdinalIgnoreCase)),
        args.Any(a => a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase) || a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase)),
        args.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase)));

    [STAThread]
    private static void Main(string[] args)
    {
        if (!ProductionBootstrap.Start())
            return;
        var options = ParseArgs(args);

        using var mutex = new Mutex(true, MutexName, out bool createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                options.Install || options.Uninstall ? "Close Vaultee before installing or uninstalling." : "Vaultee is already running.",
                "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        ApplicationConfiguration.Initialize();
        if (options.Install)
        {
            RunInstall(mutex);
            return;
        }
        if (options.Uninstall)
        {
            RunUninstall();
            return;
        }
        Application.ThreadException += (s, e) =>
        {
            foreach (var secret in Application.OpenForms.OfType<SecretForm>().ToArray())
                secret.AbortSecret();
            MessageBox.Show("The operation could not complete safely. Secret windows were closed.",
                "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Error);
        };
        AppDomain.CurrentDomain.UnhandledException += (s, e) =>
        {
            SessionSecurity.Lock();
            // Do not display arbitrary exception text that might contain secrets.
        };

        SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
        SessionSecurity.Initialize();
        using var controller = new AppController();
        controller.RefreshPolicy();
        bool startHidden = options.StartHidden;
        bool requireLogin = controller.Store.Exists;
        // Saved connection preferences alone cannot complete enrollment after
        // a rejected or interrupted account-authentication attempt.
        if (!requireLogin)
        {
            using var first = new FirstRunForm(controller);
            void CloseSetupOnLock(object? sender, EventArgs e) => first.Close();
            SessionSecurity.Locked += CloseSetupOnLock;
            try
            {
                if (SessionSecurity.IsLocked || first.ShowDialog() != DialogResult.OK)
                    return;
            }
            finally { SessionSecurity.Locked -= CloseSetupOnLock; }
            controller.ReloadCertificates();
        }
        else
        {
            // Existing vaults always start locked so first show confirms certificates on the login form.
            SessionSecurity.Lock();
        }
        using var idle = new InactivityLock(() => controller.EffectiveIdleLockMinutes());
        using var deadline = new SessionDeadline(() => controller.EffectiveMaxSessionSeconds());
        void OnPolicyChanged()
        {
            controller.RefreshPolicy();
            idle.Poll();
            deadline.Poll();
        }
        using var machinePolicyWatcher = new PolicyWatcher(RegistryHive.LocalMachine, OnPolicyChanged);
        using var userPolicyWatcher = new PolicyWatcher(RegistryHive.CurrentUser, OnPolicyChanged);
        Application.AddMessageFilter(idle);
        try { Application.Run(new MainForm(controller, showLoginOnStart: requireLogin && !startHidden)); }
        finally { Application.RemoveMessageFilter(idle); }
    }

    private static void RunInstall(Mutex mutex)
    {
        var paths = UserInstaller.DefaultPaths();
        using var form = new InstallForm(paths);
        if (form.ShowDialog() != DialogResult.OK)
            return;
        try
        {
            string exe = Environment.ProcessPath ?? throw new InvalidOperationException("Missing application executable.");
            UserInstaller.Install(exe, form.StartWithWindows, paths);
            string startupNote = form.StartWithWindows
                ? "Vaultee is configured to start automatically with Windows."
                : "Vaultee will not start automatically with Windows (you can enable this later in Settings).";
            var launch = MessageBox.Show(
                $"Vaultee has been installed for the current user:\n{paths.InstalledExePath}\n\n" +
                $"Vault data is stored in:\n{paths.DataDirectory}\n\n" +
                $"{startupNote}\n\nLaunch Vaultee now?",
                "Vaultee installed",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Information);
            if (launch == DialogResult.Yes)
            {
                mutex.ReleaseMutex();
                mutex.Dispose();
                using var _ = Process.Start(new ProcessStartInfo(paths.InstalledExePath) { UseShellExecute = true });
            }
        }
        catch (Exception)
        {
            MessageBox.Show(
                "Vaultee could not be installed. Make sure Vaultee is closed and run the published Vaultee.exe single-file executable.",
                "Install Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static void RunUninstall()
    {
        var paths = UserInstaller.DefaultPaths();
        if (MessageBox.Show(
            $"Uninstall Vaultee for the current user?\n\n" +
            $"Your encrypted vault data in:\n{paths.DataDirectory}\nwill NOT be deleted.",
            "Uninstall Vaultee",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;
        try
        {
            UserInstaller.Uninstall(paths);
            MessageBox.Show(
                $"Vaultee has been uninstalled.\n\nYour vault data was preserved in:\n{paths.DataDirectory}",
                "Uninstall Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception)
        {
            MessageBox.Show(
                "Vaultee could not be uninstalled completely. Close any running Vaultee window and try again.",
                "Uninstall Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
