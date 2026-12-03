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
            // Hidden (logon) starts exit silently so a machine-wide plus a
            // per-user startup entry can never double-prompt.
            if (options.StartHidden)
                return;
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
        if (!Elevation.IsElevated())
        {
            MessageBox.Show(
                "Installing Vaultee requires administrator privileges.\n\nRight-click Vaultee.exe, choose \"Run as administrator\", then run with /install again.",
                "Install Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        var paths = MachineInstaller.DefaultPaths();
        var (localAppData, roamingAppData) = InteractiveUser.ResolveRoots();
        var legacy = UserInstaller.DefaultPaths(localAppData, roamingAppData);
        bool legacyDetected = MachineInstaller.HasLegacyInstall(legacy);
        using var form = new InstallForm(paths, legacyDetected, DefenderCfa.IsManageable());
        if (form.ShowDialog() != DialogResult.OK)
            return;
        try
        {
            string exe = Environment.ProcessPath ?? throw new InvalidOperationException("Missing application executable.");
            MachineInstaller.Install(exe, form.StartWithWindows, form.ConfigureCfa, form.RemoveLegacy, paths, legacy);
            string startupNote = form.StartWithWindows
                ? "Vaultee is configured to start automatically with Windows for all users."
                : "Vaultee will not start automatically with Windows.";
            var launch = MessageBox.Show(
                $"Vaultee has been installed for all users:\n{paths.InstalledExePath}\n\n" +
                $"Each user's vault data stays in their own profile.\n\n" +
                $"{startupNote}\n\nLaunch Vaultee now?",
                "Vaultee installed",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Information);
            if (launch == DialogResult.Yes)
            {
                mutex.ReleaseMutex();
                mutex.Dispose();
                // Launch unelevated through Explorer so the app never inherits the installer's admin token.
                using var _ = Process.Start(new ProcessStartInfo("explorer.exe", $"\"{paths.InstalledExePath}\"")
                {
                    UseShellExecute = true
                });
            }
        }
        catch (Exception)
        {
            MessageBox.Show(
                "Vaultee could not be installed. Make sure Vaultee is closed and run the published Vaultee.exe single-file executable as administrator.",
                "Install Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static void RunUninstall()
    {
        if (!Elevation.IsElevated())
        {
            MessageBox.Show(
                "Uninstalling Vaultee requires administrator privileges.\n\nRight-click Vaultee.exe, choose \"Run as administrator\", then run with /uninstall again.",
                "Uninstall Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        var paths = MachineInstaller.DefaultPaths();
        var (localAppData, roamingAppData) = InteractiveUser.ResolveRoots();
        var legacy = UserInstaller.DefaultPaths(localAppData, roamingAppData);
        string legacyNote = MachineInstaller.HasLegacyInstall(legacy)
            ? "\n\nA legacy per-user install was found and will also be removed (its vault data stays)."
            : "";
        if (MessageBox.Show(
            $"Uninstall Vaultee for all users?{legacyNote}\n\n" +
            $"Encrypted vault data in user profiles will NOT be deleted.",
            "Uninstall Vaultee",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;
        try
        {
            MachineInstaller.Uninstall(paths, legacy);
            MessageBox.Show(
                "Vaultee has been uninstalled.\n\nVault data in user profiles was preserved.",
                "Uninstall Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception)
        {
            MessageBox.Show(
                "Vaultee could not be uninstalled completely. Close any running Vaultee window and try again as administrator.",
                "Uninstall Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
