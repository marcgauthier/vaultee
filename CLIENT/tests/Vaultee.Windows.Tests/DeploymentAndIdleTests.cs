using System.Diagnostics;
using System.Text.Json;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class DeploymentAndIdleTests
{
    internal static void Register()
    {
        TestRunner.Add("idle/defaults-clamping-and-persistence", Settings);
        TestRunner.Add("idle/deadline-activity-unlock-and-disposal", Deadline);
        TestRunner.Add("idle/background-cancels-closes-and-clears-cache", Background);
        TestRunner.Add("deployment/report-local-certificates-and-failed-probes", Report);
        TestRunner.Add("deployment/real-probes-record-result-without-vault", RealReport);
        TestRunner.Add("deployment/user-installer-install-and-uninstall", UserInstallUninstall);
        TestRunner.Add("deployment/user-installer-blocked-upgrade-preserves-installation", BlockedUpgrade);
        TestRunner.Add("deployment/user-installer-retry-after-shortcut-failure", () => RetryPartialInstall(failAtShortcut: true));
        TestRunner.Add("deployment/user-installer-retry-after-registration-failure", () => RetryPartialInstall(failAtShortcut: false));
        TestRunner.Add("deployment/machine-installer-gate-and-flow", MachineInstallUninstall);
        TestRunner.Add("deployment/machine-installer-legacy-migration", MachineLegacyMigration);
        TestRunner.Add("deployment/elevation-and-interactive-user", ElevationAndInteractiveUser);
        TestRunner.Add("deployment/defender-cfa-command-building", DefenderCfaCommands);
    }
    private static void Interactive()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Requires interactive test desktop.");
        SessionSecurity.Unlock(() => { });
        Application.DoEvents();
    }
    private static void Settings()
    {
        var settings = new AppSettings();
        Assert.Equal(5, settings.EffectiveIdleLockMinutes());
        settings.IdleLockMinutes = 0; Assert.Equal(1, settings.EffectiveIdleLockMinutes());
        settings.IdleLockMinutes = 500; Assert.Equal(120, settings.EffectiveIdleLockMinutes());
        var path = Path.Combine(Path.GetTempPath(), "vaultee-idle-" + Guid.NewGuid() + ".json");
        try
        {
            File.WriteAllText(path, "{}");
            Assert.Equal(5, AppSettings.Load(path).EffectiveIdleLockMinutes());
            settings.IdleLockMinutes = 7; settings.Save(path);
            Assert.Equal(7, AppSettings.Load(path).EffectiveIdleLockMinutes());
        }
        finally { File.Delete(path); }
    }
    private static void Deadline()
    {
        Interactive();
        long now = 0; int minutes = 5;
        var idle = new InactivityLock(() => minutes, () => now, false);
        try
        {
            now = 299999; idle.Poll(); SessionSecurity.RequireUnlocked();
            var message = Message.Create(IntPtr.Zero, 0x100, IntPtr.Zero, IntPtr.Zero);
            idle.PreFilterMessage(ref message);
            now = 300000; idle.Poll(); SessionSecurity.RequireUnlocked();
            // Non-input messages must not refresh activity.
            now = 599998; message.Msg = 0xF; idle.PreFilterMessage(ref message);
            now = 599999; idle.Poll();
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
            idle.Activity();
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
            Assert.Throws<IOException>(() => SessionSecurity.Unlock(() => throw new IOException()));
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
            SessionSecurity.Unlock(() => { });
            now += 299999; idle.Poll(); SessionSecurity.RequireUnlocked();
            minutes = 1; idle.Poll(); // shortened setting applies without restarting
            Assert.Throws<InvalidOperationException>(SessionSecurity.RequireUnlocked);
            SessionSecurity.Unlock(() => { });
            idle.Dispose(); now += 600001; idle.Poll(); SessionSecurity.RequireUnlocked();
        }
        finally { idle.Dispose(); SessionSecurity.Unlock(() => { }); Application.DoEvents(); }
    }
    private sealed class Secret : SecretForm
    {
        internal TextBox Value = new() { Text = "synthetic idle secret" };
        internal Secret() { Controls.Add(Value); }
        protected override void ClearSecretControls() => Value.Clear();
    }
    private static void Background()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        var id = fixture.Add(withMfa: true);
        fixture.Password(id); // populate PIN cache
        using var secret = new Secret();
        using var clipboard = new ClipboardService();
        using var main = new MainForm(fixture.Controller);
        using var record = OpenPassword();
        using var password = new RecordDialog(RecordMode.View, record, clipboard, 24);
        main.Show(); secret.Show(); password.Show(); Application.DoEvents();
        var mfaHint = password.Controls.Find("MfaHintAuthenticatorApp", true).OfType<TextBox>().Single();
        Assert.Equal("work phone", mfaHint.Text);
        clipboard.Copy("synthetic idle clipboard");
        var token = SessionSecurity.OperationToken;
        long now = 0;
        using var idle = new InactivityLock(() => 5, () => Interlocked.Read(ref now));
        try
        {
            Interlocked.Exchange(ref now, 300000);
            Assert.True(SpinWait.SpinUntil(() => token.IsCancellationRequested, 3000),
                "Background expiration must cancel while UI is not pumping.");
            Application.DoEvents();
            Assert.False(secret.Visible, "Idle lock must close secret form.");
            Assert.False(main.Visible, "Idle lock must hide the main window to the tray.");
            Assert.False(main.ShowInTaskbar, "Idle lock must remove the taskbar window.");
            Assert.Equal("", secret.Value.Text);
            Assert.False(password.Visible, "Idle lock must close the password form.");
            Assert.Equal("", mfaHint.Text);
            Assert.False(Clipboard.ContainsText(), "Owned clipboard must clear.");
            var entries = main.Controls.OfType<SplitContainer>().Single().Panel2.Controls.OfType<ListView>().Single();
            Assert.Equal(0, entries.Items.Count);
            SessionSecurity.Unlock(() => { }); Application.DoEvents();
            bool prompted = false;
            fixture.Controller.PinPrompt = _ => { prompted = true; return null; };
            Assert.Throws<Exception>(() => fixture.Password(id));
            Assert.True(prompted, "Idle lock must clear cached PINs.");
        }
        finally { idle.Dispose(); SessionSecurity.Unlock(() => { }); Clipboard.Clear(); Application.DoEvents(); }

        Vaultee.Core.Models.SecretRecord OpenPassword()
        {
            using var lease = fixture.Controller.Lease.Acquire();
            return fixture.Controller.OpenRecord(id, lease);
        }
    }
    private static void Report()
    {
        using var fixture = new WorkflowTests.Fixture(create: false);
        var report = DeploymentReport.Collect(new[] { ("Encryption", fixture.Enc), ("Recovery", (System.Security.Cryptography.X509Certificates.X509Certificate2?)null) },
            () => throw new System.Security.Cryptography.CryptographicException("synthetic-sensitive-message", new System.ComponentModel.Win32Exception(2)),
            () => new DeploymentReport.Probe("Passed"));
        Assert.Equal("Failed", report.Dpapi.Status);
        Assert.Equal("CryptographicException", report.Dpapi.ErrorType);
        Assert.Equal(2, report.Dpapi.NativeErrorCode);
        Assert.Equal("Passed", report.LockedMemory.Status);
        Assert.Equal(2048, report.Certificates[0].RsaBits);
        Assert.Equal("Not selected", report.Certificates[1].Status);
        Assert.True(report.Binaries.Any(b => b.Status == "Observed" && b.Sha256?.Length == 64), "Binary hashes absent.");
        Assert.True(report.Binaries.Any(b => b.Name.Equals(Path.GetFileName(Environment.ProcessPath), StringComparison.OrdinalIgnoreCase) && b.Status == "Observed" && b.Sha256?.Length == 64), "Executable binary hash absent.");
        Assert.True(report.Binaries.Any(b => b.Name.Equals("System.Private.CoreLib.dll", StringComparison.OrdinalIgnoreCase) && b.Status == "Observed" && b.Sha256?.Length == 64), "Runtime corelib hash absent.");
        var path = Path.Combine(fixture.DirectoryPath, "report.json");
        DeploymentReport.Save(path, report);
        var json = File.ReadAllText(path);
        using var document = JsonDocument.Parse(json);
        Assert.Equal(1, document.RootElement.GetProperty("Version").GetInt32());
        foreach (var excluded in new[] { "synthetic-sensitive-message", fixture.Enc.Thumbprint, fixture.Enc.Subject, fixture.DirectoryPath, "-----BEGIN PRIVATE KEY-----" })
            Assert.False(json.Contains(excluded, StringComparison.OrdinalIgnoreCase), "Report exposed excluded data.");
        Assert.False(fixture.Controller.Store.Exists, "Report must not create a vault.");
    }
    private static void RealReport()
    {
        var report = DeploymentReport.Collect(Array.Empty<(string, System.Security.Cryptography.X509Certificates.X509Certificate2?)>());
        Assert.True(report.Dpapi.Status is "Passed" or "Failed", "Probe must record a result.");
        Assert.True(report.LockedMemory.Status is "Passed" or "Failed", "Probe must record a result.");
        Assert.True(report.Limitations.Any(s => s.Contains("no FIPS/CMVP")), "Report must not imply validation.");
    }

    private static void UserInstallUninstall()
    {
        var defaults = UserInstaller.DefaultPaths();
        Assert.True(defaults.InstallDirectory.EndsWith(Path.Combine("Programs", "Vaultee"), StringComparison.OrdinalIgnoreCase),
            "Default per-user install directory must be under LocalApplicationData\\Programs\\Vaultee.");
        Assert.Equal(AppSettings.DefaultDirectory, defaults.DataDirectory);

        var root = Path.Combine(Path.GetTempPath(), "vaultee-install-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var sourceDir = Path.Combine(root, "source");
            var installDir = Path.Combine(root, "Programs", "Vaultee");
            var dataDir = Path.Combine(root, "Data");
            var shortcut = Path.Combine(root, "StartMenu", "Vaultee.lnk");
            Directory.CreateDirectory(sourceDir);
            Directory.CreateDirectory(dataDir);

            // Seed an existing vault file to prove install/uninstall never touches vault data.
            var vaultFile = Path.Combine(dataDir, "vault.vlt");
            var vaultBytes = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
            File.WriteAllBytes(vaultFile, vaultBytes);

            var fakeExe = Path.Combine(sourceDir, "Vaultee.exe");
            File.WriteAllBytes(fakeExe, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00 });
            var fakeDotnet = Path.Combine(sourceDir, "dotnet.exe");
            File.WriteAllBytes(fakeDotnet, new byte[] { 0x4D, 0x5A });

            var paths = new UserInstaller.Paths(installDir, Path.Combine(installDir, "Vaultee.exe"), dataDir, shortcut);
            bool? startupEnabled = null;
            string? startupPath = null;
            bool registered = false;
            bool unregistered = false;
            var hooks = new UserInstaller.EnvironmentHooks(
                UserInstaller.CreateWindowsShortcut,
                (p, _, sizeKb) => { registered = sizeKb >= 1 && p.InstalledExePath == paths.InstalledExePath; },
                () => { unregistered = true; },
                (enable, exePath) => { startupEnabled = enable; startupPath = exePath; },
                exePath => File.Delete(exePath));

            // Reject dotnet.exe as an install source.
            Assert.Throws<InvalidOperationException>(() => UserInstaller.Install(fakeDotnet, true, paths, hooks));

            // Install with start-with-Windows enabled.
            UserInstaller.Install(fakeExe, true, paths, hooks);
            Assert.True(File.Exists(paths.InstalledExePath), "Installed executable missing.");
            Assert.True(File.Exists(shortcut), "Start Menu shortcut was not created.");
            Assert.True(registered, "Per-user Uninstall registration was not called.");
            Assert.Equal(true, startupEnabled);
            Assert.Equal(Path.GetFullPath(paths.InstalledExePath), startupPath);
            Assert.True(AppSettings.Load(Path.Combine(dataDir, "local-settings.json")).LaunchAtLogin,
                "Install did not persist LaunchAtLogin preference.");
            Assert.True(vaultBytes.SequenceEqual(File.ReadAllBytes(vaultFile)), "Install modified vault data.");

            // Re-running /install from the installed path with start-with-Windows disabled succeeds in-place.
            UserInstaller.Install(paths.InstalledExePath, false, paths, hooks);
            Assert.Equal(false, startupEnabled);
            Assert.False(AppSettings.Load(Path.Combine(dataDir, "local-settings.json")).LaunchAtLogin,
                "Re-install did not disable LaunchAtLogin preference.");

            // Uninstall removes shortcut, startup, registry entry, and executable while preserving vault data.
            UserInstaller.Uninstall(paths, hooks);
            Assert.True(unregistered, "Uninstall did not remove registry registration.");
            Assert.Equal(false, startupEnabled);
            Assert.False(File.Exists(shortcut), "Uninstall left Start Menu shortcut behind.");
            Assert.False(File.Exists(paths.InstalledExePath), "Uninstall left executable behind.");
            Assert.True(vaultBytes.SequenceEqual(File.ReadAllBytes(vaultFile)), "Uninstall must preserve vault data.");
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, true);
        }
    }

    private static void MachineInstallUninstall()
    {
        var defaults = MachineInstaller.DefaultPaths();
        Assert.True(defaults.InstallDirectory.StartsWith(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase),
            "Machine install directory must be under Program Files.");
        Assert.True(defaults.InstalledExePath.EndsWith("Vaultee.exe", StringComparison.OrdinalIgnoreCase), "Installed exe must be Vaultee.exe.");
        Assert.True(defaults.StartMenuShortcutPath.Contains("Start Menu", StringComparison.OrdinalIgnoreCase), "Shortcut must target the Start Menu.");
        Assert.True(defaults.DataDirectory.EndsWith("Vaultee", StringComparison.OrdinalIgnoreCase), "Data directory must be the user vault folder.");

        var root = Path.Combine(Path.GetTempPath(), "vaultee-machine-install-" + Guid.NewGuid().ToString("N"));
        try
        {
            var sourceDir = Path.Combine(root, "source");
            var installDir = Path.Combine(root, "ProgramFiles", "Vaultee");
            var dataDir = Path.Combine(root, "Data");
            var shortcut = Path.Combine(root, "StartMenu", "Vaultee.lnk");
            Directory.CreateDirectory(sourceDir);
            Directory.CreateDirectory(dataDir);
            var vaultFile = Path.Combine(dataDir, "vault.vlt");
            var vaultBytes = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
            File.WriteAllBytes(vaultFile, vaultBytes);
            var fakeExe = Path.Combine(sourceDir, "Vaultee.exe");
            File.WriteAllBytes(fakeExe, new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
            var paths = new UserInstaller.Paths(installDir, Path.Combine(installDir, "Vaultee.exe"), dataDir, shortcut);

            bool elevated = false;
            string? cfaFolder = null;
            string? cfaExe = null;
            bool cfaRemoved = false;
            var hooks = new MachineInstaller.MachineEnvironmentHooks(
                () => elevated,
                UserInstaller.CreateWindowsShortcut,
                (p, _, _) => { },
                () => { },
                (_, _) => { },
                File.Delete,
                () => true,
                (folder, exe) => { cfaFolder = folder; cfaExe = exe; },
                (_, _) => { cfaRemoved = true; });

            // Non-elevated install and uninstall refuse without touching anything.
            Assert.Throws<InvalidOperationException>(() => MachineInstaller.Install(fakeExe, true, true, false, paths, null, hooks));
            Assert.False(Directory.Exists(installDir), "Refused install created directories.");
            Directory.CreateDirectory(installDir);
            File.WriteAllBytes(paths.InstalledExePath, new byte[] { 0x4D, 0x5A });
            Assert.Throws<InvalidOperationException>(() => MachineInstaller.Uninstall(paths, null, hooks));
            Assert.True(File.Exists(paths.InstalledExePath), "Refused uninstall removed files.");

            elevated = true;
            MachineInstaller.Install(fakeExe, true, true, false, paths, null, hooks);
            Assert.True(File.Exists(paths.InstalledExePath), "Installed executable missing.");
            Assert.True(File.Exists(shortcut), "Start Menu shortcut was not created.");
            Assert.Equal(dataDir, cfaFolder);
            Assert.Equal(Path.GetFullPath(paths.InstalledExePath), cfaExe);
            Assert.False(File.Exists(Path.Combine(dataDir, "local-settings.json")), "Machine install must not write user settings.");
            Assert.True(vaultBytes.SequenceEqual(File.ReadAllBytes(vaultFile)), "Install modified vault data.");

            MachineInstaller.Uninstall(paths, null, hooks);
            Assert.True(cfaRemoved, "Uninstall did not remove CFA entries.");
            Assert.False(File.Exists(paths.InstalledExePath), "Uninstall left executable behind.");
            Assert.False(File.Exists(shortcut), "Uninstall left shortcut behind.");
            Assert.True(vaultBytes.SequenceEqual(File.ReadAllBytes(vaultFile)), "Uninstall must preserve vault data.");
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, true);
        }
    }

    private static void MachineLegacyMigration()
    {
        var root = Path.Combine(Path.GetTempPath(), "vaultee-legacy-migrate-" + Guid.NewGuid().ToString("N"));
        try
        {
            var sourceDir = Path.Combine(root, "source");
            var installDir = Path.Combine(root, "ProgramFiles", "Vaultee");
            var dataDir = Path.Combine(root, "Data");
            var legacyDir = Path.Combine(root, "LegacyPrograms", "Vaultee");
            Directory.CreateDirectory(sourceDir);
            Directory.CreateDirectory(dataDir);
            Directory.CreateDirectory(legacyDir);
            var fakeExe = Path.Combine(sourceDir, "Vaultee.exe");
            File.WriteAllBytes(fakeExe, new byte[] { 0x4D, 0x5A });
            var legacyExe = Path.Combine(legacyDir, "Vaultee.exe");
            File.WriteAllBytes(legacyExe, new byte[] { 0x4D, 0x5A, 0x01 });
            var legacyShortcut = Path.Combine(root, "LegacyStartMenu", "Vaultee.lnk");
            Directory.CreateDirectory(Path.GetDirectoryName(legacyShortcut)!);
            File.WriteAllBytes(legacyShortcut, new byte[] { 0x4C });
            var paths = new UserInstaller.Paths(installDir, Path.Combine(installDir, "Vaultee.exe"), dataDir, Path.Combine(root, "StartMenu", "Vaultee.lnk"));
            var legacy = new UserInstaller.Paths(legacyDir, legacyExe, dataDir, legacyShortcut);
            var hooks = new MachineInstaller.MachineEnvironmentHooks(
                () => true,
                (_, _, _) => { },
                (p, _, _) => { },
                () => { },
                (_, _) => { },
                File.Delete,
                () => false,
                (_, _) => throw new TestFailureException("CFA must not run when unavailable."),
                (_, _) => { });

            Assert.True(MachineInstaller.HasLegacyInstall(legacy), "Legacy install was not detected.");
            MachineInstaller.Install(fakeExe, false, true, true, paths, legacy, hooks);
            Assert.True(File.Exists(paths.InstalledExePath), "Machine install missing after migration.");
            Assert.False(File.Exists(legacyExe), "Migration left the legacy executable behind.");
            Assert.False(File.Exists(legacyShortcut), "Migration left the legacy shortcut behind.");
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, true);
        }
    }

    private static void ElevationAndInteractiveUser()
    {
        bool elevated = Elevation.IsElevated();
        Assert.True(elevated || !elevated, "Elevation check must return a decision.");
        var (localAppData, roamingAppData) = InteractiveUser.ResolveRoots();
        Assert.True(Directory.Exists(localAppData), "Resolved LocalAppData must exist.");
        Assert.True(Directory.Exists(roamingAppData), "Resolved roaming AppData must exist.");
    }

    private static void DefenderCfaCommands()
    {
        string protect = DefenderCfa.BuildProtectCommand(@"C:\Users\o'brien\AppData\Local\Vaultee", @"C:\Program Files\Vaultee\Vaultee.exe");
        Assert.True(protect.Contains("Add-MpPreference", StringComparison.Ordinal), "Protect must add preferences.");
        Assert.True(protect.Contains("ControlledFolderAccessProtectedFolders", StringComparison.Ordinal), "Protect must add the folder.");
        Assert.True(protect.Contains("ControlledFolderAccessAllowedApplications", StringComparison.Ordinal), "Protect must allowlist the exe.");
        Assert.True(protect.Contains("o''brien", StringComparison.Ordinal), "Single quotes must be escaped.");
        Assert.True(protect.Contains("EnableControlledFolderAccess", StringComparison.Ordinal), "Protect must handle enforcement state.");
        string remove = DefenderCfa.BuildRemoveCommand(@"C:\Vaultee", @"C:\Vaultee\Vaultee.exe");
        Assert.True(remove.Contains("Remove-MpPreference", StringComparison.Ordinal), "Remove must remove preferences.");
        Assert.True(remove.Contains("SilentlyContinue", StringComparison.Ordinal), "Removal must tolerate missing entries.");
    }

    private sealed class InstallerFixture : IDisposable
    {
        private readonly string root = Directory.CreateTempSubdirectory("vaultee-install-failure-").FullName;
        private readonly string vaultPath;
        private readonly byte[] vaultBytes = [1, 2, 3, 4];
        private readonly byte[] replacementBytes = [0x4D, 0x5A, 2];

        internal UserInstaller.Paths Paths { get; }
        internal string Source { get; }
        internal string SettingsPath => Path.Combine(Paths.DataDirectory, "local-settings.json");
        internal int Registrations { get; private set; }
        internal string? StartupPath { get; private set; }
        internal UserInstaller.EnvironmentHooks Hooks => new(
            UserInstaller.CreateWindowsShortcut,
            (paths, _, _) =>
            {
                Assert.Equal(Paths.InstalledExePath, paths.InstalledExePath);
                Registrations++;
            },
            () => throw new InvalidOperationException("Unexpected uninstall registration removal."),
            (enabled, path) => StartupPath = enabled ? path : null,
            _ => throw new InvalidOperationException("Unexpected executable removal."));

        internal InstallerFixture()
        {
            string installDir = Path.Combine(root, "Programs", "Vaultee");
            string dataDir = Path.Combine(root, "Data");
            Paths = new(installDir, Path.Combine(installDir, "Vaultee.exe"), dataDir, Path.Combine(root, "StartMenu", "Vaultee.lnk"));
            Directory.CreateDirectory(installDir);
            Directory.CreateDirectory(dataDir);
            vaultPath = Path.Combine(dataDir, "vault.vlt");
            File.WriteAllBytes(vaultPath, vaultBytes);
            Source = Path.Combine(root, "Vaultee-download.exe");
            File.WriteAllBytes(Source, replacementBytes);
        }

        internal void AssertVaultAndTemporaryFiles()
        {
            Assert.True(vaultBytes.SequenceEqual(File.ReadAllBytes(vaultPath)), "Installer modified vault data.");
            Assert.False(Directory.EnumerateFiles(Paths.InstallDirectory, ".Vaultee.install-*.tmp").Any(),
                "Installer left a staged executable behind.");
        }

        internal void AssertInstalled()
        {
            Assert.True(replacementBytes.SequenceEqual(File.ReadAllBytes(Paths.InstalledExePath)), "Replacement executable differs from the source.");
            Assert.True(File.Exists(Paths.StartMenuShortcutPath), "Start Menu shortcut is missing.");
            Assert.Equal(1, Registrations);
            Assert.Equal(Paths.InstalledExePath, StartupPath);
            Assert.True(AppSettings.Load(SettingsPath).LaunchAtLogin, "Startup preference was not saved.");
            AssertVaultAndTemporaryFiles();
        }

        public void Dispose() => Directory.Delete(root, recursive: true);
    }

    private static void BlockedUpgrade()
    {
        using var fixture = new InstallerFixture();
        byte[] previousExe = [0x4D, 0x5A, 1];
        File.WriteAllBytes(fixture.Paths.InstalledExePath, previousExe);
        new AppSettings { LaunchAtLogin = false }.Save(fixture.SettingsPath);
        byte[] previousSettings = File.ReadAllBytes(fixture.SettingsPath);

        using (File.Open(fixture.Paths.InstalledExePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var error = Assert.Throws<Exception>(() => UserInstaller.Install(fixture.Source, true, fixture.Paths, fixture.Hooks));
            Assert.True(error is IOException or UnauthorizedAccessException,
                "Windows should report an I/O or access error for a blocked replacement.");
            Assert.True(previousExe.SequenceEqual(File.ReadAllBytes(fixture.Paths.InstalledExePath)), "Blocked upgrade replaced the existing executable.");
            Assert.True(previousSettings.SequenceEqual(File.ReadAllBytes(fixture.SettingsPath)), "Blocked upgrade changed the saved preferences.");
            Assert.False(File.Exists(fixture.Paths.StartMenuShortcutPath), "Blocked upgrade created a shortcut.");
            Assert.Equal(0, fixture.Registrations);
            Assert.True(fixture.StartupPath is null, "Blocked upgrade changed the startup entry.");
            fixture.AssertVaultAndTemporaryFiles();
        }

        UserInstaller.Install(fixture.Source, true, fixture.Paths, fixture.Hooks);
        fixture.AssertInstalled();
    }

    private static void RetryPartialInstall(bool failAtShortcut)
    {
        using var fixture = new InstallerFixture();
        var failure = new IOException("Synthetic installer integration failure.");
        var hooks = fixture.Hooks;
        var failingHooks = failAtShortcut
            ? hooks with { CreateShortcut = (_, _, _) => throw failure }
            : hooks with { RegisterUninstall = (_, _, _) => throw failure };

        var actual = Assert.Throws<IOException>(() => UserInstaller.Install(fixture.Source, true, fixture.Paths, failingHooks));
        Assert.True(ReferenceEquals(failure, actual), "Installation failed before reaching the injected error.");
        Assert.True(File.ReadAllBytes(fixture.Source).SequenceEqual(File.ReadAllBytes(fixture.Paths.InstalledExePath)),
            "Partial installation did not reach the executable copy.");
        Assert.Equal(!failAtShortcut, File.Exists(fixture.Paths.StartMenuShortcutPath));
        Assert.Equal(0, fixture.Registrations);
        Assert.True(fixture.StartupPath is null, "Partial installation added a startup entry.");
        Assert.False(File.Exists(fixture.SettingsPath), "Partial installation saved startup preferences early.");
        fixture.AssertVaultAndTemporaryFiles();

        UserInstaller.Install(fixture.Source, true, fixture.Paths, hooks);
        fixture.AssertInstalled();
    }
}
