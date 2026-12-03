using System.Security.AccessControl;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserHostInstallerTests
{
    private const string ChromeId = "abcdefghijklmnopabcdefghijklmnop";
    private const string EdgeId = "ponmlkjihgfedcbaponmlkjihgfedcba";

    internal static void Register()
    {
        TestRunner.Add("browser-install/per-user-install-registers-and-reports", InstallRegisters);
        TestRunner.Add("browser-install/conflict-requires-explicit-repair", ConflictRepair);
        TestRunner.Add("browser-install/uninstall-removes-only-owned-keys", UninstallOwnedOnly);
        TestRunner.Add("browser-install/rejects-unsigned-source-and-bad-ids", RejectsBadInput);
        TestRunner.Add("browser-install/firefox-fails-closed", FirefoxClosed);
        TestRunner.Add("browser-install/downgrade-refused", DowngradeRefused);
        TestRunner.Add("browser-install/failed-update-restores", FailedUpdateRestores);
    }

    private sealed class Fixture : IDisposable
    {
        internal readonly string Root = Path.Combine(Path.GetTempPath(), "VaulteeBrowserInstall-" + Guid.NewGuid().ToString("N"));
        internal readonly Dictionary<string, string> Registry = new(StringComparer.Ordinal);
        internal BrowserHostInstaller.Paths Paths => BrowserHostInstaller.DefaultPaths(Root);
        internal BrowserHostInstaller.EnvironmentHooks Hooks => new(
            key => Registry.TryGetValue(key, out var value) ? value : null,
            (key, value) => Registry[key] = value,
            key => Registry.Remove(key),
            _ => "FAKETHUMB");
        internal string SourceExe()
        {
            string source = Path.Combine(Root, "source", "Vaultee.BrowserHost.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(source)!);
            File.WriteAllBytes(source, [0x4D, 0x5A]);
            return source;
        }
        public void Dispose()
        {
            try { if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true); } catch { }
        }
    }

    private static void InstallRegisters()
    {
        using var fixture = new Fixture();
        BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks);
        var paths = fixture.Paths;
        Assert.True(File.Exists(paths.HostExePath), "Host executable was not installed.");
        string chrome = File.ReadAllText(paths.ChromeManifestPath);
        Assert.True(chrome.Contains("com.vaultee.browser_dev") && chrome.Contains(ChromeId) && !chrome.Contains("args"),
            "Chrome manifest is wrong: " + chrome);
        Assert.True(File.ReadAllText(paths.EdgeManifestPath).Contains(EdgeId), "Edge manifest lacks its ID.");
        var status = BrowserHostInstaller.Status(development: true, fixture.Paths, fixture.Hooks);
        Assert.True(status.HostPresent && status.ChromeRegistered && status.EdgeRegistered, "Install status is wrong.");
        var acl = new FileInfo(paths.ChromeManifestPath).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        Assert.True(acl.AreAccessRulesProtected, "Manifest ACL inherits.");
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(System.Security.Principal.SecurityIdentifier));
        Assert.True(rules.Count == 1, "Manifest ACL is not user-only.");
    }

    private static void ConflictRepair()
    {
        using var fixture = new Fixture();
        var paths = fixture.Paths;
        fixture.Registry[@"Software\Google\Chrome\NativeMessagingHosts\com.vaultee.browser_dev"] = @"C:\foreign\host.json";
        var blocked = Assert.Throws<InvalidOperationException>(() =>
            BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks));
        Assert.True(blocked.Message.Contains("conflict", StringComparison.OrdinalIgnoreCase), "Conflict not reported: " + blocked.Message);
        BrowserHostInstaller.Repair(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks);
        Assert.Equal(Path.GetFullPath(paths.ChromeManifestPath),
            fixture.Registry[@"Software\Google\Chrome\NativeMessagingHosts\com.vaultee.browser_dev"]);
    }

    private static void UninstallOwnedOnly()
    {
        using var fixture = new Fixture();
        BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks);
        const string EdgeKey = "Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.vaultee.browser_dev";
        const string ChromeKey = "Software\\Google\\Chrome\\NativeMessagingHosts\\com.vaultee.browser_dev";
        fixture.Registry[EdgeKey] = "C:\\foreign\\edge.json";
        BrowserHostInstaller.Uninstall(development: true, fixture.Paths, fixture.Hooks);
        Assert.False(File.Exists(fixture.Paths.HostExePath), "Host executable was not removed.");
        Assert.False(fixture.Registry.ContainsKey(ChromeKey),
            "Owned Chrome registration was not removed.");
        Assert.True(fixture.Registry.TryGetValue(EdgeKey, out var kept) &&
            kept == "C:\\foreign\\edge.json", "Foreign Edge registration was touched.");
    }

    private static void RejectsBadInput()
    {
        using var fixture = new Fixture();
        var unsigned = new BrowserHostInstaller.EnvironmentHooks(fixture.Hooks.ReadRegistryDefault,
            fixture.Hooks.WriteRegistryDefault, fixture.Hooks.DeleteRegistryKey,
            _ => throw new InvalidOperationException("unsigned"));
        Assert.Throws<InvalidOperationException>(() =>
            BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, unsigned));
        Assert.Throws<InvalidOperationException>(() =>
            BrowserHostInstaller.Install(fixture.SourceExe(), "short", EdgeId, development: true, fixture.Paths, fixture.Hooks));
        string wrongName = Path.Combine(fixture.Root, "source", "Vaultee.exe");
        File.WriteAllBytes(wrongName, [0x4D, 0x5A]);
        Assert.Throws<InvalidOperationException>(() =>
            BrowserHostInstaller.Install(wrongName, ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks));
    }

    private static void FirefoxClosed()
    {
        var error = Assert.Throws<InvalidOperationException>(BrowserHostInstaller.InstallFirefox);
        Assert.True(error.Message.Contains("Firefox", StringComparison.Ordinal), "Firefox refusal is wrong: " + error.Message);
    }

    private static void DowngradeRefused()
    {
        using var fixture = new Fixture();
        BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks);
        var versions = fixture.Hooks with { ReadFileVersion = path => path == fixture.SourceExe() ? new Version(1, 0) : new Version(2, 0) };
        var error = Assert.Throws<InvalidOperationException>(() =>
            BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, versions));
        Assert.True(error.Message.Contains("older version", StringComparison.Ordinal), "Downgrade not refused: " + error.Message);
    }

    private static void FailedUpdateRestores()
    {
        using var fixture = new Fixture();
        BrowserHostInstaller.Install(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, fixture.Hooks);
        byte[] before = File.ReadAllBytes(fixture.Paths.HostExePath);
        var failing = new BrowserHostInstaller.EnvironmentHooks(fixture.Hooks.ReadRegistryDefault,
            (key, value) => { if (key.Contains("Edge")) throw new IOException("Synthetic registry failure."); fixture.Hooks.WriteRegistryDefault(key, value); },
            fixture.Hooks.DeleteRegistryKey, fixture.Hooks.VerifySigner);
        Assert.Throws<IOException>(() =>
            BrowserHostInstaller.Repair(fixture.SourceExe(), ChromeId, EdgeId, development: true, fixture.Paths, failing));
        Assert.True(File.ReadAllBytes(fixture.Paths.HostExePath).SequenceEqual(before), "Previous host was not restored.");
        Assert.True(File.Exists(fixture.Paths.ChromeManifestPath), "Previous manifests were not restored.");
    }
}
