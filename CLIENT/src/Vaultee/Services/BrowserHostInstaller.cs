using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Microsoft.Win32;

namespace Vaultee.Services;

// Optional per-user browser native-host installation. No elevation, no HKLM,
// no service, no network listener, no PATH resolution. Installing or
// registering never enables integration or pairs a browser; the Settings
// opt-in and pairing ceremony stay separate explicit user actions.
// Follows the UserInstaller hooks pattern so tests never touch real
// registry keys or install roots.
internal static class BrowserHostInstaller
{
    internal const string ProductionHostName = "com.vaultee.browser";
    internal const string DevelopmentHostName = "com.vaultee.browser_dev";

    internal sealed record Paths(
        string InstallDirectory,
        string HostExePath,
        string BrowserDirectory,
        string ChromeManifestPath,
        string EdgeManifestPath);

    internal sealed record EnvironmentHooks(
        Func<string, string?> ReadRegistryDefault,
        Action<string, string> WriteRegistryDefault,
        Action<string> DeleteRegistryKey,
        Func<string, string> VerifySigner,
        Func<string, Version>? ReadFileVersion = null);

    internal static Paths DefaultPaths(string? localAppDataRoot = null)
    {
        string localAppData = localAppDataRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string installDir = Path.Combine(localAppData, "Programs", "Vaultee");
        string browserDir = Path.Combine(installDir, "browser");
        return new Paths(
            installDir,
            Path.Combine(installDir, "Vaultee.BrowserHost.exe"),
            browserDir,
            Path.Combine(browserDir, "chrome-host.json"),
            Path.Combine(browserDir, "edge-host.json"));
    }

    internal static EnvironmentHooks DefaultHooks() => new(
        ReadNativeHostRegistration,
        WriteNativeHostRegistration,
        DeleteNativeHostRegistration,
        VerifyAuthenticodeSigner);

    // Expected signer thumbprint, derived from the running desktop build so
    // the host must be signed by whoever signed Vaultee itself.
    internal static string VerifyAuthenticodeSigner(string filePath)
    {
        string self = Environment.ProcessPath ?? throw new InvalidOperationException("Missing application executable.");
        // No loader-based Authenticode API exists in the referenced frameworks;
        // CreateFromSignedFile remains functional. Scoped to these two calls.
#pragma warning disable SYSLIB0057
        var host = X509Certificate.CreateFromSignedFile(filePath);
        var desktop = X509Certificate.CreateFromSignedFile(self);
#pragma warning restore SYSLIB0057
        string hostSigner = host.GetCertHashString();
        string desktopSigner = desktop.GetCertHashString();
        if (string.IsNullOrEmpty(hostSigner) ||
            !string.Equals(hostSigner, desktopSigner, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The browser host signer does not match this Vaultee build.");
        return hostSigner;
    }

    internal static void Install(string hostSourceExePath, string chromeExtensionId, string edgeExtensionId,
        bool development, Paths? paths = null, EnvironmentHooks? hooks = null)
    {
        ValidateExtensionId(chromeExtensionId);
        ValidateExtensionId(edgeExtensionId);
        string source = ValidateLocalExecutable(hostSourceExePath);
        var p = paths ?? DefaultPaths();
        var h = hooks ?? DefaultHooks();
        h.VerifySigner(source);

        Directory.CreateDirectory(p.InstallDirectory);
        Directory.CreateDirectory(p.BrowserDirectory);
        string hostName = development ? DevelopmentHostName : ProductionHostName;
        RequireCompatibleVersion(source, p.HostExePath, h);
        string? backupDirectory = BackupExisting(p);
        try
        {
            UserInstaller.CopyExecutable(source, p.InstallDirectory, Path.GetFullPath(p.HostExePath));
            WriteManifest(p.ChromeManifestPath, hostName, Path.GetFullPath(p.HostExePath), chromeExtensionId, chromium: true);
            WriteManifest(p.EdgeManifestPath, hostName, Path.GetFullPath(p.HostExePath), edgeExtensionId, chromium: true);
            Register(p.ChromeManifestPath, hostName, vendor: "Google\\Chrome", h, replace: false);
            try
            {
                Register(p.EdgeManifestPath, hostName, vendor: "Microsoft\\Edge", h, replace: false);
            }
            catch
            {
                UnregisterSelective(p.ChromeManifestPath, hostName, vendor: "Google\\Chrome", h);
                throw;
            }
            DiscardBackup(backupDirectory);
        }
        catch
        {
            RestoreBackup(backupDirectory, p, hostName, h);
            throw;
        }
    }

    // Explicit user-approved repair after a foreign/conflicting registration
    // was reported. Never call this silently from Install.
    internal static void Repair(string hostSourceExePath, string chromeExtensionId, string edgeExtensionId,
        bool development, Paths? paths = null, EnvironmentHooks? hooks = null)
    {
        ValidateExtensionId(chromeExtensionId);
        ValidateExtensionId(edgeExtensionId);
        string source = ValidateLocalExecutable(hostSourceExePath);
        var p = paths ?? DefaultPaths();
        var h = hooks ?? DefaultHooks();
        h.VerifySigner(source);
        Directory.CreateDirectory(p.InstallDirectory);
        Directory.CreateDirectory(p.BrowserDirectory);
        string hostName = development ? DevelopmentHostName : ProductionHostName;
        UserInstaller.CopyExecutable(source, p.InstallDirectory, Path.GetFullPath(p.HostExePath));
        WriteManifest(p.ChromeManifestPath, hostName, Path.GetFullPath(p.HostExePath), chromeExtensionId, chromium: true);
        WriteManifest(p.EdgeManifestPath, hostName, Path.GetFullPath(p.HostExePath), edgeExtensionId, chromium: true);
        Register(p.ChromeManifestPath, hostName, vendor: "Google\\Chrome", h, replace: true);
        Register(p.EdgeManifestPath, hostName, vendor: "Microsoft\\Edge", h, replace: true);
    }

    // Removes only registrations still pointing at our own manifests, plus
    // our owned host files. Vault, settings, and pairings are preserved;
    // revoke or reset those explicitly in the browser dialog first.
    internal static void Uninstall(bool development, Paths? paths = null, EnvironmentHooks? hooks = null)
    {
        var p = paths ?? DefaultPaths();
        var h = hooks ?? DefaultHooks();
        string hostName = development ? DevelopmentHostName : ProductionHostName;
        UnregisterSelective(p.ChromeManifestPath, hostName, vendor: "Google\\Chrome", h);
        UnregisterSelective(p.EdgeManifestPath, hostName, vendor: "Microsoft\\Edge", h);
        foreach (string file in new[] { p.ChromeManifestPath, p.EdgeManifestPath })
        {
            try { if (File.Exists(file)) File.Delete(file); } catch (IOException) { }
        }
        if (File.Exists(p.HostExePath))
            UserInstaller.DeleteOrScheduleSelfRemoval(p.HostExePath);
        foreach (string directory in new[] { p.BrowserDirectory, p.InstallDirectory })
        {
            try
            {
                if (Directory.Exists(directory) && !Directory.EnumerateFileSystemEntries(directory).Any())
                    Directory.Delete(directory);
            }
            catch (IOException) { }
        }
    }

    internal static (bool HostPresent, bool ChromeRegistered, bool EdgeRegistered) Status(
        bool development, Paths? paths = null, EnvironmentHooks? hooks = null)
    {
        var p = paths ?? DefaultPaths();
        var h = hooks ?? DefaultHooks();
        string hostName = development ? DevelopmentHostName : ProductionHostName;
        return (File.Exists(p.HostExePath) && File.Exists(p.ChromeManifestPath) && File.Exists(p.EdgeManifestPath),
            string.Equals(h.ReadRegistryDefault(RegistryPath("Google\\Chrome", hostName)), Path.GetFullPath(p.ChromeManifestPath), StringComparison.OrdinalIgnoreCase),
            string.Equals(h.ReadRegistryDefault(RegistryPath("Microsoft\\Edge", hostName)), Path.GetFullPath(p.EdgeManifestPath), StringComparison.OrdinalIgnoreCase));
    }

    // Firefox uses allowed_extensions instead of allowed_origins and needs a
    // reviewed extension-ID encoding decision (the channel assumes 32-char
    // Chromium a-p IDs). Fail closed until that review exists.
    internal static void InstallFirefox()
    {
        throw new InvalidOperationException("Firefox native messaging is not supported in this release.");
    }

    private static void Register(string manifestPath, string hostName, string vendor, EnvironmentHooks hooks, bool replace)
    {
        string key = RegistryPath(vendor, hostName);
        string? existing = hooks.ReadRegistryDefault(key);
        if (existing is not null && !string.Equals(existing, manifestPath, StringComparison.OrdinalIgnoreCase) && !replace)
            throw new InvalidOperationException(
                $"A conflicting {hostName} registration exists for {vendor}. Choose Repair to replace it explicitly.");
        hooks.WriteRegistryDefault(key, manifestPath);
    }

    private static void UnregisterSelective(string manifestPath, string hostName, string vendor, EnvironmentHooks hooks)
    {
        string key = RegistryPath(vendor, hostName);
        if (string.Equals(hooks.ReadRegistryDefault(key), manifestPath, StringComparison.OrdinalIgnoreCase))
        {
            try { hooks.DeleteRegistryKey(key); }
            catch (IOException) { }
        }
    }

    private static string RegistryPath(string vendor, string hostName) =>
        $@"Software\{vendor}\NativeMessagingHosts\{hostName}";

    private static void RollbackInstall(Paths paths)
    {
        foreach (string file in new[] { paths.ChromeManifestPath, paths.EdgeManifestPath, paths.HostExePath })
        {
            try { if (File.Exists(file)) File.Delete(file); } catch (IOException) { }
        }
    }

    // Compatible-version policy: never install an older relay over a newer
    // one, and never mix a host with a desktop build that cannot parse its
    // protocol version (v1 only; unknown versions reject at runtime).
    private static void RequireCompatibleVersion(string sourceExe, string installedExe, EnvironmentHooks hooks)
    {
        if (!File.Exists(installedExe)) return;
        Version next = hooks.ReadFileVersion is { } read ? read(sourceExe) : ProductVersion(sourceExe);
        Version have = hooks.ReadFileVersion is { } readInstalled ? readInstalled(installedExe) : ProductVersion(installedExe);
        if (next < have)
            throw new InvalidOperationException("Refusing to replace the browser relay with an older version. Uninstall first to downgrade explicitly.");
    }

    private static Version ProductVersion(string exe)
    {
        var info = System.Diagnostics.FileVersionInfo.GetVersionInfo(exe);
        return new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
    }

    private static string? BackupExisting(Paths paths)
    {
        string[] owned = [paths.HostExePath, paths.ChromeManifestPath, paths.EdgeManifestPath];
        if (owned.All(file => !File.Exists(file))) return null;
        string backup = paths.InstallDirectory.TrimEnd(Path.DirectorySeparatorChar) + ".previous";
        try
        {
            if (Directory.Exists(backup)) Directory.Delete(backup, recursive: true);
            Directory.CreateDirectory(backup);
            foreach (string file in owned)
            {
                if (File.Exists(file)) File.Copy(file, Path.Combine(backup, Path.GetFileName(file)));
            }
            return backup;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static void DiscardBackup(string? backupDirectory)
    {
        if (backupDirectory is null) return;
        try { if (Directory.Exists(backupDirectory)) Directory.Delete(backupDirectory, recursive: true); } catch (IOException) { }
    }

    private static void RestoreBackup(string? backupDirectory, Paths paths, string hostName, EnvironmentHooks hooks)
    {
        if (backupDirectory is null || !Directory.Exists(backupDirectory))
        {
            RollbackInstall(paths);
            return;
        }
        try
        {
            foreach (var (file, name) in new[] { (paths.HostExePath, "Vaultee.BrowserHost.exe"), (paths.ChromeManifestPath, "chrome-host.json"), (paths.EdgeManifestPath, "edge-host.json") })
            {
                string saved = Path.Combine(backupDirectory, name);
                if (File.Exists(saved)) File.Copy(saved, file, overwrite: true);
                else if (File.Exists(file)) File.Delete(file);
            }
            foreach (var (manifest, vendor) in new[] { (paths.ChromeManifestPath, "Google\\Chrome"), (paths.EdgeManifestPath, "Microsoft\\Edge") })
            {
                if (File.Exists(manifest)) hooks.WriteRegistryDefault(RegistryPath(vendor, hostName), Path.GetFullPath(manifest));
            }
        }
        catch (IOException)
        {
            RollbackInstall(paths);
        }
        finally { DiscardBackup(backupDirectory); }
    }

    private static void WriteManifest(string manifestPath, string hostName, string hostExePath, string extensionId, bool chromium)
    {
        // No arguments field: the manifest carries the canonical absolute
        // executable path only. Native manifests cannot append flags.
        string json = chromium
            ? $$"""{"name":"{{hostName}}","description":"Vaultee local credential relay","path":"{{Escape(hostExePath)}}","type":"stdio","allowed_origins":["chrome-extension://{{extensionId}}/"]}""" + "\n"
            : throw new InvalidOperationException("Firefox native messaging is not supported in this release.");
        string? directory = Path.GetDirectoryName(manifestPath);
        if (directory is not null) Directory.CreateDirectory(directory);
        string temp = manifestPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temp, json);
            File.Move(temp, manifestPath, overwrite: true);
            RestrictToCurrentUser(manifestPath);
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            throw;
        }

        static string Escape(string value) => value.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private static void RestrictToCurrentUser(string filePath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new InvalidOperationException("Windows user SID unavailable.");
        var security = new FileSecurity();
        security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(filePath).SetAccessControl(security);
    }

    private static void ValidateExtensionId(string value)
    {
        if (value is not { Length: 32 } || value.Any(ch => ch is < 'a' or > 'p'))
            throw new InvalidOperationException("A canonical 32-character Chromium extension ID is required.");
    }

    private static string ValidateLocalExecutable(string? sourceExePath)
    {
        string fullSource = UserInstaller.ValidateSourceExe(sourceExePath);
        string fileName = Path.GetFileName(fullSource);
        if (!fileName.Equals("Vaultee.BrowserHost.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Select the published Vaultee.BrowserHost.exe relay executable.");
        string drive = Path.GetPathRoot(fullSource) ?? "";
        if (drive.Length != 3 || drive[1] != ':' || new DriveInfo(drive).DriveType != DriveType.Fixed)
            throw new InvalidOperationException("Install the browser host from a local fixed drive.");
        if ((File.GetAttributes(fullSource) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Install the browser host from a regular file, not a link.");
        return fullSource;
    }

    private static string? ReadNativeHostRegistration(string subKey)
    {
        using var key = Registry.CurrentUser.OpenSubKey(subKey);
        return key?.GetValue(null) as string;
    }

    private static void WriteNativeHostRegistration(string subKey, string manifestPath)
    {
        using var key = Registry.CurrentUser.CreateSubKey(subKey, writable: true)
            ?? throw new InvalidOperationException("Cannot register the browser native host.");
        key.SetValue("", manifestPath, RegistryValueKind.String);
    }

    private static void DeleteNativeHostRegistration(string subKey)
    {
        Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
    }
}
