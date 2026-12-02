// Windows Registry source for enterprise policies. Reads the 64-bit view of
// HKLM/HKCU SOFTWARE\Policies\Vaultee (standard users can read both) and
// notifies the application when either key changes. Read failures mean Not
// Configured; only an administrator can change HKLM or its ACLs.
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

public sealed class WindowsPolicyReader(RegistryHive hive, string subKeyPath = EnterprisePolicy.SubKeyPath) : IPolicyValueReader
{
    public static readonly WindowsPolicyReader Machine = new(RegistryHive.LocalMachine);
    public static readonly WindowsPolicyReader User = new(RegistryHive.CurrentUser);

    public bool TryReadDword(string name, out uint value)
    {
        value = 0;
        try
        {
            using Scope scope = Open();
            RegistryKey? key = scope.Key;
            if (key is null || !HasValue(key, name, RegistryValueKind.DWord))
                return false;
            if (key.GetValue(name) is int raw)
            {
                value = unchecked((uint)raw);
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    public bool TryReadString(string name, out string? value)
    {
        value = null;
        try
        {
            using Scope scope = Open();
            RegistryKey? key = scope.Key;
            if (key is null || !HasValue(key, name, RegistryValueKind.String))
                return false;
            value = key.GetValue(name) as string;
            return value is not null;
        }
        catch
        {
            value = null;
            return false;
        }
    }

    public bool TryReadMultiString(string name, out string[]? value)
    {
        value = null;
        try
        {
            using Scope scope = Open();
            RegistryKey? key = scope.Key;
            if (key is null || !HasValue(key, name, RegistryValueKind.MultiString))
                return false;
            value = key.GetValue(name) as string[];
            return value is not null;
        }
        catch
        {
            value = null;
            return false;
        }
    }

    private static bool HasValue(RegistryKey key, string name, RegistryValueKind kind)
    {
        try { return key.GetValueKind(name) == kind; }
        catch { return false; }
    }

    internal Scope Open()
    {
        var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
        try
        {
            return new Scope(baseKey, baseKey.OpenSubKey(subKeyPath, false));
        }
        catch
        {
            baseKey.Dispose();
            throw;
        }
    }

    internal sealed record Scope(RegistryKey Base, RegistryKey? Key) : IDisposable
    {
        public void Dispose()
        {
            Key?.Dispose();
            Base.Dispose();
        }
    }
}

// Watches one policy hive for value changes with RegNotifyChangeKeyValue.
// Falls back to the parent key (subtree watch) when the Vaultee key is absent
// so late key creation is still observed. Never creates registry keys.
public sealed class PolicyWatcher : IDisposable
{
    private const uint NotifyLastSet = 0x00000004;
    private const int DebounceMs = 250;
    private const int RetryMs = 2000;

    private readonly RegistryHive hive;
    private readonly string subKeyPath;
    private readonly Action changed;
    private readonly ManualResetEventSlim stopEvent = new(false);
    private readonly Thread worker;
    private volatile bool disposed;

    public PolicyWatcher(RegistryHive hive, Action changed, string subKeyPath = EnterprisePolicy.SubKeyPath)
    {
        this.hive = hive;
        this.subKeyPath = subKeyPath;
        this.changed = changed ?? throw new ArgumentNullException(nameof(changed));
        worker = new Thread(WatchLoop) { IsBackground = true, Name = "Vaultee.PolicyWatcher" };
        worker.Start();
    }

    private void WatchLoop()
    {
        while (!disposed)
        {
            try
            {
                if (WaitForChange())
                {
                    if (stopEvent.Wait(DebounceMs))
                        break;
                    if (!disposed)
                        changed();
                }
            }
            catch when (!disposed)
            {
                stopEvent.Wait(RetryMs);
            }
        }
    }

    private bool WaitForChange()
    {
        using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
        string parent = subKeyPath.Contains('\\') ? subKeyPath[..subKeyPath.LastIndexOf('\\')] : subKeyPath;
        string[] candidates = [subKeyPath, parent];
        foreach (string path in candidates)
        {
            if (disposed)
                return false;
            using var key = OpenQuietly(baseKey, path);
            if (key is null)
                continue;
            bool subtree = path != subKeyPath;
            using var signaled = new ManualResetEvent(false);
            int status = RegNotifyChangeKeyValue(key.Handle, subtree, NotifyLastSet, signaled.SafeWaitHandle, true);
            if (status != 0)
                continue;
            int index = WaitHandle.WaitAny([stopEvent.WaitHandle, signaled]);
            return index == 1;
        }
        stopEvent.Wait(RetryMs);
        return false;
    }

    private static RegistryKey? OpenQuietly(RegistryKey baseKey, string path)
    {
        try { return baseKey.OpenSubKey(path, false); }
        catch { return null; }
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        stopEvent.Set();
        try { worker.Join(1500); }
        catch { }
        stopEvent.Dispose();
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegNotifyChangeKeyValue(SafeRegistryHandle hKey, bool bWatchSubtree,
        uint dwNotifyFilter, SafeWaitHandle hEvent, bool fAsynchronous);
}
