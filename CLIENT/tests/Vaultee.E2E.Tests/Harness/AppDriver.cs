using System.Diagnostics;
using System.Windows.Automation;

namespace Vaultee.E2E.Tests.Harness;

// Launches and stops the real Vaultee application under test. Only one
// instance is ever tracked, and only that PID is ever terminated.
internal static class AppDriver
{
    private static Process? tracked;

    public static string AppDll
    {
        get
        {
            string baseDir = AppContext.BaseDirectory;
            string framework = new DirectoryInfo(baseDir.TrimEnd(Path.DirectorySeparatorChar)).Name;
            string dll = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..",
                "src", "Vaultee", "bin", "Release", framework + "-windows", "Vaultee.dll"));
            if (!File.Exists(dll))
                throw new InvalidOperationException(
                    $"Application build not found: {dll}. Build the solution in Release first.");
            return dll;
        }
    }

    private static string DotnetExe
    {
        get
        {
            foreach (string dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';'))
            {
                try
                {
                    string candidate = Path.Combine(dir.Trim(), "dotnet.exe");
                    if (File.Exists(candidate))
                        return candidate;
                }
                catch (ArgumentException)
                {
                }
            }
            throw new InvalidOperationException("dotnet.exe not found on PATH.");
        }
    }

    public static void AssertNoOtherInstance()
    {
        var running = Process.GetProcessesByName("Vaultee");
        try
        {
            if (running.Length != 0)
                throw new InvalidOperationException(
                    "Close every running Vaultee window before the E2E suite (single instance).");
        }
        finally
        {
            foreach (var process in running)
                process.Dispose();
        }
    }

    public static Process Launch(string arguments = "")
    {
        Stop();
        var start = new ProcessStartInfo(DotnetExe, $"\"{AppDll}\" {arguments}".TrimEnd())
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(AppDll)!,
        };
        tracked = Process.Start(start)
            ?? throw new InvalidOperationException("Failed to start the application under test.");
        Thread.Sleep(1500);
        if (tracked.HasExited)
            throw new InvalidOperationException($"Application exited immediately (code {tracked.ExitCode}).");
        return tracked;
    }

    // Starts an additional untracked process (second-instance guard,
    // installed-exe flows). The caller owns the process.
    public static Process LaunchAdditional(string exePath, string arguments = "")
    {
        var start = new ProcessStartInfo(exePath, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        return Process.Start(start)
            ?? throw new InvalidOperationException($"Failed to start {exePath}.");
    }

    // Starts a second copy of the dev application without disturbing the
    // tracked instance. The caller owns the process.
    public static Process LaunchSecondInstance(string arguments = "")
    {
        var start = new ProcessStartInfo(DotnetExe, $"\"{AppDll}\" {arguments}".TrimEnd())
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(AppDll)!,
        };
        return Process.Start(start)
            ?? throw new InvalidOperationException("Failed to start a second instance.");
    }

    public static void Stop()
    {
        var process = tracked;
        tracked = null;
        if (process is null)
            return;
        try
        {
            if (!process.HasExited)
            {
                process.Kill();
                process.WaitForExit(10000);
            }
        }
        finally
        {
            process.Dispose();
        }
    }

    public static bool IsRunning => tracked is not null && !tracked.HasExited;

    public static AutomationElement WaitForWindow(string title, TimeSpan timeout)
    {
        return UiQuery.FindWindow(title, timeout);
    }

    public static void AssertWindowGone(string title, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow(title) is null)
                return;
            Thread.Sleep(250);
        }
        throw new InvalidOperationException($"Window '{title}' is still open.");
    }
}
