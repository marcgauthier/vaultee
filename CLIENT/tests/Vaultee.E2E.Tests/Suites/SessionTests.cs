using System.Windows.Automation;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Session lifecycle: real idle lock, close-to-tray with the
// single-instance guard, restart, and application exit.
internal static class SessionTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/session-idle-lock-1min", IdleLock);
        TestRunner.Add("e2e/session-close-tray-restore", CloseTrayRestore);
        TestRunner.Add("e2e/session-exit-application", ExitApplication);
    }

    private static void IdleLock()
    {
        VaultFlows.EnsureApp();
        SetIdleMinutes("1");
        // No input at all: any SendInput would reset idle. Lock hides to
        // tray without showing login, so watch for disappearance.
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(90);
        bool locked = false;
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow("Vaultee") is null)
            {
                locked = true;
                break;
            }
            Thread.Sleep(2000);
        }
        Assert.True(locked, "Idle lock did not engage within 90 seconds.");
        VaultFlows.RestoreFromTray();
        VaultFlows.EnsureUnlocked();
        SetIdleMinutes("120");
    }

    private static void SetIdleMinutes(string minutes)
    {
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", Step);
        var spinners = UiQuery.FindAll(settings, ControlType.Spinner);
        Assert.Equal(4, spinners.Count);
        UiQuery.Click(spinners[1]);
        Thread.Sleep(150);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.TypeText(minutes);
        Thread.Sleep(120);
        UiQuery.ClickButton(settings, "Save", Step);
        if (!UiQuery.WaitClosed(settings, Step))
            throw new InvalidOperationException("Settings did not close on Save.");
    }

    private static void CloseTrayRestore()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        var close = UiQuery.Find(main, "Close", ControlType.Button, Step);
        UiQuery.Click(close);
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
        bool hidden = false;
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow("Vaultee") is null)
            {
                hidden = true;
                break;
            }
            Thread.Sleep(250);
        }
        Assert.True(hidden, "Main window did not hide to tray on close.");
        Assert.True(AppDriver.IsRunning, "Application exited instead of hiding to tray.");

        // A second launch while tray-resident must refuse cleanly.
        using (var second = AppDriver.LaunchSecondInstance())
        {
            var busy = VaultFlows.FindVisibleWindow("Vaultee", Step);
            UiQuery.ClickButton(busy, "OK", Step);
            if (!second.WaitForExit(15000))
                throw new InvalidOperationException("Second instance did not exit.");
        }

        // Double-clicking the tray icon restores the unlocked window.
        VaultFlows.RestoreFromTray();
        VaultFlows.MainWindow();
    }

    private static void ExitApplication()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Exit");
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
        while (DateTime.UtcNow < deadline && AppDriver.IsRunning)
            Thread.Sleep(250);
        Assert.False(AppDriver.IsRunning, "Application still running after Exit.");
    }
}
