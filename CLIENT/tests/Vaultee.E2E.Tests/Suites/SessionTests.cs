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
        // No input at all for 75 seconds: any SendInput would reset idle.
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(90);
        bool locked = false;
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow("Vaultee — Login") is not null)
            {
                locked = true;
                break;
            }
            Thread.Sleep(2000);
        }
        Assert.True(locked, "Idle lock did not engage within 90 seconds.");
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
            var window = UiQuery.TryFindWindow("Vaultee");
            if (window is null)
            {
                hidden = true;
                break;
            }
            try
            {
                if (window.Current.IsOffscreen)
                {
                    hidden = true;
                    break;
                }
            }
            catch (ElementNotAvailableException)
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

        AppDriver.Stop();
        AppDriver.Launch();
        VaultFlows.EnsureUnlocked();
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
