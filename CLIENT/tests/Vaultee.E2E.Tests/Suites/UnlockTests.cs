using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Lock/unlock roundtrips with real typed PINs. Runs on the vault that
// enrollment created.
internal static class UnlockTests
{
    public static void Register()
    {
        TestRunner.Add("e2e/relaunch-login-unlock", RelaunchLoginUnlock);
        TestRunner.Add("e2e/unlock-wrong-pin-rejected", WrongPinRejected);
        TestRunner.Add("e2e/file-lock-unlock", FileLockUnlock);
    }

    private static void RelaunchLoginUnlock()
    {
        AppDriver.Stop();
        AppDriver.Launch();
        var login = UiQuery.FindWindow("Vaultee — Login", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(login, "Unlock vault", UiQuery.DefaultTimeout);
        var pin = UiQuery.FindWindow("Vault PIN required", UiQuery.SlowTimeout);
        VaultFlows.TypeAccessPin(pin, E2EContext.VaultPin);
        if (!UiQuery.WaitClosed(login, UiQuery.SlowTimeout))
            throw new InvalidOperationException("Login window did not close after unlock.");
        VaultFlows.MainWindow();
    }

    private static void WrongPinRejected()
    {
        VaultFlows.EnsureApp();
        VaultFlows.LockApp();
        VaultFlows.RestoreFromTray();
        var login = UiQuery.FindWindow("Vaultee — Login", UiQuery.DefaultTimeout);
        UiQuery.ClickButton(login, "Unlock vault", UiQuery.DefaultTimeout);
        var pin = UiQuery.FindWindow("Vault PIN required", UiQuery.SlowTimeout);
        UiQuery.TypeInto(pin, "Vault PIN", E2EContext.WrongPin, UiQuery.DefaultTimeout);
        Thread.Sleep(5000);
        Assert.True(UiQuery.TryFindWindow("Vaultee — Login") is not null,
            "Wrong vault PIN unlocked the vault.");
        NativeInput.Key(NativeInput.VK_ESCAPE);
        Thread.Sleep(1000);
        NativeInput.Key(NativeInput.VK_ESCAPE);
        Thread.Sleep(1000);
        VaultFlows.EnsureUnlocked();
    }

    private static void FileLockUnlock()
    {
        VaultFlows.EnsureApp();
        VaultFlows.LockApp();
        VaultFlows.EnsureUnlocked();
    }
}
