using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Reports, backup status, license, deployment report export, and the
// recovery sheet with a cancelled native print dialog.
internal static class ReportTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/report-age-opens", AgeReport);
        TestRunner.Add("e2e/report-reuse-runs", ReuseCheck);
        TestRunner.Add("e2e/report-backup-status", BackupStatus);
        TestRunner.Add("e2e/report-backup-verify-cancel", BackupVerifyCancel);
        TestRunner.Add("e2e/report-deployment-save", DeploymentSave);
        TestRunner.Add("e2e/report-license-dialog", LicenseDialog);
        TestRunner.Add("e2e/report-recovery-sheet-print-cancel", RecoverySheetPrintCancel);
    }

    private static void AgeReport()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Password age report…");
        var report = UiQuery.FindWindow("Password age report", Step);
        UiQuery.ClickUntilClosed(report, "Close", Step);
    }

    private static void ReuseCheck()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Password reuse check…");
        // The check opens every password record; PIN cache is off, so a
        // prompt appears per record while it computes.
        VaultFlows.PumpRecordPins(E2EContext.RecordPins, TimeSpan.FromSeconds(5));
        var check = UiQuery.FindWindow("Password reuse check", Step);
        UiQuery.ClickUntilClosed(check, "Close", Step);
    }

    private static void BackupStatus()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Backup status…");
        var status = UiQuery.FindWindow("Backup status", Step);
        UiQuery.ClickUntilClosed(status, "Close", Step);
    }

    private static void BackupVerifyCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Backup status…");
        var status = UiQuery.FindWindow("Backup status", Step);
        UiQuery.ClickButton(status, "Verify backup…", Step);
        VaultFlows.CancelNativeDialog("Open");
        UiQuery.ClickUntilClosed(status, "Close", Step);
    }

    private static void DeploymentSave()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        if (File.Exists(E2EContext.ReportFile))
            File.Delete(E2EContext.ReportFile);
        UiQuery.MenuClick(main, "File", "Save deployment security report…");
        VaultFlows.NativeFileDialog("Save As", E2EContext.ReportFile, save: true);
        Thread.Sleep(1000);
        Assert.True(File.Exists(E2EContext.ReportFile), "Deployment report was not written.");
        Assert.True(new FileInfo(E2EContext.ReportFile).Length > 0, "Deployment report is empty.");
    }

    private static void LicenseDialog()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "About", "License…");
        var about = UiQuery.FindWindow("About Vaultee — License", Step);
        UiQuery.ClickUntilClosed(about, "Close", Step);
    }

    private static void RecoverySheetPrintCancel()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Recovery sheet…");
        var sheet = UiQuery.FindWindow("Vault recovery sheet", Step);
        Assert.Equal(E2EContext.CurrentPhrase, VaultFlows.ReadRecoverySheet(sheet));
        UiQuery.ClickButton(sheet, "Print…", Step);
        var print = UiQuery.FindWindow("Print", Step);
        UiQuery.ClickUntilClosed(print, "Cancel", Step);
        VaultFlows.CloseRecoverySheet(sheet);
    }
}
