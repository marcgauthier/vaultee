using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

internal static class TransferFailureTests
{
    public static void Register()
    {
        foreach (string mutation in new[] { "empty", "truncated", "signature", "trailing", "version" })
            TestRunner.Add("e2e/import-rejects-" + mutation, () => RejectArchive(mutation));
        TestRunner.Add("e2e/portable-wrong-password-preserves-vault", WrongPassword);
        TestRunner.Add("e2e/portable-secret-cancel-preserves-vault", CancelSecret);
    }

    private static byte[] VaultBytes() => File.ReadAllBytes(Path.Combine(ProfileGuard.VaultDirectory, "vault.vlt"));

    private static void Unchanged(byte[] before)
    {
        Assert.True(before.AsSpan().SequenceEqual(VaultBytes()), "Rejected transfer changed the live protected vault.");
        TransferAssertions.ContentsSurviveRestart();
    }

    private static void RejectArchive(string mutation)
    {
        VaultFlows.EnsureApp();
        byte[] before = VaultBytes();
        byte[] bytes = File.ReadAllBytes(E2EContext.ExportFile);
        switch (mutation)
        {
            case "empty": bytes = []; break;
            case "truncated": Array.Resize(ref bytes, bytes.Length / 2); break;
            case "signature": bytes[^1] ^= 1; break;
            case "trailing": Array.Resize(ref bytes, bytes.Length + 7); break;
            case "version": bytes[15] = (byte)'9'; break;
        }
        string path = Path.Combine(E2EContext.TempRoot, mutation + ".vaultee");
        File.WriteAllBytes(path, bytes);
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", path, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(2));
        VaultFlows.TryAnswerMessage("Choose archive signing certificate", "Yes", TimeSpan.FromSeconds(2));
        // A real failure dialog must appear: merely observing an unchanged list is insufficient.
        string message = VaultFlows.ReadMessageText("Vaultee", main);
        Assert.True(message.Length > 0, "Invalid archive did not produce a failure message.");
        Assert.True(UiQuery.TryFindWindow("Vault master required") is null,
            "Invalid archive reached recovery-phrase entry.");
        VaultFlows.AnswerMessageExcluding("Vaultee", "OK", main);
        Unchanged(before);
    }

    private static System.Windows.Automation.AutomationElement StartPasswordImport()
    {
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Import encrypted vault…");
        VaultFlows.NativeFileDialog("Open", E2EContext.PortablePasswordFile, save: false);
        VaultFlows.TryAnswerMessage("Confirm archive PQ key", "Yes", TimeSpan.FromSeconds(5));
        VaultFlows.AnswerMessage("Choose archive signing certificate", "Yes");
        return UiQuery.FindWindow("Export password", UiQuery.DefaultTimeout);
    }

    private static void WrongPassword()
    {
        VaultFlows.EnsureApp();
        byte[] before = VaultBytes();
        var main = VaultFlows.MainWindow();
        var password = StartPasswordImport();
        UiQuery.TypeInto(password, "Export password", E2EContext.ExportPassword + "-wrong", UiQuery.DefaultTimeout);
        UiQuery.ClickUntilClosed(password, "OK", UiQuery.DefaultTimeout);
        string message = VaultFlows.ReadMessageText("Vaultee", main);
        Assert.True(message.Length > 0, "Wrong password did not report a failure.");
        Assert.True(UiQuery.TryFindWindow("Vault master required") is null, "Wrong password advanced the import.");
        VaultFlows.AnswerMessageExcluding("Vaultee", "OK", main);
        Unchanged(before);
    }

    private static void CancelSecret()
    {
        VaultFlows.EnsureApp();
        byte[] before = VaultBytes();
        var password = StartPasswordImport();
        UiQuery.ClickUntilClosed(password, "Cancel", UiQuery.DefaultTimeout);
        Unchanged(before);
    }
}
