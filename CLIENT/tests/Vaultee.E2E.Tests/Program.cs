using Vaultee.E2E.Tests.Harness;
using Vaultee.E2E.Tests.Suites;

namespace Vaultee.E2E.Tests;

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_E2E") != "1")
        {
            Console.WriteLine("Real-input E2E suite. It types and clicks for real: run only on a");
            Console.WriteLine("disposable, never-locked, TPM 2.0 test machine with no real vault.");
            Console.WriteLine("Set VAULTEE_E2E=1 to opt in. Optional: VAULTEE_TEST_FILTER=<substring>,");
            Console.WriteLine("VAULTEE_E2E_INSTALL=1 for the elevated install roundtrip (run elevated).");
            return 2;
        }
        if (!NativeInput.IsInteractiveDesktop())
        {
            Console.WriteLine("FAIL preflight: no interactive Default desktop (locked, screensaver, or headless).");
            return 1;
        }
        try
        {
            AppDriver.AssertNoOtherInstance();
            _ = AppDriver.AppDll;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"FAIL preflight: {ex.Message}");
            return 1;
        }
        if (OperatingSystem.IsWindows() &&
            new System.Security.Principal.WindowsPrincipal(
                System.Security.Principal.WindowsIdentity.GetCurrent())
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
        {
            Console.WriteLine("WARNING: running elevated. Prefer unelevated; elevation is only needed for install tests.");
        }

        E2EContext.InitTemp();
        try
        {
            ProfileGuard.Backup();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"FAIL preflight: {ex.Message}");
            return 1;
        }

        try
        {
            // Registration order is execution order: enrollment first, then
            // records, settings, reports, transfer roundtrips, and session
            // lifecycle last. Rotate-phrase runs after every flow that
            // consumes the original phrase.
            EnrollmentTests.Register();
            UnlockTests.Register();
            SettingsTests.Register();
            RecordTests.Register();
            SearchGroupTests.Register();
            ClipboardTests.Register();
            PinTests.Register();
            GeneratorTests.Register();
            ReportTests.Register();
            ExportImportTests.Register();
            PortableTests.Register();
            CsvTests.Register();
            MergeTests.Register();
            RotateTests.Register();
            SessionTests.Register();
            InstallTests.Register();
            return TestRunner.RunAsync().GetAwaiter().GetResult();
        }
        finally
        {
            AppDriver.Stop();
            try
            {
                ProfileGuard.Restore();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"CRITICAL: {ex.Message}");
            }
            E2EContext.CleanupTemp();
        }
    }
}
