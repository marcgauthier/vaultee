using Vaultee.E2E.Tests.Harness;
using Vaultee.E2E.Tests.Suites;

namespace Vaultee.E2E.Tests;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.SequenceEqual(new[] { "--check-data" }))
        {
            var pins = new[] { E2EContext.VaultPin, E2EContext.WrongPin, E2EContext.RecordPinA,
                E2EContext.RecordPinB, E2EContext.RecordPinC, E2EContext.RecordPinNew,
                E2EContext.CsvBatchPin, E2EContext.LockoutPin };
            Assert.True(pins.Distinct().Count() == pins.Length, "Fixture PIN roles collide.");
            Assert.True(pins.All(p => p.Length == 6 && p.All(c => c is >= '0' and <= '9')), "Fixture PIN format is invalid.");
            Assert.True(E2EContext.RecordPins.Count == 4, "Fixture record routing is incomplete.");
            Assert.True(ScenarioData.Token("repeat") == ScenarioData.Token("repeat"), "Named streams are unstable.");
            Assert.True(ScenarioData.Token("one") != ScenarioData.Token("two"), "Named streams collide.");
            Console.WriteLine($"PASS fixture data checks (seed={ScenarioData.Seed}). No desktop or vault accessed.");
            return 0;
        }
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
            using (var policy = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Policies\Vaultee"))
            {
                if (policy is not null && (policy.ValueCount != 0 || policy.SubKeyCount != 0))
                    throw new InvalidOperationException(
                        "HKCU\\Software\\Policies\\Vaultee is set. Remove it (or leftovers from a crashed run) first.");
            }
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
            E2EContext.CleanupTemp();
            return 1;
        }

        try
        {
            // Registration order is execution order: enrollment first, then
            // records, settings, reports, transfer roundtrips, session
            // lifecycle, and finally first-run restore plus revocation
            // (both reshape the vault, so nothing runs after them).
            // Rotate-phrase runs after every flow that consumes the
            // original phrase.
            EnrollmentTests.Register();
            UnlockTests.Register();
            SettingsTests.Register();
            PolicyTests.Register();
            RecordTests.Register();
            ValidationTests.Register();
            SearchGroupTests.Register();
            ClipboardTests.Register();
            PinTests.Register();
            GeneratorTests.Register();
            ReportTests.Register();
            ExportImportTests.Register();
            PortableTests.Register();
            TransferFailureTests.Register();
            CsvTests.Register();
            MergeTests.Register();
            RotateTests.Register();
            SessionTests.Register();
            InstallTests.Register();
            RestoreTests.Register();
            RevocationTests.Register();
            return TestRunner.RunAsync().GetAwaiter().GetResult();
        }
        finally
        {
            try
            {
                try { AppDriver.Stop(); }
                finally { ProfileGuard.Restore(); }
            }
            catch (Exception)
            {
                Console.WriteLine("CRITICAL: E2E profile restoration failed; inspect the backup before using Vaultee.");
                Environment.ExitCode = 1;
                throw;
            }
            finally { E2EContext.CleanupTemp(); }
        }
    }
}
