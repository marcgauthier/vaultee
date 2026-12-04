namespace Vaultee.E2E.Tests.Harness;

// Shared synthetic scenario state. Every secret here is generated for
// the run (or captured from the app's own recovery sheet) and never
// logged. Registration order is execution order.
internal static class E2EContext
{
    // Fixed synthetic 6-digit PINs. Deliberately non-sequential.
    public const string VaultPin = "482913";
    public const string WrongPin = "111114";
    public const string RecordPinA = "293847";
    public const string RecordPinB = "519203";
    public const string RecordPinC = "774081";
    public const string RecordPinNew = "902356";

    public const string RecordNameA = "E2E Bank";
    public const string RecordNameB = "E2E Mail";
    public const string NoteName = "E2E Note";
    // Secure notes are listed under the constant metadata name; the typed
    // title is stored as the secret.
    public const string NoteListName = "Secure note";

    // Current per-record PINs, updated by the change-PIN scenario.
    public static readonly Dictionary<string, string> RecordPins = new(StringComparer.Ordinal)
    {
        [RecordNameA] = RecordPinA,
        [RecordNameB] = RecordPinB,
        [NoteListName] = RecordPinC,
        [LockoutName] = LockoutPin,
    };
    public const string StrongPassword = "E2e-Str0ng!Passw0rd-42xQ";
    public const string ExportPassword = "E2e-Export-Passw0rd-9z";
    public const string CsvBatchPin = "603142";
    public const string CsvName1 = "E2E CsvShop";
    public const string CsvName2 = "E2E CsvForum";
    public const string LockoutName = "E2E Lockout";
    public const string LockoutPin = "714026";

    // Captured from the recovery sheet during enrollment.
    public static string RecoveryPhrase = "";

    // Signer thumbprint of the vault enrolled by this run, found by
    // diffing the user store around enrollment. The settings file may
    // not exist yet when nothing saved preferences.
    public static string EnrolledSignerThumbprint = "";

    // Replaced if the rotate-phrase scenario runs.
    public static string CurrentPhrase => RotatedPhrase != "" ? RotatedPhrase : RecoveryPhrase;
    public static string RotatedPhrase = "";

    public static string TempRoot = "";
    public static string ExportFile => Path.Combine(TempRoot, "e2e-export.vaultee");
    public static string PortableCodeFile => Path.Combine(TempRoot, "e2e-portable-code.vaultee");
    public static string PortablePasswordFile => Path.Combine(TempRoot, "e2e-portable-password.vaultee");
    public static string CsvFile => Path.Combine(TempRoot, "e2e-import.csv");
    public static string ReportFile => Path.Combine(TempRoot, "e2e-deployment-report.json");
    public static string PortableCode = "";

    public static void InitTemp()
    {
        TempRoot = Path.Combine(Path.GetTempPath(), "vaultee-e2e-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(TempRoot);
    }

    public static void CleanupTemp()
    {
        try
        {
            if (TempRoot != "" && Directory.Exists(TempRoot))
                Directory.Delete(TempRoot, recursive: true);
        }
        catch
        {
            Console.WriteLine($"WARNING: could not delete E2E temp dir {TempRoot}; delete it by hand.");
        }
    }
}
