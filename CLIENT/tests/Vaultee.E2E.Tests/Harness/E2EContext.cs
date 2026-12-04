namespace Vaultee.E2E.Tests.Harness;

// Shared synthetic scenario state. Every secret here is generated for
// the run (or captured from the app's own recovery sheet) and never
// logged. Registration order is execution order.
internal static class E2EContext
{
    // Synthetic PINs vary by run and remain distinct across roles.
    public static readonly string VaultPin = ScenarioData.Pin("VaultPin");
    public static readonly string WrongPin = ScenarioData.Pin("WrongPin");
    public static readonly string RecordPinA = ScenarioData.Pin("RecordPinA");
    public static readonly string RecordPinB = ScenarioData.Pin("RecordPinB");
    public static readonly string RecordPinC = ScenarioData.Pin("RecordPinC");
    public static readonly string RecordPinNew = ScenarioData.Pin("RecordPinNew");

    public static readonly string RecordNameA = "E2E Bank " + ScenarioData.Token("RecordNameA");
    public static readonly string RecordNameB = "E2E Mail " + ScenarioData.Token("RecordNameB");
    public static readonly string NoteName = "E2E Note " + ScenarioData.Token("NoteName");
    // Secure notes are listed under the constant metadata name; the typed
    // title is stored as the secret.
    public const string NoteListName = "Secure note";


    public static readonly string StrongPassword = "Q7!a-" + ScenarioData.Token("StrongPassword") + "-mR9#";
    public static readonly string ExportPassword = "Q7!a-" + ScenarioData.Token("ExportPassword") + "-mR9#";
    public static readonly string CsvBatchPin = ScenarioData.Pin("CsvBatchPin");
    public static readonly string CsvName1 = "E2E CsvShop " + ScenarioData.Token("CsvName1");
    public static readonly string CsvName2 = "E2E CsvForum " + ScenarioData.Token("CsvName2");
    public static readonly string LockoutName = "E2E Lockout " + ScenarioData.Token("LockoutName");
    public static readonly string LockoutPin = ScenarioData.Pin("LockoutPin");

    public static readonly string Username = "user-" + ScenarioData.Token("username");
    public static readonly string NoteBody = "Synthetic note café 日本語 " + ScenarioData.Token("note-body");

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

    // Declare routing after all generated names/PINs to avoid static initialization races.
    // Updated by the change-PIN scenario.
    public static readonly Dictionary<string, string> RecordPins = new(StringComparer.Ordinal)
    {
        [RecordNameA] = RecordPinA,
        [RecordNameB] = RecordPinB,
        [NoteListName] = RecordPinC,
        [LockoutName] = LockoutPin,
    };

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
            throw new IOException("E2E temporary fixture cleanup failed.");
        }
    }
}
