using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

// End-to-end TPM journey through the real UI: first-run TPM enrollment,
// restart, unlock, and two record adds. Requires a TPM (VAULTEE_TEST_TPM=1)
// and cleans up its key, certificate, and vault afterwards.
internal static class TpmJourneyTests
{
    internal static void Register()
    {
        TestRunner.Add("hardware/tpm-enrollment-restart-and-adds", FullJourney);
        TestRunner.Add("hardware/tpm-mixed-operations-soak", MixedOperationsSoak);
        TestRunner.Add("hardware/tpm-fresh-import-portable", FreshImportPortable);
        TestRunner.Add("hardware/tpm-discard-enrollment-cleans-up", DiscardEnrollment);
    }

    private static void MixedOperationsSoak()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1.");
        UiWorkflowTests.Interactive();
        string directory = Directory.CreateTempSubdirectory("vaultee-tpm-soak-").FullName;
        VaultHardwareBinding? binding = null;
        var random = new Random(20261202);
        var records = new Dictionary<string, (string Id, string Pin, string Password, ulong Version)>(StringComparer.Ordinal);
        var changedPins = new List<(string Name, string OldPin)>();
        int pinCounter = 0, nameCounter = 0, ops = 0;
        string NextPin() => (100000 + (++pinCounter * 7919 % 900000)).ToString("D6");
        void SetPrompt(AppController c) => c.PinPrompt = name => SecretBuffer.FromText(records[name].Pin);
        void Unlock(AppController c)
        {
            using var vaultPin = SecretBuffer.FromText("517294");
            SessionSecurity.Unlock(attempt => c.VerifyTpmUnlock(vaultPin, attempt));
            Assert.False(SessionSecurity.IsLocked, "TPM vault did not unlock.");
        }
        AppController Restart(AppController old)
        {
            old.Dispose();
            var next = new AppController(directory);
            SetPrompt(next);
            next.ReloadCertificates();
            Unlock(next);
            return next;
        }
        string AddRecord(AppController c)
        {
            string name = "soak-" + (++nameCounter);
            string pin = NextPin();
            string password = "pw-" + nameCounter;
            var input = new SecretInput
            {
                RecordId = Guid.NewGuid().ToString("N"),
                Name = name,
                IsSecureNote = false,
                Url = "https://example.test",
                Username = "synthetic-user",
                PasswordUtf8 = SecretBuffer.FromText(password),
                NotesUtf8 = SecretBuffer.FromText("synthetic note content"),
                PinUtf8 = SecretBuffer.FromText(pin),
                Created = DateTimeOffset.UtcNow,
                Modified = DateTimeOffset.UtcNow,
                PasswordChanged = DateTimeOffset.UtcNow
            };
            try
            {
                c.StageSave(input);
            }
            finally
            {
                input.Clear();
            }
            records[name] = (input.RecordId, pin, password, input.RecordVersion);
            return name;
        }
        void ViewRecord(AppController c, string name)
        {
            var expected = records[name];
            using var lease = c.Lease.Acquire();
            using var record = c.OpenRecord(expected.Id, lease);
            Assert.Equal(expected.Password, record.PasswordString());
            Assert.Equal(expected.Version, record.RecordVersion);
        }
        void ChangePin(AppController c, string name)
        {
            var expected = records[name];
            using var lease = c.Lease.Acquire();
            using var record = c.OpenRecord(expected.Id, lease);
            string pin = NextPin();
            var input = new SecretInput
            {
                RecordId = record.RecordId,
                RecordVersion = record.RecordVersion,
                IsSecureNote = record.IsSecureNote,
                Name = record.Name,
                Url = record.Url,
                Username = record.Username,
                Created = record.Created,
                Modified = DateTimeOffset.UtcNow,
                PasswordChanged = record.PasswordChanged
            };
            try
            {
                input.PasswordUtf8 = record.PasswordUtf8.Clone();
                input.NotesUtf8 = record.NotesUtf8.Clone();
                input.PinUtf8 = SecretBuffer.FromText(pin);
                c.StageSave(input);
            }
            finally
            {
                input.Clear();
            }
            changedPins.Add((name, expected.Pin));
            records[name] = (expected.Id, pin, expected.Password, input.RecordVersion);
            Assert.Equal(expected.Version + 1, input.RecordVersion);
        }
        AppController controller = new AppController(directory);
        SetPrompt(controller);
        try
        {
            using (var enrollmentPin = SecretBuffer.FromText("517294"))
                controller.CreateTpmVault(enrollmentPin);
            binding = controller.ReadHardwareBinding();
            Assert.True(binding?.Mode == VaultHardwareBinding.Tpm, "TPM binding missing after enrollment.");
            ops++;
            while (ops < 420)
            {
                int roll = random.Next(100);
                if (roll < 25 || records.Count < 3)
                {
                    AddRecord(controller);
                }
                else if (roll < 55)
                {
                    ViewRecord(controller, RandomKey(random, records));
                }
                else if (roll < 75)
                {
                    ChangePin(controller, RandomKey(random, records));
                }
                else if (roll < 85 && records.Count > 3)
                {
                    string name = RandomKey(random, records);
                    controller.Delete(records[name].Id);
                    records.Remove(name);
                    Assert.False(controller.ListRecords().Select(m => m.Name).Contains(name), "Deleted record still listed.");
                }
                else if (roll < 93)
                {
                    SessionSecurity.Lock();
                    Assert.True(SessionSecurity.IsLocked, "Session did not lock.");
                    Unlock(controller);
                }
                else
                {
                    controller = Restart(controller);
                    Assert.Equal(records.Count, controller.ListRecords().Count);
                }
                ops++;
                if (ops % 100 == 0)
                {
                    controller.ResealAll(true);
                    foreach (string name in records.Keys.ToArray())
                        ViewRecord(controller, name);
                    ops++;
                }
            }
            string revokedSample = RandomKey(random, records);
            controller.RevokeSigner(records[revokedSample].Id);
            ops++;
            Assert.Throws<InvalidOperationException>(() => AddRecord(controller));
            ViewRecord(controller, revokedSample);
            ops++;
            while (ops < 520)
            {
                ViewRecord(controller, RandomKey(random, records));
                ops++;
            }
            controller.Settings.PinCacheMinutes = 0;
            Assert.True(changedPins.Count(c => records.ContainsKey(c.Name)) >= 3, "Too few PIN changes to verify old-PIN rejection.");
            foreach (var (Name, OldPin) in changedPins.Where(c => records.ContainsKey(c.Name)).Take(3))
            {
                controller.PinPrompt = _ => SecretBuffer.FromText(OldPin);
                Assert.Throws<VaultPinException>(() => ViewRecord(controller, Name));
                ops++;
            }
            SessionSecurity.Lock();
            using (var lockedPin = SecretBuffer.FromText("517294"))
                Assert.Throws<CryptographicException>(() => SessionSecurity.Unlock(attempt => controller.VerifyTpmUnlock(lockedPin, attempt)));
            Assert.True(SessionSecurity.IsLocked, "Unlock succeeded with a revoked signer.");
            ops++;
            Assert.True(ops >= 500, $"Soak ran only {ops} operations.");
        }
        finally
        {
            controller.Dispose();
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            CleanupTpmArtifacts(binding, directory);
        }
    }

    private static string RandomKey(Random random, Dictionary<string, (string Id, string Pin, string Password, ulong Version)> records) =>
        records.Keys.ElementAt(random.Next(records.Count));

    private static void CleanupTpmArtifacts(VaultHardwareBinding? binding, string directory)
    {
        if (binding is not null)
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, binding.Signing, false))
            {
                using (certificate)
                    store.Remove(certificate);
            }
            TpmVaultKey.DeleteOwnedKey(binding.TpmKeyName!);
        }
        Directory.Delete(directory, recursive: true);
    }

    private static void FullJourney()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1.");
        UiWorkflowTests.Interactive();
        string directory = Directory.CreateTempSubdirectory("vaultee-tpm-journey-").FullName;
        VaultHardwareBinding? binding = null;
        try
        {
            // Phase 1: enroll a TPM vault through the real first-run UI.
            using (var controller = new AppController(directory))
            {
                using var first = new Vaultee.Forms.FirstRunForm(controller);
                first.ConfirmHandler = (_, _, _) => System.Windows.Forms.DialogResult.Yes;
                bool sawEnroll = false, sawPin = false, sawSheet = false;
                using var timer = new System.Windows.Forms.Timer { Interval = 50 };
                timer.Tick += (_, _) =>
                {
                    var pin = Application.OpenForms.OfType<Vaultee.Forms.PinDialog>().FirstOrDefault();
                    if (pin is not null)
                    {
                        sawPin = true;
                        foreach (var field in ControlsOf(pin).OfType<Vaultee.Forms.SecurePinField>())
                            UiWorkflowTests.TypePin(field, "517294");
                        return;
                    }
                    var enroll = Application.OpenForms.OfType<System.Windows.Forms.Form>()
                        .FirstOrDefault(f => f != first && f.Text == "Optional recovery card" && f.Visible);
                    if (enroll is not null)
                    {
                        sawEnroll = true;
                        ControlsOf(enroll).OfType<System.Windows.Forms.Button>().Single(b => b.Text == "Continue").PerformClick();
                        return;
                    }
                    var sheet = Application.OpenForms.OfType<Vaultee.Forms.RecoverySheetForm>().FirstOrDefault();
                    if (sheet is not null)
                    {
                        sawSheet = true;
                        ControlsOf(sheet).OfType<System.Windows.Forms.Button>().Single(b => b.Text == "Close").PerformClick();
                    }
                };
                first.Show();
                Application.DoEvents();
                ControlsOf(first).OfType<System.Windows.Forms.RadioButton>().Single(b => b.Text == "TPM-backed private store").Checked = true;
                timer.Start();
                ControlsOf(first).OfType<System.Windows.Forms.Button>().Single(b => b.Text == "Create vault").PerformClick();
                timer.Stop();
                if (!sawEnroll || !sawPin || !sawSheet)
                    throw new TestFailureException("Enrollment skipped dialogs.");
                Assert.Equal(System.Windows.Forms.DialogResult.OK, first.DialogResult);
                binding = controller.ReadHardwareBinding();
                Assert.True(binding?.Mode == VaultHardwareBinding.Tpm, "TPM binding missing after enrollment.");
            }

            // Phase 2: restart, unlock through the UI, add two records.
            // Production locks at startup for existing vaults; mirror that here.
            SessionSecurity.Lock();
            using (var controller = new AppController(directory))
            {
                using var main = new Vaultee.Forms.MainForm(controller, showLoginOnStart: true);
                bool unlockedPin = false;
                using var timer = new System.Windows.Forms.Timer { Interval = 50 };
                timer.Tick += (_, _) =>
                {
                    var pin = Application.OpenForms.OfType<Vaultee.Forms.PinDialog>().FirstOrDefault();
                    if (pin is not null && !unlockedPin)
                    {
                        unlockedPin = true;
                        foreach (var field in ControlsOf(pin).OfType<Vaultee.Forms.SecurePinField>())
                            UiWorkflowTests.TypePin(field, "517294");
                    }
                };
                main.Show();
                Application.DoEvents();
                timer.Start();
                ControlsOf(main.UnlockWindow).OfType<System.Windows.Forms.Button>().Single(b => b.Text == "Unlock vault").PerformClick();
                timer.Stop();
                if (!unlockedPin)
                    throw new TestFailureException("Unlock skipped the vault PIN dialog.");
                Assert.False(SessionSecurity.IsLocked, "TPM vault did not unlock after restart.");
                for (int round = 0; round < 2; round++)
                {
                    bool enteredRecord = false, enteredPin = false;
                    string name = "post-restart-" + round;
                    using var addTimer = new System.Windows.Forms.Timer { Interval = 50 };
                    addTimer.Tick += (_, _) =>
                    {
                        var health = Application.OpenForms.OfType<Vaultee.Forms.PasswordHealthDialog>().FirstOrDefault();
                        if (health is not null)
                        {
                            ControlsOf(health).OfType<System.Windows.Forms.Button>().Single(b => b.Text == "Save anyway").PerformClick();
                            return;
                        }
                        var pinDlg = Application.OpenForms.OfType<Vaultee.Forms.PinDialog>().FirstOrDefault();
                        if (pinDlg is not null && !enteredPin)
                        {
                            enteredPin = true;
                            foreach (var field in ControlsOf(pinDlg).OfType<Vaultee.Forms.SecurePinField>())
                                UiWorkflowTests.TypePin(field, "123456");
                            return;
                        }
                        var record = Application.OpenForms.OfType<Vaultee.Forms.RecordDialog>().FirstOrDefault();
                        if (record is null || enteredRecord)
                            return;
                        enteredRecord = true;
                        ((System.Windows.Forms.TextBox)FieldOf(record, "_txtName")).Text = name;
                        ((System.Windows.Forms.TextBox)FieldOf(record, "_txtPass")).Text = "pw-" + round;
                        ControlsOf(record).OfType<System.Windows.Forms.Button>().Single(b => b.Text == "OK").PerformClick();
                    };
                    addTimer.Start();
                    var items = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
                    items.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Add password").PerformClick();
                    addTimer.Stop();
                    if (!enteredRecord || !enteredPin)
                        throw new TestFailureException("Add skipped dialogs on round " + round + ".");
                }
                Assert.Equal(2, controller.ListRecords().Count);
            }
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            CleanupTpmArtifacts(binding, directory);
        }
    }

    private static void FreshImportPortable()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1.");
        UiWorkflowTests.Interactive();
        string sourceDirectory = Directory.CreateTempSubdirectory("vaultee-tpm-fresh-src-").FullName;
        string destDirectory = Directory.CreateTempSubdirectory("vaultee-tpm-fresh-dst-").FullName;
        VaultHardwareBinding? sourceBinding = null;
        VaultHardwareBinding? destBinding = null;
        try
        {
            string file;
            string phrase;
            string recordId = Guid.NewGuid().ToString("N");
            byte[] signerRaw;
            string? sourcePq = null;
            using var code = VaultTransfer.GenerateExportCode();
            using (var source = new AppController(sourceDirectory))
            {
                using var enrollmentPin = SecretBuffer.FromText("517294");
                phrase = source.CreateTpmVault(enrollmentPin);
                sourceBinding = source.ReadHardwareBinding();
                signerRaw = source.SignCert!.RawData;
                sourcePq = source.Store.Load().Identity.PqSigningKeyId;
                source.PinPrompt = _ => SecretBuffer.FromText("123456");
                source.StageSave(WorkflowTests.Fixture.Input(recordId, "TPM fresh import"));
                file = Path.Combine(sourceDirectory, "portable.vaultee");
                source.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
            }
            using (var dest = new AppController(destDirectory))
            {
                using var destPin = SecretBuffer.FromText("654321");
                destBinding = dest.PrepareTpmEnrollment(destPin);
                dest.PinPrompt = _ => SecretBuffer.FromText("123456");
                using var signerPublic = CertificateSelector.LoadPublicCertificate(signerRaw);
                using var archive = VaultTransfer.PeekExport(file).Version == 4 && sourcePq is not null
                    ? dest.ReadPortableImportV4(file, signerPublic, code, sourcePq)
                    : dest.ReadPortableImport(file, signerPublic, code);
                using var master = VaultMnemonic.ToEntropy(phrase);
                dest.ImportFreshPortable(archive, master, destBinding);
                Assert.Equal(destBinding, dest.ReadHardwareBinding());
                Assert.Equal(2, dest.Store.Load().Version);
                using var lease = dest.Lease.Acquire();
                using var record = dest.OpenRecord(recordId, lease);
                Assert.Equal("synthetic-password", record.PasswordString());
            }
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            CleanupTpmArtifacts(sourceBinding, sourceDirectory);
            CleanupTpmArtifacts(destBinding, destDirectory);
        }
    }

    private static void DiscardEnrollment()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_TPM") != "1")
            throw new TestSkippedException("Set VAULTEE_TEST_TPM=1.");
        UiWorkflowTests.Interactive();
        string directory = Directory.CreateTempSubdirectory("vaultee-tpm-discard-").FullName;
        VaultHardwareBinding? binding = null;
        var provider = new CngProvider("Microsoft Platform Crypto Provider");
        try
        {
            using var controller = new AppController(directory);
            using var pin = SecretBuffer.FromText("517294");
            var enrollment = controller.PrepareTpmEnrollment(pin);
            binding = enrollment;
            Assert.True(CngKey.Exists(enrollment.TpmKeyName!, provider, CngKeyOpenOptions.Silent), "Enrollment left no TPM key.");
            controller.DiscardTpmEnrollment(enrollment);
            binding = null;
            Assert.False(CngKey.Exists(enrollment.TpmKeyName!, provider, CngKeyOpenOptions.Silent), "Discarded enrollment left a TPM key.");
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            Assert.Equal(0, store.Certificates.Find(X509FindType.FindByThumbprint, enrollment.Signing, false).Count);
            Assert.False(controller.Store.Exists, "Discarded enrollment wrote a vault.");
        }
        finally
        {
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            CleanupTpmArtifacts(binding, directory);
        }
    }

    private static System.Collections.Generic.IEnumerable<System.Windows.Forms.Control> ControlsOf(System.Windows.Forms.Control parent) =>
        parent.Controls.Cast<System.Windows.Forms.Control>().SelectMany(c => new[] { c }.Concat(ControlsOf(c)));

    private static object FieldOf(object owner, string name) =>
        owner.GetType().GetField(name, System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)?.GetValue(owner)
        ?? throw new TestFailureException("Missing test target: " + name);
}
