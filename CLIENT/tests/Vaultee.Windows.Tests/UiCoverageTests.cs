using System.Drawing.Printing;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

// Covers MainForm menu wiring, confirmation dialogs, first-run failures,
// print rendering, URL launching, import-dialog choices, and entry-point
// argument parsing that the workflow and UI suites do not exercise.
internal static class UiCoverageTests
{
    internal static void Register()
    {
        TestRunner.Add("ui/file-menu-recovery-sheet-shows-words", RecoverySheetMenu);
        TestRunner.Add("ui/file-menu-backup-status-shows-restore-requirements", BackupStatusMenu);
        TestRunner.Add("ui/file-menu-license-shows-about", LicenseMenu);
        TestRunner.Add("ui/file-menu-generate-password-completes", GenerateMenu);
        TestRunner.Add("ui/file-menu-settings-opens-dialog", SettingsMenu);
        TestRunner.Add("ui/items-menu-delete-confirmed-removes-record", () => DeleteMenu(true));
        TestRunner.Add("ui/items-menu-delete-declined-keeps-record", () => DeleteMenu(false));
        TestRunner.Add("ui/items-menu-revoke-signer-blocks-writes-allows-read", RevokeMenu);
        TestRunner.Add("ui/items-menu-compromised-signer-warnings", CompromisedSignerWarnings);
        TestRunner.Add("ui/items-menu-copy-password-places-secret", () => CopySecretMenu(false));
        TestRunner.Add("ui/items-menu-copy-note-places-content", () => CopySecretMenu(true));
        TestRunner.Add("ui/file-menu-enroll-signer-rotates-authority", EnrollMenu);
        TestRunner.Add("ui/file-menu-renew-encryption-reseals-records", RenewMenu);
        TestRunner.Add("ui/file-menu-rotate-phrase-shows-new-sheet", RotateMenu);
        TestRunner.Add("ui/recovery-sheet-print-renders-content", PrintContent);
        TestRunner.Add("ui/recovery-sheet-print-blocked-while-locked", PrintLocked);
        TestRunner.Add("ui/recovery-sheet-print-degenerate-margins-do-not-throw", PrintDegenerate);
        TestRunner.Add("ui/about-url-launch-failure-handled", OpenUrlFailure);
        TestRunner.Add("ui/unlock-form-disposes-certificates", UnlockDisposesCertificates);
        TestRunner.Add("ui/settings-form-disposes-certificates", SettingsDisposesCertificates);
        TestRunner.Add("ui/reload-disposes-unselected-certificates", ReloadDisposesUnselected);
        TestRunner.Add("ui/open-disposes-unmatched-certificates", OpenDisposesUnmatched);
        TestRunner.Add("ui/settings-requires-encryption-and-signing", SettingsRequiresCertificates);
        TestRunner.Add("ui/phrase-entry-invalid-stays-open", InvalidPhraseStaysOpen);
        TestRunner.Add("ui/pin-access-auto-submits-on-sixth-digit", PinAccessAutoSubmits);
        TestRunner.Add("ui/add-second-password-through-dialogs", AddSecondPassword);
        TestRunner.Add("ui/change-pin-menu-gated-on-unlocked", ChangePinMenuGatedOnUnlocked);
        TestRunner.Add("ui/change-pin-through-menu-reseals-record", ChangePinThroughMenu);
        TestRunner.Add("ui/first-run-create-without-certificates-shows-error", FirstRunCreateError);
        TestRunner.Add("ui/first-run-hardware-choice-defaults-to-pki", FirstRunHardwareChoice);
        TestRunner.Add("ui/first-run-hardware-offers-import", FirstRunHardwareOffersImport);
        TestRunner.Add("ui/settings-shows-pq-fingerprint", SettingsShowsPqFingerprint);
        TestRunner.Add("ui/first-run-certificates-opens-settings", FirstRunCertificates);
        TestRunner.Add("ui/export-password-validation", ExportPasswordValidation);
        TestRunner.Add("ui/file-menu-portable-export-opens-choice", PortableExportMenu);
        TestRunner.Add("ui/portable-export-choice", PortableExportChoice);
        TestRunner.Add("import-dialog/select-signer-accepts-selected", SelectSignerAccept);
        TestRunner.Add("import-dialog/select-signer-cancel-aborts", SelectSignerCancel);
        TestRunner.Add("import-dialog/confirm-replacement-choice-honored", ConfirmReplacementChoice);
        TestRunner.Add("deployment/report-path-validation", ReportPathValidation);
        TestRunner.Add("deployment/export-filename-shape", ExportFileName);
        TestRunner.Add("deployment/portable-export-filename-shape", PortableExportFileName);
        TestRunner.Add("deployment/self-removal-command-waits-and-quotes", SelfRemovalCommandEscapes);
        TestRunner.Add("program/argument-parsing", ArgumentParsing);
    }

    private static void Interactive()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Requires VAULTEE_TEST_WINDOWS_INTERACTIVE=1 on a dedicated Windows desktop.");
        SessionSecurity.Unlock(() => { });
    }

    private static IEnumerable<Control> Controls(Control parent) => parent.Controls.Cast<Control>().SelectMany(c => new[] { c }.Concat(Controls(c)));

    private static T Field<T>(object owner, string name) => (T)(owner.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(owner) ?? throw new TestFailureException("Missing test target: " + name));

    private static void Show(Form form)
    {
        form.Show();
        Application.DoEvents();
    }

    private static ToolStripMenuItem MainMenu(MainForm main, string top, string item) =>
        main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == top).DropDownItems
            .OfType<ToolStripMenuItem>().Single(i => i.Text == item);

    private static void SelectFirstRecord(MainForm main)
    {
        var list = Field<ListView>(main, "list");
        Assert.True(list.Items.Count == 1, "Expected exactly one vault row.");
        list.Items[0].Selected = true;
        Application.DoEvents();
    }

    private static void SettleRevocation(WorkflowTests.Fixture f)
    {
        f.Controller.ReloadCertificates();
        Assert.True(f.Controller.ActiveRevocationCheckTask.Wait(5000), "Background revocation check timed out.");
    }

    // Runs a blocking menu click while a UI-thread timer drives the expected
    // modal dialog. The modal is always closed so a driver failure surfaces
    // as a test failure instead of hanging the runner.
    private static Exception? ClickDrivingModal<T>(Action click, Action<T> drive) where T : Form
    {
        Exception? failure = null;
        bool driven = false;
        using var timer = new System.Windows.Forms.Timer { Interval = 50 };
        timer.Tick += (_, _) =>
        {
            var dialog = Application.OpenForms.OfType<T>().FirstOrDefault();
            if (dialog is null)
                return;
            timer.Stop();
            try
            {
                drive(dialog);
                driven = true;
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                if (dialog.Visible)
                    dialog.Close();
            }
        };
        timer.Start();
        click();
        timer.Stop();
        if (failure is not null)
            return failure;
        if (!driven)
            return new TestFailureException("Expected modal " + typeof(T).Name + " never appeared.");
        return null;
    }

    private static void BackupStatusMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Export();
        using var main = new MainForm(f.Controller);
        Show(main);
        var failure = ClickDrivingModal<BackupStatusForm>(
            () => MainMenu(main, "File", "Backup status…").PerformClick(),
            dialog =>
            {
                var text = string.Join(" ", Controls(dialog).OfType<Label>().Select(l => l.Text));
                Assert.True(text.Contains("Not yet verified", StringComparison.Ordinal), "New export status omitted.");
                Assert.True(text.Contains("Vault recovery phrase, record PINs", StringComparison.Ordinal), "Restore requirements omitted.");
                Assert.True(Controls(dialog).OfType<Button>().Any(b => b.Text == "Verify backup…"), "Verification action is missing.");
                Controls(dialog).OfType<Button>().Single(b => b.Text == "Close").PerformClick();
            });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
    }

    private static void RecoverySheetMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        string words = "";
        Exception? failure = ClickDrivingModal<RecoverySheetForm>(
            () => MainMenu(main, "File", "Recovery sheet…").PerformClick(),
            sheet =>
            {
                words = Field<Label>(sheet, "_lblWords").Text;
                Controls(sheet).OfType<Button>().Single(b => b.Text == "Close").PerformClick();
            });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
        var lines = words.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(12, lines.Length);
        Assert.True(lines[0].StartsWith("1. ", StringComparison.Ordinal), "Recovery sheet omitted numbered words.");
    }

    private static void LicenseMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        string notice = "";
        Exception? failure = ClickDrivingModal<AboutForm>(
            () => MainMenu(main, "About", "License…").PerformClick(),
            about =>
            {
                notice = Controls(about).OfType<Label>().Single(l => l.Name == "LicenseNotice").Text;
                Controls(about).OfType<Button>().Single(b => b.Text == "Close").PerformClick();
            });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
        Assert.Contains(notice, "GNU General Public License");
    }

    private static void GenerateMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        string? generated = null;
        Exception? failure = ClickDrivingModal<GenerateDialog>(
            () => MainMenu(main, "File", "Generate password…").PerformClick(),
            dialog =>
            {
                Controls(dialog).OfType<Button>().Single(b => b.Text == "Generate").PerformClick();
                Controls(dialog).OfType<Button>().Single(b => b.Text == "Use").PerformClick();
                generated = dialog.GeneratedPassword;
            });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
        Assert.NotNull(generated);
        Assert.Equal(f.Controller.Settings.DefaultPasswordLength, generated!.Length);
    }

    private static void SettingsMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        Exception? failure = ClickDrivingModal<SettingsForm>(
            () => MainMenu(main, "File", "Settings…").PerformClick(),
            _ => { });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
    }

    private static void DeleteMenu(bool confirm)
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Add();
        using var main = new MainForm(f.Controller);
        Show(main);
        bool asked = false;
        main.ConfirmHandler = (_, caption, buttons) =>
        {
            asked = true;
            Assert.Equal("Delete", caption);
            Assert.Equal(MessageBoxButtons.YesNo, buttons);
            return confirm ? DialogResult.Yes : DialogResult.No;
        };
        var before = f.Disk();
        SelectFirstRecord(main);
        MainMenu(main, "Items", "Delete").PerformClick();
        Assert.True(asked, "Delete skipped its confirmation.");
        if (confirm)
        {
            Assert.Equal(0, f.Controller.ListRecords().Count);
            Assert.False(before.SequenceEqual(f.Disk()), "Confirmed delete left vault bytes unchanged.");
        }
        else
        {
            Assert.Equal(1, f.Controller.ListRecords().Count);
            f.Unchanged(before);
        }
    }

    private static void RevokeMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Show(main);
        bool asked = false;
        main.ConfirmHandler = (_, caption, buttons) =>
        {
            asked = true;
            Assert.Equal("Revoke signer", caption);
            Assert.Equal(MessageBoxButtons.OKCancel, buttons);
            return DialogResult.OK;
        };
        var before = f.Disk();
        SelectFirstRecord(main);
        MainMenu(main, "Items", "Mark signing key compromised…").PerformClick();
        Assert.True(asked, "Revoke skipped its confirmation.");
        Assert.False(before.SequenceEqual(f.Disk()), "Revocation was not persisted.");
        Assert.Equal("synthetic-password", f.Password(id));
        var blocked = Assert.Throws<InvalidOperationException>(() =>
            f.Controller.StageSave(WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "Blocked")));
        Assert.Contains(blocked.Message, "non-revoked");
    }

    private static void CompromisedSignerWarnings()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        string passwordId = f.Add("Legacy password");
        string noteId = f.Add("Legacy note", note: true);
        using var replacement = f.Certificate("replacement signer");
        f.Select(f.Enc, replacement);
        f.Controller.EnrollSelectedSigner();
        string currentId = f.Add("Current password");

        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        main.ConfirmHandler = (_, _, _) => DialogResult.OK;
        Show(main);
        var list = Field<ListView>(main, "list");
        ListViewItem Row(string id) => list.Items.Cast<ListViewItem>().Single(item => Equals(item.Tag, id));
        void Select(string id)
        {
            list.SelectedItems.Clear();
            Row(id).Selected = true;
        }
        Assert.True(list.Items.Cast<ListViewItem>().All(item => string.IsNullOrEmpty(item.ImageKey)),
            "A compromise warning appeared before local revocation.");

        Select(passwordId);
        MainMenu(main, "Items", "Mark signing key compromised…").PerformClick();
        Assert.Equal("CompromisedSigner", Row(passwordId).ImageKey);
        Assert.Equal("CompromisedSigner", Row(noteId).ImageKey);
        Assert.Contains(Row(noteId).ToolTipText, "Signing key marked compromised");
        Assert.Equal("", Row(currentId).ImageKey);
        Assert.True(Row(passwordId).Selected, "Refreshing warnings lost the selected record.");

        if (!SystemInformation.HighContrast)
        {
            using var rendered = new Bitmap(list.Width, list.Height);
            list.DrawToBitmap(rendered, list.ClientRectangle);
            var bounds = Rectangle.Intersect(list.ClientRectangle, Row(noteId).GetBounds(ItemBoundsPortion.Icon));
            bool yellowPixelFound = false;
            for (int y = bounds.Top; y < bounds.Bottom && !yellowPixelFound; y++)
            {
                for (int x = bounds.Left; x < bounds.Right; x++)
                {
                    var color = rendered.GetPixel(x, y);
                    if (color.R > 180 && color.G > 120 && color.B < 120)
                    {
                        yellowPixelFound = true;
                        break;
                    }
                }
            }
            Assert.True(yellowPixelFound, "The secure note's warning icon did not render in the list.");
        }

        void CheckDetails(string id, bool expectWarning)
        {
            Select(id);
            var failure = ClickDrivingModal<RecordDialog>(
                () => MainMenu(main, "Items", "View").PerformClick(),
                dialog =>
                {
                    var warning = Controls(dialog).OfType<Label>()
                        .SingleOrDefault(label => label.Name == "CompromisedSignerWarning");
                    if (!expectWarning)
                    {
                        Assert.True(warning is null, "An unaffected record displayed a compromise warning.");
                        return;
                    }

                    Assert.True(warning?.Visible == true, "Compromise warning is missing from the details.");
                    Assert.Contains(warning!.Text, "Signing key marked compromised");
                    if (!SystemInformation.HighContrast)
                        Assert.Equal(Color.FromArgb(255, 220, 120), warning.ForeColor);
                });
            if (failure is not null)
                throw new TestFailureException(failure.ToString());
        }

        CheckDetails(passwordId, true);
        CheckDetails(noteId, true);
        CheckDetails(currentId, false);

        MainMenu(main, "File", "Renew record encryption…").PerformClick();
        Assert.Equal("", Row(passwordId).ImageKey);
        Assert.Equal("", Row(noteId).ImageKey);
        CheckDetails(passwordId, false);
    }

    private static void CopySecretMenu(bool note)
    {
        Interactive();
        try
        {
            using var f = new WorkflowTests.Fixture();
            f.Add(note ? "note-entry" : "entry", note);
            using var main = new MainForm(f.Controller);
            f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
            Show(main);
            SelectFirstRecord(main);
            MainMenu(main, "Items", "Copy password / note").PerformClick();
            Assert.True(Clipboard.ContainsText(), "Copy menu left no clipboard text.");
            Assert.Equal(note ? "synthetic note content" : "synthetic-password", Clipboard.GetText());
        }
        finally
        {
            Clipboard.Clear();
        }
    }

    private static void EnrollMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        string before = f.Controller.Store.Load().Identity.SigningKeyId;
        var replacement = f.Certificate("replacement-sign");
        f.Select(f.Enc, replacement);
        SettleRevocation(f);
        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Show(main);
        bool asked = false;
        main.ConfirmHandler = (_, caption, buttons) =>
        {
            asked = true;
            Assert.Equal("Rotate signer", caption);
            Assert.Equal(MessageBoxButtons.OKCancel, buttons);
            return DialogResult.OK;
        };
        MainMenu(main, "File", "Enroll selected signing certificate…").PerformClick();
        Assert.True(asked, "Enroll skipped its confirmation.");
        var identity = f.Controller.Store.Load().Identity;
        Assert.NotEqual(before, identity.SigningKeyId);
        Assert.Equal(1, identity.RetiredSigningKeys.Count);
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void RenewMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        var renewal = f.Certificate("renewal-enc");
        f.Select(renewal, f.Sign);
        SettleRevocation(f);
        var before = f.Disk();
        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Show(main);
        bool asked = false;
        main.ConfirmHandler = (_, caption, buttons) =>
        {
            asked = true;
            Assert.Equal("Renew encryption", caption);
            Assert.Equal(MessageBoxButtons.OKCancel, buttons);
            return DialogResult.OK;
        };
        MainMenu(main, "File", "Renew record encryption…").PerformClick();
        Assert.True(asked, "Renew skipped its confirmation.");
        Assert.False(before.SequenceEqual(f.Disk()), "Renew left vault bytes unchanged.");
        Assert.Equal("synthetic-password", f.Password(id));
        f.Certificates.Remove(f.Enc);
        f.Controller.ReloadCertificates();
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void RotateMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        string oldPhrase = f.Controller.RecoveryPhrase();
        SettleRevocation(f);
        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Show(main);
        bool asked = false;
        main.ConfirmHandler = (_, caption, buttons) =>
        {
            asked = true;
            Assert.Equal("Rotate recovery", caption);
            Assert.Equal(MessageBoxButtons.OKCancel, buttons);
            return DialogResult.OK;
        };
        Exception? failure = ClickDrivingModal<RecoverySheetForm>(
            () => MainMenu(main, "File", "Rotate recovery phrase…").PerformClick(),
            sheet => Controls(sheet).OfType<Button>().Single(b => b.Text == "Close").PerformClick());
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
        Assert.True(asked, "Rotate skipped its confirmation.");
        Assert.Contains(Field<Label>(main, "status").Text, "Recovery phrase rotated");
        Assert.NotEqual(oldPhrase, f.Controller.RecoveryPhrase());
        Assert.Equal("synthetic-password", f.Password(id));
    }

    private static void PrintContent()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var sheet = new RecoverySheetForm(f.Phrase);
        using var bitmap = new Bitmap(800, 1000);
        using var graphics = Graphics.FromImage(bitmap);
        var args = new PrintPageEventArgs(graphics, new Rectangle(50, 50, 700, 900), new Rectangle(0, 0, 800, 1000), new PageSettings());
        sheet.PrintRecoveryPage(sheet, args);
        Assert.False(args.HasMorePages, "Recovery sheet must fit on one page.");
        int dark = 0;
        for (int y = 0; y < bitmap.Height; y += 7)
        {
            for (int x = 0; x < bitmap.Width; x += 7)
            {
                if (bitmap.GetPixel(x, y).GetBrightness() < 0.5f)
                    dark++;
            }
        }
        Assert.True(dark > 100, "Printed recovery sheet rendered no content.");
    }

    private static void PrintLocked()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var sheet = new RecoverySheetForm(f.Phrase);
        var print = Controls(sheet).OfType<Button>().Single(b => b.Text == "Print…");
        // The sheet stays unshown: locking would close a visible secret form
        // before its Print handler could run, so invoke the handler directly.
        var onPrint = typeof(RecoverySheetForm).GetMethod("OnPrint", BindingFlags.NonPublic | BindingFlags.Instance, null, new[] { typeof(object), typeof(EventArgs) }, null)
            ?? throw new TestFailureException("Missing test target: OnPrint");
        SessionSecurity.Lock();
        try
        {
            try
            {
                onPrint.Invoke(sheet, new object?[] { print, EventArgs.Empty });
                throw new TestFailureException("Print was allowed while locked.");
            }
            catch (TargetInvocationException ex) when (ex.InnerException is InvalidOperationException)
            {
            }
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
        }
    }

    private static void PrintDegenerate()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var sheet = new RecoverySheetForm(f.Phrase);
        using var bitmap = new Bitmap(200, 100);
        using var graphics = Graphics.FromImage(bitmap);
        var args = new PrintPageEventArgs(graphics, new Rectangle(190, 190, -180, -280), new Rectangle(0, 0, 200, 100), new PageSettings());
        sheet.PrintRecoveryPage(sheet, args);
        Assert.False(args.HasMorePages, "Recovery sheet must fit on one page.");
    }

    private static void OpenUrlFailure()
    {
        Assert.False(AboutForm.TryStartProcess(""), "Empty launch target unexpectedly started.");
        string bogus = Path.Combine(Path.GetTempPath(), "vaultee-<>:\"|?*-" + Guid.NewGuid().ToString("N") + ".xyz");
        Assert.False(AboutForm.TryStartProcess(bogus), "Bogus launch target unexpectedly started.");
    }

    private static void UnlockDisposesCertificates()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=unlock-disposal-probe", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, true));
        using var probe = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var f = new WorkflowTests.Fixture();
        using var controller = new AppController(f.DirectoryPath, f.Protector, () => new X509Certificate2Collection(new[] { probe }));
        using var form = new UnlockForm(controller, (_, _) => { });
        bool thrown = false;
        try
        {
            _ = probe.Thumbprint;
        }
        catch
        {
            thrown = true;
        }
        Assert.True(thrown, "UnlockForm must dispose certificates returned by the source.");
    }

    private static void SettingsDisposesCertificates()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=settings-disposal-probe", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, true));
        using var probe = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var f = new WorkflowTests.Fixture();
        using var controller = new AppController(f.DirectoryPath, f.Protector, () => new X509Certificate2Collection(new[] { probe }));
        using var form = new SettingsForm(controller);
        bool thrown = false;
        try
        {
            _ = probe.Thumbprint;
        }
        catch
        {
            thrown = true;
        }
        Assert.True(thrown, "SettingsForm must dispose certificates returned by the source.");
    }

    private static X509Certificate2 DisposalProbe(string label)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + label, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static void ReloadDisposesUnselected()
    {
        using var probe = DisposalProbe("reload-disposal-probe");
        using var f = new WorkflowTests.Fixture();
        using var controller = new AppController(f.DirectoryPath, f.Protector, () => new X509Certificate2Collection(new[] { probe }));
        controller.ReloadCertificates();
        bool thrown = false;
        try
        {
            _ = probe.Thumbprint;
        }
        catch
        {
            thrown = true;
        }
        Assert.True(thrown, "ReloadCertificates must dispose unselected certificates.");
    }

    private static void OpenDisposesUnmatched()
    {
        using var f = new WorkflowTests.Fixture();
        string id = f.Add();
        using var probe = DisposalProbe("open-disposal-probe");
        using var controller = new AppController(f.DirectoryPath, f.Protector,
            () => new X509Certificate2Collection(new[] { new X509Certificate2(f.Enc), probe }));
        controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        using var lease = controller.Lease.Acquire();
        using var record = controller.OpenRecord(id, lease);
        Assert.Equal("synthetic-password", record.PasswordString());
        bool thrown = false;
        try
        {
            _ = probe.Thumbprint;
        }
        catch
        {
            thrown = true;
        }
        Assert.True(thrown, "Record open must dispose unmatched certificates.");
    }

    private static void SettingsRequiresCertificates()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var settings = new SettingsForm(f.Controller);
        var errors = new List<string>();
        settings.ErrorHandler = errors.Add;
        Show(settings);
        var enc = Controls(settings).OfType<ComboBox>().Single(b => b.AccessibleName == "Encryption");
        var sign = Controls(settings).OfType<ComboBox>().Single(b => b.AccessibleName == "Signing");
        int encIndex = enc.SelectedIndex;
        var save = Controls(settings).OfType<Button>().Single(b => b.Text == "Save");
        enc.SelectedIndex = 0;
        sign.SelectedIndex = 0;
        save.PerformClick();
        Assert.Equal(1, errors.Count);
        Assert.Contains(errors[0], "encryption");
        enc.SelectedIndex = encIndex;
        save.PerformClick();
        Assert.Equal(2, errors.Count);
        Assert.Contains(errors[1], "signing");
        Assert.NotEqual(DialogResult.OK, settings.DialogResult);
        Assert.Equal(f.Sign.Thumbprint, f.Controller.Settings.SignThumbprint);
    }

    private static void InvalidPhraseStaysOpen()
    {
        Interactive();
        using var dialog = new VaultMasterEntryForm();
        var errors = new List<string>();
        dialog.ErrorHandler = errors.Add;
        Show(dialog);
        Controls(dialog).OfType<TextBox>().Single().Text = "not a valid recovery phrase";
        Controls(dialog).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.Equal(1, errors.Count);
        Assert.Null(dialog.Result);
        Assert.NotEqual(DialogResult.OK, dialog.DialogResult);
    }

    private static void PinAccessAutoSubmits()
    {
        Interactive();
        using var dialog = new PinDialog(PinDialogMode.Access, "synthetic");
        var field = Controls(dialog).OfType<SecurePinField>().Single();
        Exception? failure = null;
        dialog.Shown += (_, _) =>
        {
            try
            {
                UiWorkflowTests.TypePin(field, "12345");
                Assert.NotEqual(DialogResult.OK, dialog.DialogResult);
                UiWorkflowTests.TypePin(field, "6");
                Assert.Equal(DialogResult.OK, dialog.DialogResult);
            }
            catch (Exception ex)
            {
                failure = ex;
                dialog.AbortSecret();
            }
        };
        Assert.Equal(DialogResult.OK, dialog.ShowDialog());
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
        using var value = dialog.TakeResult();
        Assert.True(value is not null && value.Span.SequenceEqual("123456"u8), "Auto-submitted PIN mismatch.");
    }

    private static void AddSecondPassword()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        for (int round = 0; round < 2; round++)
        {
            bool enteredRecord = false, enteredPin = false;
            string name = "entry-" + round;
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
                if (pin is not null && !enteredPin)
                {
                    enteredPin = true;
                    foreach (var field in Controls(pin).OfType<SecurePinField>())
                        UiWorkflowTests.TypePin(field, "123456");
                    return;
                }

                var record = Application.OpenForms.OfType<RecordDialog>().FirstOrDefault();
                if (record is null || enteredRecord)
                    return;
                enteredRecord = true;
                Field<TextBox>(record, "_txtName").Text = name;
                Field<TextBox>(record, "_txtPass").Text = "dialog-password-" + round;
                Controls(record).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            };
            timer.Start();
            var items = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
            items.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Add password").PerformClick();
            timer.Stop();
            Assert.True(enteredRecord && enteredPin, "Menu skipped record/PIN dialogs on round " + round + ".");
        }
        Assert.Equal(2, f.Controller.ListRecords().Count);
    }

    private static void ChangePinMenuGatedOnUnlocked()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Add("first-entry");
        f.Add("second-entry");
        f.Controller.SaveSettings();
        f.Controller.Dispose();
        f.Controller = f.NewController();
        f.Controller.ReloadCertificates();
        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Show(main);
        var itemsMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
        var changePin = itemsMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Change PIN…");
        var list = Field<ListView>(main, "list");
        var contextMenu = list.ContextMenuStrip!;
        var ctxChangePin = contextMenu.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Change PIN…");
        list.Items[0].Selected = true;
        Application.DoEvents();
        Assert.False(changePin.Enabled, "Change PIN must be disabled while the item is locked.");
        contextMenu.Show(list, new Point(4, 4));
        Application.DoEvents();
        Assert.False(ctxChangePin.Enabled, "Context Change PIN must be disabled while the item is locked.");
        contextMenu.Close();
        Application.DoEvents();
        contextMenu.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Unlock").PerformClick();
        Application.DoEvents();
        Assert.True(changePin.Enabled, "Change PIN must enable once the item is unlocked.");
        contextMenu.Show(list, new Point(4, 4));
        Application.DoEvents();
        Assert.True(ctxChangePin.Enabled, "Context Change PIN must enable once the item is unlocked.");
        contextMenu.Close();
        Application.DoEvents();
        list.Items[0].Selected = false;
        list.Items[1].Selected = true;
        Application.DoEvents();
        Assert.False(changePin.Enabled, "Change PIN must stay disabled for a still-locked record.");
    }

    private static void ChangePinThroughMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        string id = f.Add("change-entry", withMfa: true);
        using var main = new MainForm(f.Controller);
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Show(main);
        var list = Field<ListView>(main, "list");
        list.Items[0].Selected = true;
        Application.DoEvents();
        var itemsMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
        var contextMenu = list.ContextMenuStrip!;
        contextMenu.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Unlock").PerformClick();
        Application.DoEvents();
        Exception? failure = ClickDrivingModal<PinDialog>(
            () => itemsMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Change PIN…").PerformClick(),
            pin =>
            {
                var fields = Controls(pin).OfType<SecurePinField>().ToArray();
                Assert.Equal(2, fields.Length);
                UiWorkflowTests.TypePin(fields[0], "654321");
                UiWorkflowTests.TypePin(fields[1], "654321");
            });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
        Assert.Equal(2UL, f.Controller.Store.Load().Records.Single().RecordVersion);
        Assert.Equal("Record PIN changed.", Field<Label>(main, "status").Text);
        f.Controller.PinPrompt = _ => throw new TestFailureException("New PIN was not cached.");
        Assert.Equal("synthetic-password", f.Password(id));
        f.AssertMfa(id);
        f.Controller.Settings.PinCacheMinutes = 0;
        f.Controller.PinPrompt = _ => SecretBuffer.FromText("123456");
        Assert.Throws<VaultPinException>(() => f.Password(id));
    }

    private static void FirstRunHardwareChoice()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture(create: false);
        using var controller = new AppController(fixture.DirectoryPath, fixture.Protector,
            () => new X509Certificate2Collection(), requireHardware: true);
        using var setup = new FirstRunForm(controller);
        var choices = Controls(setup).OfType<RadioButton>().ToArray();
        Assert.Equal(2, choices.Length);
        Assert.True(choices.Single(choice => choice.Text == "PKI card via USB reader").Checked,
            "The hardware setup must default to PKI.");
        Assert.True(choices.Any(choice => choice.Text == "TPM-backed private store"), "The TPM choice is missing.");
        Assert.False(Controls(setup).OfType<ComboBox>().Any(), "Setup showed certificates before choosing hardware.");
        Assert.Throws<InvalidOperationException>(() => controller.CreateVault());
        Assert.Throws<InvalidOperationException>(() => controller.CreateCardVault());
        Assert.False(controller.Store.Exists, "Setup without hardware wrote a vault.");
    }

    private static void SettingsShowsPqFingerprint()
    {
        Interactive();
        if (!PqSignatures.IsSupported)
            throw new TestSkippedException("ML-DSA is not supported on this platform.");
        using var f = new WorkflowTests.Fixture();
        using var settings = new SettingsForm(f.Controller);
        var box = Controls(settings).OfType<TextBox>().Single(b => b.AccessibleName == "Post-quantum key fingerprint");
        Assert.Equal(f.Controller.Store.Load().Identity.PqSigningKeyId, box.Text);
        var probe = PqSignatures.IsSupportedProbe;
        PqSignatures.IsSupportedProbe = () => false;
        try
        {
            using var rsa = new WorkflowTests.Fixture();
            using var rsaSettings = new SettingsForm(rsa.Controller);
            var rsaBox = Controls(rsaSettings).OfType<TextBox>().Single(b => b.AccessibleName == "Post-quantum key fingerprint");
            Assert.Equal("Not enrolled", rsaBox.Text);
        }
        finally
        {
            PqSignatures.IsSupportedProbe = probe;
        }
    }

    private static void FirstRunHardwareOffersImport()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture(create: false);
        using var controller = new AppController(fixture.DirectoryPath, fixture.Protector,
            () => new X509Certificate2Collection(), requireHardware: true);
        using var setup = new FirstRunForm(controller);
        var buttons = Controls(setup).OfType<Button>().Select(b => b.Text).ToArray();
        Assert.True(buttons.Contains("Create vault") && buttons.Contains("Restore from backup…"), "Hardware setup lacks create/restore.");
        Assert.False(controller.Store.Exists, "Setup created a vault.");
    }

    private static void FirstRunCreateError()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture(false);
        f.Certificates.Clear();
        f.Controller.ReloadCertificates();
        using var first = new FirstRunForm(f.Controller);
        var errors = new List<string>();
        first.ErrorHandler = errors.Add;
        Show(first);
        Controls(first).OfType<Button>().Single(b => b.Text == "Create vault").PerformClick();
        Assert.Equal(1, errors.Count);
        Assert.Contains(errors[0], "smart-card or TPM");
        Assert.False(f.Controller.Store.Exists, "Failed enrollment created a vault file.");
        Assert.NotEqual(DialogResult.OK, first.DialogResult);
    }

    private static void FirstRunCertificates()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var first = new FirstRunForm(f.Controller);
        Show(first);
        Exception? failure = ClickDrivingModal<SettingsForm>(
            () => Controls(first).OfType<Button>().Single(b => b.Text == "Certificates…").PerformClick(),
            _ => { });
        if (failure is not null)
            throw new TestFailureException(failure.ToString());
    }


    private static void SelectSignerAccept()
    {
        using var f = new WorkflowTests.Fixture();
        using var owner = new Form();
        var dialogs = new VaultImportDialogs { ConfirmMessage = (_, _, _, _, _, _) => DialogResult.Yes };
        using var chosen = dialogs.SelectSigner(owner, f.Sign);
        Assert.NotNull(chosen);
        Assert.Equal(f.Sign.Thumbprint, chosen!.Thumbprint);
        Assert.False(ReferenceEquals(f.Sign, chosen), "SelectSigner returned the shared instance instead of a copy.");
    }

    private static void SelectSignerCancel()
    {
        using var f = new WorkflowTests.Fixture();
        using var owner = new Form();
        var dialogs = new VaultImportDialogs { ConfirmMessage = (_, _, _, _, _, _) => DialogResult.Cancel };
        Assert.Null(dialogs.SelectSigner(owner, f.Sign));
    }

    private static void ConfirmReplacementChoice()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        using var owner = new Form();
        var candidate = f.Controller.Store.Load();
        var accept = new VaultImportDialogs { ConfirmMessage = (_, _, _, _, _, _) => DialogResult.OK };
        Assert.True(accept.ConfirmReplacement(owner, candidate), "Confirmed replacement reported cancellation.");
        var decline = new VaultImportDialogs { ConfirmMessage = (_, _, _, _, _, _) => DialogResult.Cancel };
        Assert.False(decline.ConfirmReplacement(owner, candidate), "Declined replacement reported confirmation.");
    }

    private static void ReportPathValidation()
    {
        string appDir = Path.Combine(Path.GetTempPath(), "vaultee-report-app-" + Guid.NewGuid().ToString("N"));
        string outside = Path.Combine(Path.GetTempPath(), "vaultee-report-out-" + Guid.NewGuid().ToString("N") + ".json");
        Assert.Equal(Path.GetFullPath(outside), MainForm.ResolveDeploymentReportPath(outside, appDir));
        string upper = Path.ChangeExtension(outside, ".JSON");
        Assert.Equal(Path.GetFullPath(upper), MainForm.ResolveDeploymentReportPath(upper, appDir));
        Assert.Throws<InvalidOperationException>(() => MainForm.ResolveDeploymentReportPath(Path.Combine(appDir, "report.json"), appDir));
        Assert.Throws<InvalidOperationException>(() => MainForm.ResolveDeploymentReportPath(Path.Combine(appDir, "sub", "..", "report.json"), appDir));
        Assert.Throws<InvalidOperationException>(() => MainForm.ResolveDeploymentReportPath(Path.ChangeExtension(outside, ".txt"), appDir));
    }

    private static void ExportFileName()
    {
        Assert.Equal("Vaultee-20261201-130509.vaultee", MainForm.BuildExportFileName(new DateTime(2026, 12, 1, 13, 5, 9)));
    }

    private static void PortableExportFileName()
    {
        Assert.Equal("Vaultee-portable-20261201-130509.vaultee",
            MainForm.BuildPortableExportFileName(new DateTime(2026, 12, 1, 13, 5, 9)));
    }

    private static void ExportPasswordValidation()
    {
        Interactive();
        using var form = new ExportPasswordForm(requireConfirmation: true);
        string? error = null;
        form.ErrorHandler = message => error = message;
        Show(form);
        var boxes = Controls(form).OfType<TextBox>().ToList();
        Assert.Equal(2, boxes.Count);
        var ok = Controls(form).OfType<Button>().Single(b => b.Text == "OK");
        boxes[0].Text = "short";
        boxes[1].Text = "short";
        ok.PerformClick();
        Assert.Equal(DialogResult.None, form.DialogResult);
        Assert.True(error is not null && error.Contains("12"), "Short password accepted.");
        Assert.True(form.Result is null, "Rejected password produced a result.");
        error = null;
        boxes[0].Text = "long enough password 1";
        boxes[1].Text = "long enough password 2";
        ok.PerformClick();
        Assert.Equal(DialogResult.None, form.DialogResult);
        Assert.True(error is not null && error.Contains("match"), "Mismatched passwords accepted.");
        boxes[1].Text = "long enough password 1";
        ok.PerformClick();
        Assert.Equal(DialogResult.OK, form.DialogResult);
        using var result = form.Result;
        form.Result = null;
        Assert.Equal("long enough password 1", Encoding.UTF8.GetString(result!.Span));
        using var entry = new ExportPasswordForm(requireConfirmation: false);
        entry.ErrorHandler = message => error = message;
        Show(entry);
        var single = Controls(entry).OfType<TextBox>().ToList();
        Assert.Equal(1, single.Count);
        single[0].Text = "entry password 99";
        Controls(entry).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.Equal(DialogResult.OK, entry.DialogResult);
        using var entered = entry.Result;
        entry.Result = null;
        Assert.Equal("entry password 99", Encoding.UTF8.GetString(entered!.Span));
    }

    private static void PortableExportMenu()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        var failure = ClickDrivingModal<PortableExportChoiceForm>(
            () => MainMenu(main, "File", "Export portable vault (TPM)…").PerformClick(),
            dialog =>
            {
                var radios = Controls(dialog).OfType<RadioButton>().ToList();
                Assert.Equal(2, radios.Count);
                Assert.True(radios[0].Checked, "The generated code is not the default choice.");
                Controls(dialog).OfType<Button>().Single(b => b.Text == "Cancel").PerformClick();
            });
        if (failure is not null)
            throw failure;
    }

    private static void PortableExportChoice()
    {
        Interactive();
        using var form = new PortableExportChoiceForm();
        Show(form);
        var radios = Controls(form).OfType<RadioButton>().ToList();
        Assert.Equal(2, radios.Count);
        Assert.True(radios[0].Checked, "The generated code is not the default choice.");
        Controls(form).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.Equal(DialogResult.OK, form.DialogResult);
        Assert.Equal(ExportSecretKind.GeneratedCode, form.Choice);
        using var second = new PortableExportChoiceForm();
        Show(second);
        Controls(second).OfType<RadioButton>().ToList()[1].Checked = true;
        Controls(second).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.Equal(ExportSecretKind.UserPassword, second.Choice);
        using var third = new PortableExportChoiceForm();
        Show(third);
        Controls(third).OfType<Button>().Single(b => b.Text == "Cancel").PerformClick();
        Assert.True(third.Choice is null, "Cancelled choice produced a result.");
    }

    private static void SelfRemovalCommandEscapes()
    {
        Assert.Equal(
            "Wait-Process -Id 1234 -Timeout 300 -ErrorAction SilentlyContinue; " +
            "for ($i = 0; $i -lt 10; $i++) { try { Remove-Item -LiteralPath 'C:\\Users\\alice\\App\\Vaultee.exe' -Force -ErrorAction Stop; break } catch { Start-Sleep -Seconds 1 } }; " +
            "if ((Test-Path -LiteralPath 'C:\\Users\\alice\\App') -and @(Get-ChildItem -LiteralPath 'C:\\Users\\alice\\App' -Force).Count -eq 0) { Remove-Item -LiteralPath 'C:\\Users\\alice\\App' -Force }",
            UserInstaller.SelfRemovalCommand("C:\\Users\\alice\\App\\Vaultee.exe", "C:\\Users\\alice\\App", 1234));
        Assert.Equal(
            "Wait-Process -Id 7 -Timeout 300 -ErrorAction SilentlyContinue; " +
            "for ($i = 0; $i -lt 10; $i++) { try { Remove-Item -LiteralPath 'C:\\Users\\O''Brien\\App\\Vaultee.exe' -Force -ErrorAction Stop; break } catch { Start-Sleep -Seconds 1 } }; " +
            "if ((Test-Path -LiteralPath 'C:\\Users\\O''Brien\\App') -and @(Get-ChildItem -LiteralPath 'C:\\Users\\O''Brien\\App' -Force).Count -eq 0) { Remove-Item -LiteralPath 'C:\\Users\\O''Brien\\App' -Force }",
            UserInstaller.SelfRemovalCommand("C:\\Users\\O'Brien\\App\\Vaultee.exe", "C:\\Users\\O'Brien\\App", 7));
    }

    private static void ArgumentParsing()
    {
        var none = Vaultee.Program.ParseArgs(Array.Empty<string>());
        Assert.False(none.Install, "Empty arguments wrongly detected install.");
        Assert.False(none.Uninstall, "Empty arguments wrongly detected uninstall.");
        Assert.False(none.StartHidden, "Empty arguments wrongly detected tray start.");
        Assert.True(Vaultee.Program.ParseArgs(new[] { "/install" }).Install, "/install not detected.");
        Assert.True(Vaultee.Program.ParseArgs(new[] { "--install" }).Install, "--install not detected.");
        Assert.True(Vaultee.Program.ParseArgs(new[] { "/INSTALL" }).Install, "Install flag must be case-insensitive.");
        Assert.True(Vaultee.Program.ParseArgs(new[] { "/uninstall" }).Uninstall, "/uninstall not detected.");
        Assert.True(Vaultee.Program.ParseArgs(new[] { "--uninstall" }).Uninstall, "--uninstall not detected.");
        Assert.True(Vaultee.Program.ParseArgs(new[] { "--tray" }).StartHidden, "--tray not detected.");
        var combined = Vaultee.Program.ParseArgs(new[] { "--tray", "/install" });
        Assert.True(combined.Install, "Combined flags missed install.");
        Assert.True(combined.StartHidden, "Combined flags missed tray start.");
        Assert.False(combined.Uninstall, "Combined flags wrongly detected uninstall.");
    }
}
