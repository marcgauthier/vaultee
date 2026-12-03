using System.Reflection;
using Vaultee.Core.Certificates;
using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;
internal static class UiWorkflowTests
{
    internal static void Register()
    {
        TestRunner.Add("import-dialog/cancel-file-keeps-vault", () => ImportCancel(0));
        TestRunner.Add("import-dialog/cancel-phrase-keeps-vault", () => ImportCancel(1));
        TestRunner.Add("import-dialog/decline-replacement-keeps-vault", () => ImportCancel(2));
        TestRunner.Add("import-dialog/wrong-phrase-never-requests-confirmation", WrongPhrase);
        TestRunner.Add("import-dialog/confirmed-import-replaces-and-clears-phrase", Confirmed);
        TestRunner.Add("import-dialog/portable-cancel-secret-keeps-vault", PortableCancelSecret);
        TestRunner.Add("import-dialog/portable-confirmed-import-replaces", PortableConfirmed);
        TestRunner.Add("import-dialog/recover-selected-applies-plan", RecoverSelectedAppliesPlan);
        TestRunner.Add("import-dialog/recover-cancelled-preview-preserves-vault", RecoverCancelledPreview);
        TestRunner.Add("ui/merge-preview-plan-and-cancel", MergePreviewPlan);
        TestRunner.Add("ui/csv-mapping-and-preview", CsvMappingAndPreview);
        TestRunner.Add("ui/search-name-url-username-and-sort", Search);
        TestRunner.Add("ui/tray-minimize-restore-and-dispose", Tray);
        TestRunner.Add("ui/lock-hides-to-tray-and-restore-requires-unlock", LockedTray);
        TestRunner.Add("ui/already-locked-first-show-hides-to-tray", LockedFirstShow);
        TestRunner.Add("ui/stale-lock-notification-does-not-hide-unlocked-window", StaleLock);
        TestRunner.Add("ui/settings-save-certificates-cache-and-startup", Settings);
        TestRunner.Add("ui/missing-recovery-selection-survives-preference-save", MissingRecoverySelection);
        TestRunner.Add("ui/secret-text-fields-block-native-copy-and-cut", SecretTextFields);
        TestRunner.Add("ui/recovery-authorization-while-locked", RecoveryAuthorization);
        TestRunner.Add("ui/first-run-create-and-import-options", FirstRun);
        TestRunner.Add("ui/first-run-create-completes-local-enrollment", FirstRunCreate);
        TestRunner.Add("ui/add-password-through-record-and-pin-dialogs", AddPassword);
        TestRunner.Add("ui/record-view-and-edit-preserve-secrets", RecordEdit);
        TestRunner.Add("ui/account-mfa-edit-view-clear-and-cancel", AccountMfaWorkflow);
        TestRunner.Add("ui/password-health-warning", PasswordHealthWarning);
        TestRunner.Add("ui/record-dialog-age-limit-roundtrip", AgeLimitRoundtrip);
        TestRunner.Add("ui/secure-note-edit-preserves-type", NoteEdit);
        TestRunner.Add("ui/cancel-record-does-not-save", RecordCancel);
        TestRunner.Add("ui/recovery-phrase-entry-and-sheet", Phrase);
        TestRunner.Add("ui/pin-entry-create-and-access", Pin);
        TestRunner.Add("ui/pin-entry-cancels-on-session-lock", PinCancelledOnLock);
        TestRunner.Add("ui/generator-options-and-use", Generator);
        TestRunner.Add("ui/password-actions-inline-at-default-and-enlarged", InlinePasswordActions);
        TestRunner.Add("ui/dialog-actions-fit", DialogActionsFit);
        TestRunner.Add("ui/listview-context-menu-and-item-unlock", ListContextMenuAndUnlock);
        TestRunner.Add("ui/password-age-report-menu-and-dialog", PasswordAgeReportDialog);
        TestRunner.Add("ui/password-age-tray-alert-warning-and-lock", PasswordAgeTrayAlert);
        TestRunner.Add("ui/revoked-cert-warns-on-add-and-edit-but-allows-read", RevokedCertWarnsOnAddAndEdit);
        TestRunner.Add("ui/close-to-tray-on-main-and-unlock-forms", CloseToTrayOnMainAndUnlock);
        TestRunner.Add("ui/unlock-form-refresh-and-certificate-persistence", UnlockFormRefreshAndPersistence);
        TestRunner.Add("ui/about-and-install-forms-behavior", AboutAndInstallFormsBehavior);
        TestRunner.Add("ui/pin-lockout-warning-shown-in-main-form", PinLockoutWarningInMainForm);
        TestRunner.Add("ui/record-dialog-tags-roundtrip", RecordDialogTags);
        TestRunner.Add("ui/sidebar-groups-filter-search-and-bulk-move", SidebarGroups);
        TestRunner.Add("ui/sidebar-rename-and-delete-group", SidebarGroupRenameDelete);
    }

    private sealed class Dialogs : IVaultImportDialogs
    {
        internal string? File;
        internal string? Phrase;
        internal string? ExportSecret;
        internal bool Confirm;
        internal int Confirmations;
        internal SecretBuffer? IssuedPhrase;
        internal SecretBuffer? IssuedExportSecret;
        public string? SelectFile(Form owner) => File;
        public System.Security.Cryptography.X509Certificates.X509Certificate2? SelectSigner(Form owner,
            System.Security.Cryptography.X509Certificates.X509Certificate2? selectedSigner) =>
            selectedSigner is null ? null : new(selectedSigner);
        public SecretBuffer? ReadPhrase(Form owner) => IssuedPhrase = Phrase is null ? null : VaultMnemonic.ToEntropy(Phrase);
        public SecretBuffer? ReadExportSecret(Form owner, ExportSecretKind kind) =>
            IssuedExportSecret = ExportSecret is null ? null
                : kind == ExportSecretKind.GeneratedCode ? VaultMnemonic.ToEntropy(ExportSecret)
                : SecretBuffer.FromText(ExportSecret);
        internal bool ConfirmPq = true;
        internal string? SeenPqFingerprint;
        public bool ConfirmPqFingerprint(Form owner, string fingerprintHex)
        {
            SeenPqFingerprint = fingerprintHex;
            return ConfirmPq;
        }
        public bool ConfirmReplacement(Form owner, LocalVaultSnapshot snapshot, bool existingVault = true)
        {
            Confirmations++;
            Assert.True(snapshot.Records.Count > 0, "Confirmation lacked record count.");
            return Confirm;
        }
        internal Func<IReadOnlyList<MergeRow>, IReadOnlyList<MergeChoice>?>? MergePlan;
        internal IReadOnlyList<MergeRow>? SeenMergeRows;
        public IReadOnlyList<MergeChoice>? SelectMergePlan(Form owner, LocalVaultSnapshot snapshot, IReadOnlyList<MergeRow> rows)
        {
            SeenMergeRows = rows;
            return MergePlan is null ? null : MergePlan(rows);
        }
    }

    private static void ImportCancel(int stage)
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        var file = f.Export();
        var before = f.Disk();
        using var owner = new Form();
        var dialogs = new Dialogs
        {
            File = stage == 0 ? null : file,
            Phrase = stage == 1 ? null : f.Phrase,
            Confirm = false
        };
        Assert.False(MainForm.ImportVault(owner, f.Controller, dialogs), "Cancelled import succeeded.");
        f.Unchanged(before);
        Assert.Equal(0, Directory.GetFiles(f.DirectoryPath, "*.before-import-*").Length);
        if (dialogs.IssuedPhrase is not null)
            Assert.True(dialogs.IssuedPhrase.IsClosed, "Phrase buffer survived cancellation.");
    }

    private static void RecoverSelectedAppliesPlan()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add("keep");
        var conflict = f.Add("conflict");
        var archivedOnly = f.Add("archived-only");
        var file = f.Export();
        var edit = WorkflowTests.Fixture.Input(conflict, "conflict");
        edit.PasswordUtf8 = SecretBuffer.FromText("live-password");
        f.Controller.StageSave(edit);
        f.Controller.Delete(archivedOnly);
        using var owner = new Form();
        var dialogs = new Dialogs
        {
            File = file,
            Phrase = f.Phrase,
            MergePlan = rows => rows.Select(r => new MergeChoice(r.RecordId, r.Status switch
            {
                MergeRowStatus.New => MergeResolution.Import,
                MergeRowStatus.Conflict => MergeResolution.Replace,
                _ => MergeResolution.Skip,
            })).ToList(),
        };
        var result = MainForm.RecoverVault(owner, f.Controller, dialogs);
        Assert.True(result is not null, "Recovery reported cancellation.");
        Assert.Equal(1, result!.Imported);
        Assert.Equal(1, result.Replaced);
        Assert.Equal(1, result.Skipped);
        Assert.Equal(3, dialogs.SeenMergeRows!.Count);
        Assert.Equal("synthetic-password", f.Password(conflict));
        Assert.Equal("synthetic-password", f.Password(archivedOnly));
        Assert.True(dialogs.IssuedPhrase!.IsClosed, "Recovery phrase retained.");
    }

    private static void RecoverCancelledPreview()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        var file = f.Export();
        var before = f.Disk();
        using var owner = new Form();
        var dialogs = new Dialogs { File = file, Phrase = f.Phrase, MergePlan = null };
        Assert.Null(MainForm.RecoverVault(owner, f.Controller, dialogs));
        f.Unchanged(before);
        Assert.Equal(0, Directory.GetFiles(f.DirectoryPath, "*.before-import-*").Length);
        Assert.Equal(1, dialogs.SeenMergeRows!.Count);
        Assert.True(dialogs.IssuedPhrase!.IsClosed, "Phrase buffer survived cancellation.");
    }

    private static void MergePreviewPlan()
    {
        Interactive();
        var rows = new[]
        {
            new MergeRow("a", false, "Conflict", "https://c.test", "u", 2, "2026-02-01T00:00:00Z", 1, "2026-01-01T00:00:00Z", MergeRowStatus.Conflict, false),
            new MergeRow("b", false, "New entry", "https://n.test", "u", 1, "2026-02-01T00:00:00Z", null, null, MergeRowStatus.New, false),
            new MergeRow("c", false, "Same", "https://s.test", "u", 1, "2026-01-01T00:00:00Z", 1, "2026-01-01T00:00:00Z", MergeRowStatus.Identical, false),
            new MergeRow("d", false, "Blocked", "https://x.test", "u", 1, "2026-02-01T00:00:00Z", null, null, MergeRowStatus.New, true),
        };
        var candidate = new LocalVaultSnapshot
        {
            Identity = new CredentialIdentity { VaultId = new string('a', 32), UserId = "u" },
            Created = DateTimeOffset.UtcNow,
        };
        using var form = new MergePreviewForm(candidate, rows);
        Show(form);
        var list = Controls(form).OfType<ListView>().Single();
        Assert.Equal(4, list.Items.Count);
        Assert.True(list.Items[0].Checked, "Conflict must default to selected.");
        Assert.Equal("Take incoming", list.Items[0].SubItems[6].Text);
        Assert.True(list.Items[1].Checked, "New entry must default to selected.");
        Assert.False(list.Items[2].Checked, "Identical row must default to unselected.");
        Assert.False(list.Items[3].Checked, "Revoked row must default to unselected.");
        list.Items[2].Checked = true;
        Assert.False(list.Items[2].Checked, "Identical row accepted a check.");
        list.Items[3].Checked = true;
        Assert.False(list.Items[3].Checked, "Revoked row accepted a check.");
        var ok = Controls(form).OfType<Button>().Single(b => b.Text == "Recover selected");
        Assert.True(ok.Enabled, "Recover must enable with selectable rows checked.");
        list.Items[0].Selected = true;
        Application.DoEvents();
        form.RowMenu.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Keep both copies").PerformClick();
        Assert.Equal("Keep both", list.Items[0].SubItems[6].Text);
        ok.PerformClick();
        Assert.Equal(DialogResult.OK, form.DialogResult);
        var plan = form.Plan!;
        Assert.Equal(MergeResolution.KeepBoth, plan.Single(p => p.RecordId == "a").Action);
        Assert.Equal(MergeResolution.Import, plan.Single(p => p.RecordId == "b").Action);
        Assert.Equal(MergeResolution.Skip, plan.Single(p => p.RecordId == "c").Action);
        Assert.Equal(MergeResolution.Skip, plan.Single(p => p.RecordId == "d").Action);

        using var empty = new MergePreviewForm(candidate, rows);
        Show(empty);
        var list2 = Controls(empty).OfType<ListView>().Single();
        var ok2 = Controls(empty).OfType<Button>().Single(b => b.Text == "Recover selected");
        list2.Items[0].Checked = false;
        list2.Items[1].Checked = false;
        Assert.False(ok2.Enabled, "Recover must disable with nothing selected.");
        Controls(empty).OfType<Button>().Single(b => b.Text == "Cancel").PerformClick();
        Assert.Null(empty.Plan);
    }

    private static void CsvMappingAndPreview()
    {
        Interactive();
        using var mapping = new CsvMappingForm(new[] { "Title", "Login", "Pass", "Website" });
        Show(mapping);
        var boxes = Controls(mapping).OfType<ComboBox>().ToList();
        var name = boxes.Single(b => b.AccessibleName == "Name column");
        var pass = boxes.Single(b => b.AccessibleName == "Password column");
        Assert.Equal(1, name.SelectedIndex);
        Assert.Equal(3, pass.SelectedIndex);
        var next = Controls(mapping).OfType<Button>().Single(b => b.Text == "Continue");
        Assert.True(next.Enabled, "Continue must enable with Name and Password mapped.");
        name.SelectedIndex = 0;
        Assert.False(next.Enabled, "Continue must require a Name mapping.");
        name.SelectedIndex = 1;
        next.PerformClick();
        Assert.Equal(DialogResult.OK, mapping.DialogResult);
        Assert.Equal(new CsvFieldMap(0, 2, 3, 1, -1, -1), mapping.Mapping);

        var rows = CsvImport.Parse("Title,Login,Pass\nAcme,amy,s3cret\nBeta,bob,hunter2\n");
        var vault = new[] { new CredentialMetadata { RecordId = "x", Name = "Acme", Username = "amy", Url = "" } };
        var preview = CsvImport.BuildPreview(vault, rows, CsvImport.SuggestMapping(rows[0].Fields));
        using var form = new CsvPreviewForm(preview);
        Show(form);
        var list = Controls(form).OfType<ListView>().Single();
        Assert.Equal(2, list.Items.Count);
        Assert.False(list.Items[0].Checked, "Duplicate must default to unselected.");
        Assert.Equal("Duplicate", list.Items[0].SubItems[0].Text);
        Assert.True(list.Items[1].Checked, "New entry must default to selected.");
        list.Items[0].Checked = true;
        var import = Controls(form).OfType<Button>().Single(b => b.Text == "Import selected");
        Assert.True(import.Enabled, "Import must enable with entries selected.");
        import.PerformClick();
        Assert.Equal(DialogResult.OK, form.DialogResult);
        Assert.Equal(2, form.Selected!.Count);

        using var cancel = new CsvPreviewForm(preview);
        Show(cancel);
        Controls(cancel).OfType<Button>().Single(b => b.Text == "Cancel").PerformClick();
        Assert.Null(cancel.Selected);
    }

    private static void WrongPhrase()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        var before = f.Disk();
        var dialogs = new Dialogs
        {
            File = f.Export(),
            Phrase = VaultMnemonic.ToPhrase(new byte[16]),
            Confirm = true
        };
        using var owner = new Form();
        Assert.Throws<InvalidOperationException>(() => MainForm.ImportVault(owner, f.Controller, dialogs));
        Assert.Equal(0, dialogs.Confirmations);
        Assert.True(dialogs.IssuedPhrase!.IsClosed, "Rejected phrase retained.");
        f.Unchanged(before);
    }

    private static void Confirmed()
    {
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        var file = f.Export();
        f.Controller.Delete(id);
        f.Add("replace-me");
        var dialogs = new Dialogs
        {
            File = file,
            Phrase = f.Phrase,
            Confirm = true
        };
        using var owner = new Form();
        Assert.True(MainForm.ImportVault(owner, f.Controller, dialogs), "Confirmed import cancelled.");
        Assert.Equal(id, f.Controller.ListRecords().Single().RecordId);
        Assert.Equal(1, dialogs.Confirmations);
        Assert.True(dialogs.IssuedPhrase!.IsClosed, "Imported phrase retained.");
    }

    private static void PortableCancelSecret()
    {
        using var f = new WorkflowTests.Fixture();
        f.Add();
        using var code = VaultTransfer.GenerateExportCode();
        string file = Path.Combine(f.DirectoryPath, "portable.vaultee");
        f.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        var before = f.Disk();
        using var owner = new Form();
        var dialogs = new Dialogs { File = file, ExportSecret = null, Phrase = f.Phrase, Confirm = true };
        Assert.False(MainForm.ImportVault(owner, f.Controller, dialogs), "Cancelled portable import succeeded.");
        f.Unchanged(before);
        Assert.Equal(0, Directory.GetFiles(f.DirectoryPath, "*.before-import-*").Length);
    }

    private static void PortableConfirmed()
    {
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        using var code = VaultTransfer.GenerateExportCode();
        string codePhrase = VaultMnemonic.ToPhrase(code.Span);
        string file = Path.Combine(f.DirectoryPath, "portable.vaultee");
        f.Controller.ExportPortable(file, code, ExportSecretKind.GeneratedCode);
        f.Controller.Delete(id);
        f.Add("replace-me");
        var dialogs = new Dialogs { File = file, ExportSecret = codePhrase, Phrase = f.Phrase, Confirm = true };
        using var owner = new Form();
        Assert.True(MainForm.ImportVault(owner, f.Controller, dialogs), "Confirmed portable import cancelled.");
        Assert.Equal(id, f.Controller.ListRecords().Single().RecordId);
        Assert.Equal(1, dialogs.Confirmations);
        Assert.True(dialogs.IssuedExportSecret!.IsClosed, "Imported export secret retained.");
        Assert.True(dialogs.IssuedPhrase!.IsClosed, "Imported phrase retained.");
    }

    internal static void Interactive()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Requires VAULTEE_TEST_WINDOWS_INTERACTIVE=1 on a dedicated Windows desktop.");
        SessionSecurity.Unlock(() =>
        {
        });
    }

    private static IEnumerable<Control> Controls(Control parent) => parent.Controls.Cast<Control>().SelectMany(c => new[] { c }.Concat(Controls(c)));
    private static T Field<T>(object owner, string name) => (T)(owner.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(owner) ?? throw new TestFailureException("Missing test target: " + name));
    private static void Show(Form form)
    {
        form.Show();
        Application.DoEvents();
    }

    private static Rectangle InForm(Form form, Control control)
        => new(form.PointToClient(control.PointToScreen(Point.Empty)), control.Size);

    private static void InlinePasswordActions()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        var id = fixture.Add("layout-entry");
        using var lease = fixture.Controller.Lease.Acquire();
        using var record = fixture.Controller.OpenRecord(id, lease);
        using var clipboard = new ClipboardService();
        foreach (float scale in new[] { 1f, 1.5f })
        {
            using var form = new RecordDialog(RecordMode.Edit, record, clipboard, 24);
            Show(form);
            if (scale != 1f) { form.Scale(new SizeF(scale, scale)); form.PerformLayout(); Application.DoEvents(); }
            var password = Controls(form).OfType<TextBox>().Single(t => t.AccessibleName == "Password");
            var notes = Controls(form).OfType<TextBox>().Single(t => t.AccessibleName == "Notes");
            var field = InForm(form, password);
            var ok = Controls(form).OfType<Button>().Single(b => b.Text == "OK");
            var show = Controls(form).OfType<Button>().Single(b => b.Text == "Show");
            var copy = Controls(form).OfType<Button>().Single(b => b.Text == "Copy");
            Assert.False(Controls(password.Parent!).OfType<CheckBox>().Any(), "Show must be a button, not a checkbox.");
            Assert.True(Controls(form).OfType<Label>().Any(l => l.Text == "App/URL:"), "Password detail form must label URL as App/URL.");
            Assert.False(Controls(form).OfType<Label>().Any(l => l.Text == "URL:"), "Old URL label should be replaced with App/URL.");
            foreach (var button in Controls(form).OfType<Button>().Where(b => b.Text is "Show" or "Copy" or "Generate…"))
            {
                var bounds = InForm(form, button);
                Assert.True(bounds.Left >= field.Right, "Password actions must be to the right of the field.");
                Assert.True(Math.Abs((bounds.Top + bounds.Height / 2) - (field.Top + field.Height / 2)) <= 12,
                    "Password actions must share the field's line.");
                Assert.True(button.Width < ok.Width, "Inline actions must remain compact.");
                Assert.True(form.ClientRectangle.Contains(bounds), "Inline action clipped.");
            }
            var showBounds = InForm(form, show);
            var copyBounds = InForm(form, copy);
            Assert.True(showBounds.Right <= copyBounds.Left, "Show button must be to the left of Copy button.");

            // Created label must be fully visible below Notes and above bottom actions.
            var info = Controls(form).OfType<Label>().Single(l => l.Text.StartsWith("Created ", StringComparison.Ordinal));
            Assert.True(info.Visible, "Created label must be visible for existing records.");
            var notesBounds = InForm(form, notes);
            var infoBounds = InForm(form, info);
            var okBounds = InForm(form, ok);
            Assert.True(form.ClientRectangle.Contains(infoBounds), "Created label must fit inside the dialog.");
            Assert.True(infoBounds.Top >= notesBounds.Bottom, "Created label must not be hidden or overlapped by Notes.");
            Assert.True(infoBounds.Bottom <= okBounds.Top, "Created label must sit above the bottom action buttons.");

            // Show button toggles password masking cleanly.
            Assert.True(password.UseSystemPasswordChar, "Password must start masked.");
            show.PerformClick();
            Assert.False(password.UseSystemPasswordChar, "Show button must reveal password.");
            Assert.Equal("Hide", show.Text);
            show.PerformClick();
            Assert.True(password.UseSystemPasswordChar, "Hide button must re-mask password.");
            Assert.Equal("Show", show.Text);
        }

        // Show button auto-hides after the configured reveal timeout.
        using (var timed = new RecordDialog(RecordMode.View, record, clipboard, 24, false, TimeSpan.FromMilliseconds(120)))
        {
            Show(timed);
            var password = Controls(timed).OfType<TextBox>().Single(t => t.AccessibleName == "Password");
            var show = Controls(timed).OfType<Button>().Single(b => b.Text == "Show");
            show.PerformClick();
            Assert.False(password.UseSystemPasswordChar, "Show must reveal password before timeout.");
            Assert.Equal("Hide", show.Text);
            var deadline = DateTime.UtcNow.AddSeconds(2);
            while (!password.UseSystemPasswordChar && DateTime.UtcNow < deadline)
            {
                Application.DoEvents();
                Thread.Sleep(20);
            }
            Assert.True(password.UseSystemPasswordChar, "Revealed password must auto-hide after the configured timeout.");
            Assert.Equal("Show", show.Text);
        }
    }

    private static void DialogActionsFit()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        using var clipboard = new ClipboardService();
        var factories = new Func<Form>[]
        {
            () => new PinDialog(PinDialogMode.Create, "synthetic"),
            () => new VaultMasterEntryForm(),
            () => new GenerateDialog(clipboard, 24),
            () => new RecoverySheetForm(fixture.Phrase),
            () => new SettingsForm(fixture.Controller, _ => { }),
            () => new FirstRunForm(fixture.Controller),
            () => new RecordDialog(RecordMode.Add, null, clipboard, 24, true),
            () => new UnlockForm(fixture.Controller, (_, _) => { }),
            () => new PasswordAgeReportForm(fixture.Controller, _ => { }),
            () => new PasswordAgeAlertForm(2, 1, 30, () => { }, TimeSpan.FromMinutes(1)),
            () => new InstallForm(UserInstaller.DefaultPaths(), legacyDetected: true, cfaAvailable: true),
            () => new AboutForm()
        };
        foreach (var create in factories)
        {
            using var form = create();
            Show(form);
            foreach (var button in Controls(form).OfType<Button>().Where(b => b.Visible))
                Assert.True(form.ClientRectangle.Contains(InForm(form, button)), form.GetType().Name + " action clipped: " + button.Text);
            foreach (var qr in Controls(form).OfType<PictureBox>().Where(p => p.Image is not null))
            {
                if (qr.SizeMode == PictureBoxSizeMode.Zoom)
                    Assert.True(form.ClientRectangle.Contains(InForm(form, qr)), form.GetType().Name + " logo clipped.");
                else
                    Assert.True(qr.ClientSize.Width >= qr.Image!.Width && qr.ClientSize.Height >= qr.Image.Height,
                        "Recovery QR must fit without cropping.");
            }
        }
    }

    private static void Search()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Add("Zebra");
        var input = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "Alpha");
        input.Url = "https://distinct.test";
        input.Username = "unique-login";
        f.Controller.StageSave(input);
        using var main = new MainForm(f.Controller);
        Show(main);
        var list = Controls(main).OfType<ListView>().Single();
        var search = Controls(main).OfType<TextBox>().Single();
        Assert.Equal("Alpha", list.Items[0].Text);
        var preview = Environment.GetEnvironmentVariable("VAULTEE_TEST_UI_PREVIEW");
        if (!string.IsNullOrEmpty(preview))
        {
            using var bitmap = new Bitmap(main.Width, main.Height);
            main.DrawToBitmap(bitmap, new Rectangle(Point.Empty, bitmap.Size));
            bitmap.Save(preview, System.Drawing.Imaging.ImageFormat.Png);
        }
        foreach (var term in new[]
        {
            "ALPHA",
            "distinct.test",
            "unique-login"
        }

        )
        {
            search.Text = term;
            Assert.Equal(1, list.Items.Count);
            Assert.Equal("Alpha", list.Items[0].Text);
        }

        search.Text = "absent";
        Assert.Equal(0, list.Items.Count);
        search.Clear();
        Assert.Equal(2, list.Items.Count);
    }

    private static void Tray()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var main = new MainForm(f.Controller);
        try
        {
            Show(main);
            var tray = Field<NotifyIcon>(main, "tray");
            var toggle = (ToolStripMenuItem)tray.ContextMenuStrip!.Items[0];
            var exit = (ToolStripMenuItem)tray.ContextMenuStrip.Items[1];

            // When shown, tray option is Hide and hides the form to tray.
            Assert.Equal("Hide", toggle.Text);
            toggle.PerformClick();
            Application.DoEvents();
            Assert.False(main.Visible || main.ShowInTaskbar, "Tray Hide did not hide window.");
            Assert.Equal("Show", toggle.Text);

            // When hidden, tray option is Show and restores the form.
            toggle.PerformClick();
            Application.DoEvents();
            Assert.True(main.Visible && main.ShowInTaskbar, "Tray Show did not restore window.");
            Assert.Equal("Hide", toggle.Text);

            // Closing the form hides it to tray instead of stopping the application.
            main.Close();
            Application.DoEvents();
            Assert.False(main.IsDisposed, "Closing form must not dispose or stop the application.");
            Assert.False(main.Visible || main.ShowInTaskbar, "Closing form must hide it to the tray.");
            Assert.True(tray.Visible, "Tray icon must remain visible after close-to-tray.");
            Assert.Equal("Show", toggle.Text);

            // Minimize also hides to tray and Show restores it.
            toggle.PerformClick();
            Application.DoEvents();
            main.WindowState = FormWindowState.Minimized;
            Application.DoEvents();
            Assert.False(main.Visible, "Minimize did not hide to tray.");
            Assert.Equal("Show", toggle.Text);
            toggle.PerformClick();
            Application.DoEvents();
            Assert.True(main.Visible, "Tray Show did not restore minimized window.");
            Assert.Equal(FormWindowState.Normal, main.WindowState);
            Assert.Equal("Hide", toggle.Text);

            // Explicit Exit stops and disposes the window and removes the tray icon.
            exit.PerformClick();
            Application.DoEvents();
            Assert.True(main.IsDisposed, "Tray Exit did not close and dispose the application.");
            Assert.False(tray.Visible, "Disposed window left tray icon behind.");
        }
        finally
        {
            main.Dispose();
        }
    }

    private static void LockedTray()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        fixture.Add("synthetic entry");
        using var main = new MainForm(fixture.Controller);
        Show(main);
        var fileMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "File");
        var fileUnlock = fileMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Unlock");
        var fileLock = fileMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Lock");
        Assert.False(fileUnlock.Available, "File > Unlock must be hidden when the vault is unlocked.");
        Assert.True(fileLock.Available, "File > Lock must be shown when the vault is unlocked.");
        var mainLogo = Controls(main).OfType<PictureBox>().Single(p => p.Name == "VaulteeLogo");
        Assert.True(mainLogo.Image is not null, "Password listview form must display the Vaultee logo.");
        var search = Controls(main).OfType<TextBox>().Single();
        search.Text = "synthetic";
        var token = SessionSecurity.OperationToken;
        var before = fixture.Disk();
        var tray = Field<NotifyIcon>(main, "tray");
        using var settings = new SettingsForm(fixture.Controller, _ => { });
        settings.Show(main); Application.DoEvents();
        try
        {
            SessionSecurity.Lock(); Application.DoEvents();
            Assert.True(token.IsCancellationRequested, "Lock must cancel the old session.");
            Assert.False(main.Visible, "Locked listview window must disappear.");
            Assert.False(main.UnlockWindow.Visible, "Lock must hide the unlock window to the tray.");
            Assert.False(settings.Visible, "Owned settings dialog must close on lock.");
            Assert.Equal(DialogResult.Cancel, settings.DialogResult);
            Assert.False(main.ShowInTaskbar, "Locked window must leave the taskbar.");
            Assert.True(tray.Visible, "Locked application must remain accessible in the tray.");
            Assert.Equal("", search.Text);
            Assert.Equal("Vaultee — locked", tray.Text);
            var trayToggle = (ToolStripMenuItem)tray.ContextMenuStrip!.Items[0];
            Assert.Equal("Show", trayToggle.Text);
            trayToggle.PerformClick();
            Application.DoEvents();
            Assert.False(main.Visible || main.ShowInTaskbar, "Listview form must remain hidden while locked.");
            Assert.True(main.UnlockWindow.Visible && main.UnlockWindow.ShowInTaskbar, "Tray Show must show the simpler unlock form while locked.");
            Assert.Equal("Hide", trayToggle.Text);
            trayToggle.PerformClick();
            Application.DoEvents();
            Assert.False(main.UnlockWindow.Visible, "Tray Hide must hide the unlock form while locked.");
            Assert.Equal("Show", trayToggle.Text);
            trayToggle.PerformClick();
            Application.DoEvents();
            Assert.True(main.UnlockWindow.Visible && main.UnlockWindow.ShowInTaskbar, "Tray Show must re-open the unlock form.");
            Assert.Equal("Hide", trayToggle.Text);
            Assert.True(SessionSecurity.IsLocked, "Tray restore must not unlock.");
            Assert.Equal(0, Controls(main).OfType<ListView>().Single().Items.Count);
            Assert.False(Controls(main.UnlockWindow).OfType<ListView>().Any(), "Unlock form must not contain a ListView.");
            var unlockLogo = Controls(main.UnlockWindow).OfType<PictureBox>().Single(p => p.Name == "VaulteeLogo");
            Assert.True(unlockLogo.Image is not null, "Unlock form must display the Vaultee logo.");
            var notice = Controls(main.UnlockWindow).OfType<Label>().Single(l => l.Name == "LicenseNotice");
            Assert.True(notice.Text.Contains("Copyright (c) Marc Gauthier 2026", StringComparison.Ordinal), "Login form must show copyright.");
            Assert.True(notice.Text.Contains("GNU General Public License", StringComparison.Ordinal) && notice.Text.Contains("version 3", StringComparison.Ordinal), "Login form must show GPLv3 notice.");
            var repoLink = Controls(main.UnlockWindow).OfType<LinkLabel>().Single(l => l.Name == "RepositoryLink");
            Assert.Equal("github.com/marcgauthier/vaultee", repoLink.Text);
            Assert.True(main.UnlockWindow.ClientRectangle.Contains(InForm(main.UnlockWindow, repoLink)), "Repository link clipped on login form.");
            var encCombo = Controls(main.UnlockWindow).OfType<ComboBox>().Single(c => c.Name == "LoginEncCert");
            var signCombo = Controls(main.UnlockWindow).OfType<ComboBox>().Single(c => c.Name == "LoginSignCert");
            var encLabel = Controls(main.UnlockWindow).OfType<Label>().Single(l => l.Text == "Encryption certificate");
            var signLabel = Controls(main.UnlockWindow).OfType<Label>().Single(l => l.Text == "Signing certificate");
            Assert.True(InForm(main.UnlockWindow, encCombo).Top >= InForm(main.UnlockWindow, encLabel).Bottom, "Encryption dropdown must sit below its label.");
            Assert.True(InForm(main.UnlockWindow, signCombo).Top >= InForm(main.UnlockWindow, signLabel).Bottom, "Signing dropdown must sit below its label.");
            Assert.True(encCombo.Width > 300 && signCombo.Width > 300, "Stacked certificate dropdowns should span full form width.");
            Assert.True(encCombo.SelectedIndex > 0 && signCombo.SelectedIndex > 0, "Login form must pre-select saved encryption and signing certificates.");
            var unlockButton = Controls(main.UnlockWindow).OfType<Button>().Single(b => b.Text == "Unlock vault");
            Assert.True(unlockButton.Visible, "Unlock form must offer Unlock vault.");
            Assert.Throws<IOException>(() => SessionSecurity.Unlock(() => throw new IOException("Synthetic certificate failure.")));
            Assert.True(SessionSecurity.IsLocked, "Failed verification must remain locked.");
            // Exercise the actual double-click event, which shares the tray Open handler.
            typeof(NotifyIcon).GetMethod("OnDoubleClick", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                .Invoke(tray, new object[] { EventArgs.Empty });
            Application.DoEvents();
            Assert.True(main.UnlockWindow.Visible && !main.Visible && SessionSecurity.IsLocked, "Double-click must show the unlock form without unlocking.");
            fixture.Unchanged(before);
            unlockButton.PerformClick();
            Application.DoEvents();
            Assert.False(SessionSecurity.IsLocked, "Explicit Unlock should verify the selected local certificates.");
            Assert.False(main.UnlockWindow.Visible || main.UnlockWindow.ShowInTaskbar, "Unlock form must hide once unlocked.");
            Assert.True(main.Visible && main.ShowInTaskbar, "Unlocked listview form should appear.");
            Assert.False(fileUnlock.Available, "File > Unlock must be hidden again after unlocking.");
            Assert.True(fileLock.Available, "File > Lock must be shown after unlocking.");
            Assert.Equal(1, Controls(main).OfType<ListView>().Single().Items.Count);
            Assert.Equal("Vaultee", tray.Text);
            fixture.Unchanged(before);
        }
        finally { SessionSecurity.Unlock(() => { }); Application.DoEvents(); }
    }

    private static void LockedFirstShow()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        SessionSecurity.Lock();
        using (var main = new MainForm(fixture.Controller))
        {
            try
            {
                Show(main);
                Assert.False(main.Visible, "A locked initial window must hide.");
                Assert.False(main.ShowInTaskbar, "A locked initial window must leave the taskbar.");
                Assert.False(main.UnlockWindow.Visible, "Tray-only locked start must remain hidden in tray until first show.");
                main.RestoreFromTray(); Application.DoEvents();
                Assert.False(main.Visible, "Locked restore must keep the listview form hidden.");
                Assert.True(main.UnlockWindow.Visible && SessionSecurity.IsLocked, "First show must open the login form while locked.");
            }
            finally { SessionSecurity.Unlock(() => { }); Application.DoEvents(); }
        }

        // Restarting directly (showLoginOnStart: true) starts locked and immediately presents the login form.
        SessionSecurity.Lock();
        using (var main = new MainForm(fixture.Controller, showLoginOnStart: true))
        {

            try
            {
                Show(main);
                Assert.False(main.Visible, "Restarting must keep the listview form hidden until unlocked.");
                Assert.True(main.UnlockWindow.Visible && SessionSecurity.IsLocked, "Restarting must show the login form for certificate confirmation.");
                Controls(main.UnlockWindow).OfType<Button>().Single(b => b.Text == "Unlock vault").PerformClick();
                Application.DoEvents();
                Assert.False(SessionSecurity.IsLocked, "Confirming certificates on login form must unlock the vault.");
                Assert.False(main.UnlockWindow.Visible, "Login form must hide after unlock.");
                Assert.True(main.Visible && main.ShowInTaskbar, "Password listview form must appear after unlock.");
            }
            finally { SessionSecurity.Unlock(() => { }); Application.DoEvents(); }
        }
    }

    private static void StaleLock()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        using var main = new MainForm(fixture.Controller);
        Show(main);
        SessionSecurity.Lock();
        SessionSecurity.Unlock(() => { }); // notification is still queued
        Application.DoEvents();
        Assert.True(main.Visible && !SessionSecurity.IsLocked, "Stale lock notification must not hide a new session.");
    }

    private static void RecoveryAuthorization()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Add();
        f.Select(f.Enc, f.Certificate("replacement-signer"));
        using var owner = new Form();
        SessionSecurity.Lock();
        try
        {
            foreach (bool interrupt in new[] { true, false })
            {
                Assert.Throws<InvalidOperationException>(() => f.Controller.ListRecords());
                Assert.Throws<InvalidOperationException>(() => f.Controller.RecoveryPhrase());
                bool lockedAtPrompt = false;
                using var timer = new System.Windows.Forms.Timer { Interval = 50 };
                timer.Tick += (_, _) =>
                {
                    var form = Application.OpenForms.OfType<VaultMasterEntryForm>().FirstOrDefault();
                    if (form is null) return;
                    timer.Stop();
                    lockedAtPrompt = SessionSecurity.IsLocked;
                    Controls(form).OfType<TextBox>().Single().Text = f.Phrase;
                    if (interrupt) SessionSecurity.Lock();
                    else Controls(form).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
                };
                timer.Start();
                void Unlock() => SessionSecurity.Unlock(token =>
                    f.Controller.VerifyUnlock(() => VaultImportDialogs.ReadPhrase(owner, token, true)));
                if (interrupt)
                    Assert.Throws<OperationCanceledException>(Unlock);
                else
                    Unlock();
                Assert.True(lockedAtPrompt, "Vault unlocked before recovery authorization.");
                Assert.Equal(interrupt, SessionSecurity.IsLocked);
            }
        }
        finally { SessionSecurity.Unlock(() => { }); Application.DoEvents(); }
    }

    private static void MissingRecoverySelection()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        string missing = new string('A', 40);
        f.Controller.Settings.RecoveryThumbprint = missing;
        using var settings = new SettingsForm(f.Controller, _ => { });
        Show(settings);
        var recovery = Controls(settings).OfType<ComboBox>().Single(c => c.AccessibleName == "Recovery (optional)");
        Assert.Contains(recovery.Text, "unavailable");
        Controls(settings).OfType<Button>().Single(b => b.Text == "Save").PerformClick();
        Assert.Equal(missing, AppSettings.Load(Path.Combine(f.DirectoryPath, "local-settings.json")).RecoveryThumbprint);
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();

    private static void SecretTextFields()
    {
        Interactive();
        using var clipboard = new ClipboardService();
        using var record = new RecordDialog(RecordMode.Add, null, clipboard, 24);
        using var generator = new GenerateDialog(clipboard, 24);
        using var recovery = new VaultMasterEntryForm();
        var tags = Field<TextBox>(record, "_txtTags"); // Plain organizational metadata.
        foreach (var dialog in new Form[] { record, generator, recovery })
        {
            var fields = Controls(dialog).OfType<TextBox>()
                .Where(field => field.Parent is not UpDownBase && !ReferenceEquals(field, tags)).ToList();
            Assert.True(fields.Count > 0, "Secret dialog has no text field.");
            foreach (var field in fields)
            {
                Assert.True(field is SecretTextBox && !field.ShortcutsEnabled, "Unprotected secret text field.");
                field.Text = "synthetic";
                field.SelectAll();
                uint sequence = GetClipboardSequenceNumber();
                field.Copy();
                field.Cut();
                Assert.Equal(sequence, GetClipboardSequenceNumber(), "Native edit command published clipboard data.");
                Assert.Equal("synthetic", field.Text);
            }
        }
    }

    private static void Settings()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        bool? requested = null;
        using var settings = new SettingsForm(f.Controller, value => requested = value);
        Show(settings);
        var controls = Controls(settings).ToList();
        controls.OfType<NumericUpDown>().Single(n => n.Name == "PinCacheMinutes").Value = 0;
        controls.OfType<NumericUpDown>().Single(n => n.Name == "IdleLockMinutes").Value = 3;
        var ageControl = controls.OfType<NumericUpDown>().Single(n => n.Name == "PasswordMaxAgeDays");
        Assert.Equal(30m, ageControl.Value);
        ageControl.Value = 45;
        var revealControl = controls.OfType<NumericUpDown>().Single(n => n.Name == "PasswordRevealSeconds");
        Assert.Equal(15m, revealControl.Value);
        revealControl.Value = 25;
        controls.OfType<CheckBox>().Single().Checked = true;
        controls.OfType<Button>().Single(b => b.Text == "Save").PerformClick();
        Assert.Equal(DialogResult.OK, settings.DialogResult);
        Assert.Equal(true, requested);
        using var reopened = f.NewController();
        Assert.Equal(0, reopened.Settings.PinCacheMinutes);
        Assert.Equal(3, reopened.Settings.IdleLockMinutes);
        Assert.Equal(45, reopened.Settings.PasswordMaxAgeDays);
        Assert.Equal(25, reopened.Settings.PasswordRevealSeconds);
        Assert.True(reopened.Settings.LaunchAtLogin, "Startup preference not saved.");
        Assert.Equal(f.Enc.Thumbprint, reopened.Settings.EncThumbprint);
        Assert.Equal(f.Sign.Thumbprint, reopened.Settings.SignThumbprint);
    }

    private static void FirstRun()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture(false);
        using var first = new FirstRunForm(f.Controller);
        Show(first);
        var buttons = Controls(first).OfType<Button>().Select(b => b.Text).ToArray();
        Assert.True(buttons.Contains("Create vault") && buttons.Contains("Restore from backup…"), "Fresh setup lacks create/restore.");
        first.Close();
        Assert.False(f.Controller.Store.Exists, "Cancelling setup created a vault.");
    }

    private static void FirstRunCreate()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture(false);
        using var first = new FirstRunForm(f.Controller);
        Show(first);
        bool sheetShown = false;
        using var timer = new System.Windows.Forms.Timer
        {
            Interval = 50
        };
        timer.Tick += (_, _) =>
        {
            var sheet = Application.OpenForms.OfType<RecoverySheetForm>().FirstOrDefault();
            if (sheet is null)
                return;
            sheetShown = true;
            timer.Stop();
            sheet.Close();
        };
        timer.Start();
        Controls(first).OfType<Button>().Single(b => b.Text == "Create vault").PerformClick();
        Assert.True(sheetShown, "Setup omitted recovery sheet.");
        Assert.Equal(DialogResult.OK, first.DialogResult);
        Assert.True(f.Controller.Store.Exists, "Setup failed to save the vault.");
        Assert.Equal(0, f.Controller.ListRecords().Count);
    }

    private static void AddPassword()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        bool enteredRecord = false, enteredPin = false;
        using var timer = new System.Windows.Forms.Timer
        {
            Interval = 50
        };
        timer.Tick += (_, _) =>
        {
            var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
            if (pin is not null && !enteredPin)
            {
                enteredPin = true;
                TypePin(pin);
                return;
            }

            var record = Application.OpenForms.OfType<RecordDialog>().FirstOrDefault();
            if (record is null || enteredRecord)
                return;
            enteredRecord = true;
            Field<TextBox>(record, "_txtName").Text = "added-through-main-menu";
            Field<TextBox>(record, "_txtPass").Text = "y3dW!m7Q#k9Z^r2V";
            Controls(record).OfType<ComboBox>().Single(c => c.Name == "MfaStatus").SelectedIndex = (int)MfaStatus.Enabled;
            Controls(record).OfType<CheckBox>().Single(c => c.Name == "MfaMethodAuthenticatorApp").Checked = true;
            Controls(record).OfType<TextBox>().Single(c => c.Name == "MfaHintAuthenticatorApp").Text = "work phone";
            Controls(record).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        };
        timer.Start();
        var items = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
        items.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Add password").PerformClick();
        timer.Stop();
        Assert.True(enteredRecord && enteredPin, "Menu skipped record/PIN dialogs.");
        Assert.Equal("added-through-main-menu", f.Controller.ListRecords().Single().Name);
        var id = f.Controller.ListRecords().Single().RecordId;
        Assert.Equal("y3dW!m7Q#k9Z^r2V", f.Password(id));
        f.AssertMfa(id);
    }

    private static void AccountMfaWorkflow()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        string id = f.Add();
        using var clipboard = new ClipboardService();
        using var lease = f.Controller.Lease.Acquire();
        using var original = f.Controller.OpenRecord(id, lease);
        using (var add = new RecordDialog(RecordMode.Add, null, clipboard, 24))
            Assert.Equal((int)MfaStatus.Unknown, Control<ComboBox>(add, "MfaStatus").SelectedIndex);
        using (var note = new RecordDialog(RecordMode.Add, null, clipboard, 24, secureNote: true))
            Assert.False(Controls(note).Any(c => c.Name == "MfaStatus"), "Secure notes show MFA.");

        using (var edit = new RecordDialog(RecordMode.Edit, original, clipboard, 24))
        {
            Show(edit);
            Control<ComboBox>(edit, "MfaStatus").SelectedIndex = (int)MfaStatus.Enabled;
            Assert.True(Control<CheckBox>(edit, "MfaMethodSms").Visible, "Selecting Enabled does not show MFA methods.");
            Control<CheckBox>(edit, "MfaMethodSms").Checked = true;
            Control<CheckBox>(edit, "MfaMethodEmail").Checked = true;
            Control<TextBox>(edit, "MfaHintSms").Text = "ends in 1234";
            Save(edit);
        }

        using var withMfa = f.Controller.OpenRecord(id, lease);
        Assert.Equal(original.PasswordChanged, withMfa.PasswordChanged);
        Assert.True(withMfa.Modified > original.Modified, "An MFA edit did not update the modification time.");
        using (var view = new RecordDialog(RecordMode.View, withMfa, clipboard, 24))
        {
            Show(view);
            Assert.False(Control<ComboBox>(view, "MfaStatus").Enabled, "View allows changing MFA status.");
            var hint = Control<TextBox>(view, "MfaHintSms");
            Assert.True(hint.ReadOnly && hint.Visible, "View does not display the read-only MFA hint.");
            Assert.Equal("ends in 1234", hint.Text);
            Assert.True(Control<CheckBox>(view, "MfaMethodEmail").Checked, "The second MFA method is missing.");
            view.Close();
        }
        using (var cancel = new RecordDialog(RecordMode.Edit, withMfa, clipboard, 24))
        {
            Show(cancel);
            Control<ComboBox>(cancel, "MfaStatus").SelectedIndex = (int)MfaStatus.Unknown;
            Controls(cancel).OfType<Button>().Single(b => b.Text == "Cancel").PerformClick();
            Assert.True(cancel.Result is null, "Cancel retained a pending save.");
        }
        using var afterCancel = f.Controller.OpenRecord(id, lease);
        Assert.Equal(MfaStatus.Enabled, afterCancel.Mfa.Status);
        using (var clear = new RecordDialog(RecordMode.Edit, afterCancel, clipboard, 24))
        {
            Show(clear);
            Control<ComboBox>(clear, "MfaStatus").SelectedIndex = (int)MfaStatus.NotEnabled;
            Save(clear);
        }
        using var cleared = f.Controller.OpenRecord(id, lease);
        Assert.Equal(MfaStatus.NotEnabled, cleared.Mfa.Status);
        Assert.False(cleared.Mfa.Methods.Any(), "Disabled MFA retained methods or hints.");

        static T Control<T>(Form form, string name) where T : Control =>
            Controls(form).OfType<T>().Single(c => c.Name == name);

        void Save(RecordDialog form)
        {
            Controls(form).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            Assert.Equal(DialogResult.OK, form.DialogResult);
            f.Controller.StageSave(form.Result!);
        }
    }

    private static void RecordEdit()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add();
        using var lease = f.Controller.Lease.Acquire();
        using var record = f.Controller.OpenRecord(id, lease);
        using var clipboard = new ClipboardService();
        using (var view = new RecordDialog(RecordMode.View, record, clipboard, 24))
        {
            Show(view);
            Assert.True(Controls(view).OfType<TextBox>().All(t => t.ReadOnly), "View permits editing.");
            view.Close();
        }

        using var edit = new RecordDialog(RecordMode.Edit, record, clipboard, 24);
        Show(edit);
        Field<TextBox>(edit, "_txtPass").Text = "edited-through-dialog";
        Controls(edit).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.Equal(DialogResult.OK, edit.DialogResult);
        Assert.Equal("edited-through-dialog", System.Text.Encoding.UTF8.GetString(edit.Result!.PasswordUtf8.Span));
        f.Controller.StageSave(edit.Result);
        using var saved = f.Controller.OpenRecord(id, lease);
        Assert.Equal("edited-through-dialog", saved.PasswordString());
    }

    private static void PasswordHealthWarning()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        using var clipboard = new ClipboardService();

        // Weak password warns, then saves when the user accepts.
        using (var dialog = new RecordDialog(RecordMode.Add, null, clipboard, 24))
        {
            Show(dialog);
            Field<TextBox>(dialog, "_txtName").Text = "health-check";
            Field<TextBox>(dialog, "_txtPass").Text = "password";
            bool warned = false, pinned = false;
            string warningText = "";
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                var health = Application.OpenForms.OfType<PasswordHealthDialog>().FirstOrDefault();
                if (health is not null && !warned)
                {
                    warned = true;
                    warningText = string.Join("\n", Controls(health).OfType<Label>().Select(l => l.Text));
                    Controls(health).OfType<Button>().Single(b => b.Text == "Save anyway").PerformClick();
                    return;
                }
                var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
                if (pin is not null && !pinned)
                {
                    pinned = true;
                    TypePin(pin);
                }
            };
            timer.Start();
            Controls(dialog).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            timer.Stop();
            Assert.True(warned, "Weak password did not trigger the health warning.");
            Assert.Contains(warningText, "commonly used");
            Assert.Equal(DialogResult.OK, dialog.DialogResult);
            Assert.Equal("password", System.Text.Encoding.UTF8.GetString(dialog.Result!.PasswordUtf8.Span));
            dialog.Result.Clear();
        }

        // Back to editing keeps the dialog open without saving.
        using (var retry = new RecordDialog(RecordMode.Add, null, clipboard, 24))
        {
            Show(retry);
            Field<TextBox>(retry, "_txtName").Text = "health-check";
            Field<TextBox>(retry, "_txtPass").Text = "password";
            bool backedOut = false;
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                var health = Application.OpenForms.OfType<PasswordHealthDialog>().FirstOrDefault();
                if (health is null || backedOut)
                    return;
                backedOut = true;
                Controls(health).OfType<Button>().Single(b => b.Text == "Back to editing").PerformClick();
            };
            timer.Start();
            Controls(retry).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            timer.Stop();
            Assert.True(backedOut, "Weak password did not trigger the health warning.");
            Assert.Equal(DialogResult.None, retry.DialogResult);
            Assert.Null(retry.Result);
            retry.Close();
        }

        // Strong passwords save without a warning.
        using (var strong = new RecordDialog(RecordMode.Add, null, clipboard, 24))
        {
            Show(strong);
            Field<TextBox>(strong, "_txtName").Text = "health-check";
            Field<TextBox>(strong, "_txtPass").Text = "X7#kQ9!mV2@pL5$tR8&wZ4?";
            bool warned = false, pinned = false;
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                if (Application.OpenForms.OfType<PasswordHealthDialog>().Any())
                    warned = true;
                var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
                if (pin is not null && !pinned)
                {
                    pinned = true;
                    TypePin(pin);
                }
            };
            timer.Start();
            Controls(strong).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            timer.Stop();
            Assert.False(warned, "Strong password triggered the health warning.");
            Assert.Equal(DialogResult.OK, strong.DialogResult);
            strong.Result!.Clear();
        }
    }

    private static void AgeLimitRoundtrip()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        using var clipboard = new ClipboardService();

        using (var dialog = new RecordDialog(RecordMode.Add, null, clipboard, 24))
        {
            Show(dialog);
            Field<TextBox>(dialog, "_txtName").Text = "limited-entry";
            Field<TextBox>(dialog, "_txtPass").Text = "X7#kQ9!mV2@pL5$tR8&wZ4?";
            var limit = Controls(dialog).OfType<ComboBox>().Single(c => c.AccessibleName == "Change limit");
            Assert.Equal("Use policy default (30 days)", limit.Items[0]);
            Assert.Equal(0, limit.SelectedIndex);
            limit.SelectedIndex = 2;
            var custom = Controls(dialog).OfType<NumericUpDown>().Single(n => n.AccessibleName == "Custom limit (days)");
            Assert.True(custom.Visible, "Custom day count must appear when Custom is selected.");
            custom.Value = 45;
            bool pinned = false;
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
                if (pin is not null && !pinned)
                {
                    pinned = true;
                    TypePin(pin);
                }
            };
            timer.Start();
            Controls(dialog).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            timer.Stop();
            Assert.Equal(DialogResult.OK, dialog.DialogResult);
            Assert.Equal(45, dialog.Result!.PasswordMaxAgeDays);
            dialog.Result.Clear();
        }

        using (var inherit = new RecordDialog(RecordMode.Add, null, clipboard, 24))
        {
            Show(inherit);
            Field<TextBox>(inherit, "_txtName").Text = "policy-entry";
            Field<TextBox>(inherit, "_txtPass").Text = "X7#kQ9!mV2@pL5$tR8&wZ4?";
            bool pinned = false;
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
                if (pin is not null && !pinned)
                {
                    pinned = true;
                    TypePin(pin);
                }
            };
            timer.Start();
            Controls(inherit).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
            timer.Stop();
            Assert.Equal(DialogResult.OK, inherit.DialogResult);
            Assert.Null(inherit.Result!.PasswordMaxAgeDays);
            inherit.Result.Clear();
        }
    }

    private static void NoteEdit()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var id = f.Add("note", true);
        using var lease = f.Controller.Lease.Acquire();
        using var record = f.Controller.OpenRecord(id, lease);
        using var clipboard = new ClipboardService();
        using var edit = new RecordDialog(RecordMode.Edit, record, clipboard, 24);
        Show(edit);
        Field<TextBox>(edit, "_txtNotes").Text = "UI note edit";
        Controls(edit).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.True(edit.Result!.IsSecureNote, "Dialog lost note type.");
        Assert.Equal("UI note edit", System.Text.Encoding.UTF8.GetString(edit.Result.NotesUtf8.Span));
        edit.Result.Clear();
    }

    private static void RecordCancel()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var before = f.Disk();
        using var clipboard = new ClipboardService();
        using var dialog = new RecordDialog(RecordMode.Add, null, clipboard, 24);
        Show(dialog);
        Field<TextBox>(dialog, "_txtPass").Text = "cancelled-secret";
        dialog.Close();
        Assert.Null(dialog.Result);
        Assert.Equal("", Field<TextBox>(dialog, "_txtPass").Text);
        f.Unchanged(before);
    }

    private static void Phrase()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        using var dialog = new VaultMasterEntryForm();
        Show(dialog);
        Controls(dialog).OfType<TextBox>().Single().Text = f.Phrase;
        Controls(dialog).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        using var entropy = dialog.Result!;
        dialog.Result = null;
        Assert.True(f.Phrase == VaultMnemonic.ToPhrase(entropy.Span), "Phrase entry mismatch.");
        using var sheet = new RecoverySheetForm(f.Phrase);
        Show(sheet);
        Assert.True(Controls(sheet).OfType<PictureBox>().Single().Image is not null, "Recovery QR missing.");
        sheet.AbortSecret();
        Assert.Equal("", Field<Label>(sheet, "_lblWords").Text);
    }

    private static void Generator()
    {
        Interactive();
        using var clipboard = new ClipboardService();
        using var dialog = new GenerateDialog(clipboard, 24);
        Show(dialog);
        Controls(dialog).OfType<NumericUpDown>().Single().Value = 32;
        foreach (var box in Controls(dialog).OfType<CheckBox>())
            box.Checked = box.Text == "0–9";
        Controls(dialog).OfType<Button>().Single(b => b.Text == "Generate").PerformClick();
        Controls(dialog).OfType<Button>().Single(b => b.Text == "Use").PerformClick();
        Assert.Equal(DialogResult.OK, dialog.DialogResult);
        Assert.Equal(32, dialog.GeneratedPassword!.Length);
        Assert.True(dialog.GeneratedPassword.All(char.IsDigit), "Generator ignored character choices.");
    }

    private static void Pin()
    {
        Interactive();
        try
        {
            foreach (var mode in new[] { PinDialogMode.Create, PinDialogMode.Access })
            {
                using var dialog = new PinDialog(mode, "synthetic");
                Exception? failure = null;
                dialog.Shown += (_, _) =>
                {
                    try
                    {
                        var fields = Controls(dialog).OfType<SecurePinField>().ToArray();
                        Assert.Equal(mode == PinDialogMode.Create ? 2 : 1, fields.Length);
                        var submit = Controls(dialog).OfType<Button>().Single(b => b.Text == "OK");
                        if (mode == PinDialogMode.Create)
                        {
                            TypePin(fields[0], "123456");
                            TypePin(fields[1], "654321");
                            var error = Controls(dialog).OfType<Label>().Single(label => label.Name == "PinError");
                            Assert.Equal("The two PINs do not match.", error.Text);
                            Assert.True(error.Visible && !fields[1].IsComplete, "Mismatch did not clear confirmation or show the error.");
                            submit.PerformClick();
                            Assert.True(error.Visible && !fields[1].IsComplete, "Explicit submit after mismatch behaved unexpectedly.");
                            var created = fields[0];
                            Assert.True(created.IsComplete, "Keyboard entry did not produce six digits.");
                            Assert.True(created.AccessibilityObject.State.HasFlag(AccessibleStates.Protected), "Accessibility field is not marked protected.");
                            Assert.Equal("Record PIN", created.AccessibilityObject.Name);
                            Assert.True(string.IsNullOrEmpty(created.AccessibilityObject.Value), "Accessibility exposes the PIN value.");
                            created.Text = "654321";
                            _ = SendPinText(created.Handle, 0x000C, 0, "654321"); // WM_SETTEXT
                            _ = SendPinText(created.Handle, 0x00C2, 0, "654321"); // EM_REPLACESEL
                            Assert.Equal("", created.Text);
                            Assert.Equal((nint)0, SendPinMessage(created.Handle, 0x000E, 0, 0)); // WM_GETTEXTLENGTH
                            Clipboard.SetText("654321");
                            uint createdSequence = GetClipboardSequenceNumber();
                            foreach (uint command in new uint[] { 0x0300, 0x0301, 0x0302 }) // Cut, Copy, Paste
                                SendPinMessage(created.Handle, command, 0, 0);
                            Assert.Equal(createdSequence, GetClipboardSequenceNumber());
                            TypePin(fields[1], "123456");
                            Assert.Equal(DialogResult.OK, dialog.DialogResult);
                        }
                        else
                        {
                            var field = fields[0];
                            TypePin(field, "92345");
                            Assert.NotEqual(DialogResult.OK, dialog.DialogResult);
                            SendPinMessage(field.Handle, 0x0100, (nint)Keys.Home, 1);
                            SendPinMessage(field.Handle, 0x0100, (nint)Keys.Delete, 1);
                            TypePin(field, "1");
                            SendPinMessage(field.Handle, 0x0100, (nint)Keys.End, 1);
                            Assert.False(field.IsComplete, "Field reported complete with five digits.");
                            Assert.True(field.AccessibilityObject.State.HasFlag(AccessibleStates.Protected), "Accessibility field is not marked protected.");
                            Assert.Equal("Record PIN", field.AccessibilityObject.Name);
                            Assert.True(string.IsNullOrEmpty(field.AccessibilityObject.Value), "Accessibility exposes the PIN value.");
                            field.Text = "654321";
                            _ = SendPinText(field.Handle, 0x000C, 0, "654321"); // WM_SETTEXT
                            _ = SendPinText(field.Handle, 0x00C2, 0, "654321"); // EM_REPLACESEL
                            Assert.Equal("", field.Text);
                            Assert.Equal((nint)0, SendPinMessage(field.Handle, 0x000E, 0, 0)); // WM_GETTEXTLENGTH
                            Clipboard.SetText("654321");
                            uint sequence = GetClipboardSequenceNumber();
                            foreach (uint command in new uint[] { 0x0300, 0x0301, 0x0302 }) // Cut, Copy, Paste
                                SendPinMessage(field.Handle, command, 0, 0);
                            Assert.Equal(sequence, GetClipboardSequenceNumber());
                            TypePin(field, "6");
                            Assert.Equal(DialogResult.OK, dialog.DialogResult);
                            TypePin(field, "78");
                        }
                    }
                    catch (Exception ex)
                    {
                        failure = ex;
                        dialog.AbortSecret();
                    }
                };
                var result = dialog.ShowDialog();
                if (failure is not null)
                    throw new TestFailureException(failure.ToString());
                Assert.Equal(DialogResult.OK, result);
                using var value = dialog.TakeResult();
                Assert.True(value is not null && value.Span.SequenceEqual("123456"u8), "PIN submission did not preserve the typed digits.");
                Assert.True(dialog.TakeResult() is null, "PIN result was delivered twice.");
            }
        }
        finally { Clipboard.Clear(); }
    }

    private static void PinCancelledOnLock()
    {
        Interactive();
        try
        {
            using var dialog = new PinDialog(PinDialogMode.Access, "synthetic");
            var field = Controls(dialog).OfType<SecurePinField>().Single();
            dialog.Shown += (_, _) =>
            {
                TypePin(field, "12345");
                SessionSecurity.Lock();
            };
            Assert.Equal(DialogResult.Cancel, dialog.ShowDialog());
            Assert.False(field.IsComplete, "Lock retained the input.");
            Assert.True(dialog.TakeResult() is null, "Lock released a PIN result.");

            SessionSecurity.Unlock(() => { });
            using var accepted = new PinDialog(PinDialogMode.Access, "synthetic");
            accepted.Shown += (_, _) =>
            {
                TypePin(accepted);
            };
            Assert.Equal(DialogResult.OK, accepted.ShowDialog());
            SessionSecurity.Lock();
            SessionSecurity.Unlock(() => { });
            Assert.True(accepted.TakeResult() is null, "A result survived a lock and a new session.");
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static void TypePin(PinDialog dialog)
    {
        foreach (var field in Controls(dialog).OfType<SecurePinField>())
            TypePin(field, "123456");
    }

    internal static void TypePin(SecurePinField field, string syntheticDigits)
    {
        foreach (char digit in syntheticDigits)
            SendPinMessage(field.Handle, 0x0102, digit, 1); // WM_CHAR
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "SendMessageW", ExactSpelling = true)]
    private static extern nint SendPinMessage(nint window, uint message, nint wParam, nint lParam);

    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "SendMessageW",
        ExactSpelling = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern nint SendPinText(nint window, uint message, nint wParam, string text);

    private static void ListContextMenuAndUnlock()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        var id = fixture.Add("context-entry");
        var before = fixture.Disk();
        using var controller = fixture.NewController();
        using var main = new MainForm(controller);
        try
        {
            Show(main);
            var list = Controls(main).OfType<ListView>().Single();
            var contextMenu = list.ContextMenuStrip ?? throw new TestFailureException("ListView missing context menu.");
            var itemsMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
            var topItems = itemsMenu.DropDownItems.OfType<ToolStripMenuItem>().ToArray();
            var topTexts = topItems.Select(i => i.Text).ToArray();
            var ctxItems = contextMenu.Items.OfType<ToolStripMenuItem>().ToArray();
            var ctxTexts = ctxItems.Select(i => i.Text).ToArray();
            foreach (var text in topTexts)
                Assert.True(ctxTexts.Contains(text), "Context menu missing Items action: " + text);
            Assert.True(ctxTexts.Contains("Unlock"), "Context menu missing Unlock action.");

            var onOpening = typeof(ToolStripDropDown).GetMethod("OnOpening", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var unlockItem = ctxItems.Single(i => i.Text == "Unlock");
            var addPasswordItem = ctxItems.Single(i => i.Text == "Add password");
            var addNoteItem = ctxItems.Single(i => i.Text == "Add secure note");
            var viewItem = ctxItems.Single(i => i.Text == "View");
            var copySecretItem = ctxItems.Single(i => i.Text == "Copy password / note");
            string[] selectionDependent = ["View", "Edit", "Delete", "Mark signing key compromised…", "Copy username", "Copy password / note", "Change PIN…", "Move to group", "Remove from this group"];

            // No selection: top Items menu and context menu only enable Add actions.
            list.SelectedItems.Clear();
            Application.DoEvents();
            foreach (var menuItem in topItems)
            {
                bool expected = !selectionDependent.Contains(menuItem.Text);
                Assert.Equal(expected, menuItem.Enabled, "Unexpected top Items enabled state without selection: " + menuItem.Text);
            }
            contextMenu.Show(list, new Point(4, 4));
            Application.DoEvents();
            Assert.True(contextMenu.Visible, "Context menu should open on empty space while unlocked.");
            Assert.False(unlockItem.Available || unlockItem.Visible, "Unlock must be hidden when no item is selected.");
            Assert.False(viewItem.Enabled, "Item actions must be disabled when no item is selected.");
            Assert.False(copySecretItem.Enabled, "Copy secret must be disabled when no item is selected.");
            Assert.True(addPasswordItem.Enabled && addNoteItem.Enabled, "Add actions must stay enabled while unlocked.");
            contextMenu.Close();
            Application.DoEvents();

            // Select an item: top Items menu and context menu enable all item actions (and show Unlock).
            // Change PIN stays disabled until the item is unlocked.
            list.Items[0].Selected = true;
            Application.DoEvents();
            foreach (var menuItem in topItems)
            {
                if (menuItem.Text == "Change PIN…")
                    Assert.False(menuItem.Enabled, "Change PIN must stay disabled while the item is locked.");
                else if (menuItem.Text == "Remove from this group")
                    Assert.False(menuItem.Enabled, "Remove from this group must stay disabled while All Items is selected in the sidebar.");
                else
                    Assert.True(menuItem.Enabled, "Top Items action should be enabled when an item is selected: " + menuItem.Text);
            }
            contextMenu.Show(list, new Point(4, 4));
            Application.DoEvents();
            Assert.True(contextMenu.Visible, "Context menu should open when an item is selected.");
            Assert.True(unlockItem.Available && unlockItem.Visible && unlockItem.Enabled, "Unlock must be visible and enabled for a selected item.");
            Assert.True(viewItem.Enabled && copySecretItem.Enabled, "Item actions must be enabled when an item is selected.");
            contextMenu.Close();
            Application.DoEvents();

            // Clicking Unlock prompts for PIN via PinDialog, does not open RecordDialog, and caches the PIN.
            bool promptedPin = false;
            bool recordDialogOpened = false;
            using var timer = new System.Windows.Forms.Timer { Interval = 50 };
            timer.Tick += (_, _) =>
            {
                if (Application.OpenForms.OfType<RecordDialog>().Any())
                    recordDialogOpened = true;
                var pin = Application.OpenForms.OfType<PinDialog>().FirstOrDefault();
                if (pin is null || promptedPin)
                    return;
                promptedPin = true;
                TypePin(pin);
            };
            timer.Start();
            unlockItem.PerformClick();
            timer.Stop();
            Application.DoEvents();
            Assert.True(promptedPin, "Unlock should prompt for the item PIN when cache is empty.");
            Assert.False(recordDialogOpened, "Unlock must not open the View/Edit RecordDialog.");
            fixture.Unchanged(before);
            Assert.True(topItems.Single(i => i.Text == "Change PIN…").Enabled, "Change PIN must enable once the item is unlocked.");

            // Subsequent access uses the cached PIN without re-prompting.
            bool reprompted = false;
            controller.PinPrompt = _ => { reprompted = true; return null; };
            using (var lease = controller.Lease.Acquire())
            using (var opened = controller.OpenRecord(id, lease))
            {
                Assert.Equal("synthetic-password", opened.PasswordString());
            }
            Assert.False(reprompted, "Item unlocked via context menu should have cached its PIN.");

            // Locked vault cancels context menu opening and clears the cached PIN.
            SessionSecurity.Lock();
            Application.DoEvents();
            var lockedArgs = new System.ComponentModel.CancelEventArgs();
            onOpening.Invoke(contextMenu, new object[] { lockedArgs });
            Assert.True(lockedArgs.Cancel, "Context menu must not open while the vault is locked.");
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void PasswordAgeReportDialog()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

        string SaveWithAge(string name, int ageDays, bool note = false)
        {
            string id = Guid.NewGuid().ToString("N");
            var input = WorkflowTests.Fixture.Input(id, name, note);
            input.Created = now.AddDays(-ageDays);
            input.PasswordChanged = now.AddDays(-ageDays);
            input.Modified = now.AddDays(-ageDays);
            fixture.Controller.StageSave(input);
            return id;
        }

        _ = SaveWithAge("Fresh login", 5);
        _ = SaveWithAge("Due soon login", 26);
        string overdueId = SaveWithAge("Overdue login", 40);
        _ = SaveWithAge("Old note", 120, true);

        using var controller = fixture.NewController();
        bool promptedPin = false;
        controller.PinPrompt = _ => { promptedPin = true; return null; };

        using (var main = new MainForm(controller))
        {
            Show(main);
            var fileMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "File");
            Assert.True(fileMenu.DropDownItems.OfType<ToolStripMenuItem>().Any(i => i.Text == "Password age report…"),
                "File menu must offer Password age report….");
            var aboutMenu = main.MainMenuStrip.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "About");
            var aboutTexts = aboutMenu.DropDownItems.OfType<ToolStripMenuItem>().Select(i => i.Text).ToArray();
            Assert.True(aboutTexts.Contains("License…") && aboutTexts.Contains("Help"),
                "About menu must offer License… and Help.");
        }

        string? editedId = null;
        using var dialog = new PasswordAgeReportForm(controller, id => editedId = id, () => now);
        try
        {
            Show(dialog);
            Assert.False(promptedPin, "Password age report must use metadata only without requesting PINs.");
            var list = Controls(dialog).OfType<ListView>().Single();
            var changeBtn = Controls(dialog).OfType<Button>().Single(b => b.Text == "Change password…");
            Assert.Equal(2, list.Items.Count);
            Assert.Equal("Overdue login", list.Items[0].Text);
            Assert.Equal("Overdue by 10 d", list.Items[0].SubItems[5].Text);
            Assert.Equal("Due soon login", list.Items[1].Text);
            Assert.Equal("Due in 4 d", list.Items[1].SubItems[5].Text);
            Assert.False(changeBtn.Enabled, "Change password must be disabled with no selection.");

            list.Items[0].Selected = true;
            Application.DoEvents();
            Assert.True(changeBtn.Enabled, "Change password must enable when an entry is selected.");
            changeBtn.PerformClick();
            Assert.Equal(overdueId, editedId);

            // Locked session rejects refreshing the report.
            SessionSecurity.Lock();
            Application.DoEvents();
            Assert.Throws<InvalidOperationException>(() => dialog.RefreshEntries());
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void PasswordAgeTrayAlert()
    {
        Interactive();
        using var fixture = new WorkflowTests.Fixture();
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

        void SaveWithAge(string name, int ageDays)
        {
            var input = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), name);
            input.Created = now.AddDays(-ageDays);
            input.PasswordChanged = now.AddDays(-ageDays);
            input.Modified = now.AddDays(-ageDays);
            fixture.Controller.StageSave(input);
        }

        // Fresh password only: no alert should appear.
        SaveWithAge("secret-fresh-bank", 3);
        using (var mainFresh = new MainForm(fixture.Controller))
        {
            Show(mainFresh);
            Assert.Null(mainFresh.CheckPasswordAgeAlert(() => now, TimeSpan.FromSeconds(10)));
        }

        // Add one overdue and one due-soon password.
        SaveWithAge("secret-old-corp", 45);
        SaveWithAge("secret-soon-mail", 27);
        using var main = new MainForm(fixture.Controller);
        try
        {
            // Keep initial Shown from using DateTimeOffset.UtcNow by locking briefly or testing CheckPasswordAgeAlert directly.
            Show(main);
            // Reset session flag via lock + unlock so CheckPasswordAgeAlert evaluates at deterministic 'now'.
            SessionSecurity.Lock();
            Application.DoEvents();
            Assert.Null(main.CheckPasswordAgeAlert(() => now, TimeSpan.FromSeconds(10)));

            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            var alert = main.CheckPasswordAgeAlert(() => now, TimeSpan.FromSeconds(10))
                ?? throw new TestFailureException("Expected bottom-right password age alert window.");
            var deadline = DateTime.UtcNow.AddSeconds(2);
            while (alert.Top > alert.TargetTop && DateTime.UtcNow < deadline)
            {
                Application.DoEvents();
                Thread.Sleep(15);
            }

            var workArea = (Screen.PrimaryScreen ?? Screen.AllScreens[0]).WorkingArea;
            Assert.True(alert.Visible && alert.TopMost && !alert.ShowInTaskbar, "Alert must be a visible top-most tray popup without taskbar entry.");
            Assert.True(alert.Right <= workArea.Right && alert.Left >= workArea.Right - alert.Width - 32, "Alert must be anchored near the right edge of the working area.");
            Assert.True(alert.Bottom <= workArea.Bottom && alert.Top == alert.TargetTop, "Alert must slide up near the bottom of the screen by the system tray.");

            var message = Controls(alert).OfType<Label>().Single(l => l.Name == "AlertMessage").Text;
            Assert.True(message.Contains("1 password(s) past your 30-day limit", StringComparison.Ordinal) && message.Contains("1 due soon", StringComparison.Ordinal),
                "Alert message must summarize overdue and due-soon counts.");
            Assert.False(message.Contains("secret-old-corp", StringComparison.OrdinalIgnoreCase) || message.Contains("secret-soon-mail", StringComparison.OrdinalIgnoreCase),
                "Tray alert must not expose account names.");

            // Session lock must immediately close the alert.
            SessionSecurity.Lock();
            Application.DoEvents();
            Assert.True(alert.IsDisposed || !alert.Visible, "Session lock must close the password age alert.");

            // Clicking Renew now… opens the PasswordAgeReportForm.
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
            bool reportOpened = false;
            using var timer = new System.Windows.Forms.Timer { Interval = 40 };
            timer.Tick += (_, _) =>
            {
                var report = Application.OpenForms.OfType<PasswordAgeReportForm>().FirstOrDefault();
                if (report is null) return;
                reportOpened = true;
                timer.Stop();
                report.Close();
            };
            timer.Start();
            var secondAlert = main.CheckPasswordAgeAlert(() => now, TimeSpan.FromSeconds(10))
                ?? throw new TestFailureException("Expected alert on new unlocked session.");
            Controls(secondAlert).OfType<Button>().Single(b => b.Text == "Renew now…").PerformClick();
            timer.Stop();
            Application.DoEvents();
            Assert.True(reportOpened, "Clicking Renew now… on tray alert must open PasswordAgeReportForm.");

            // Auto-dismiss closes the alert cleanly.
            using var shortAlert = new PasswordAgeAlertForm(1, 0, 30, () => { }, TimeSpan.FromMilliseconds(100));
            Show(shortAlert);
            var closeDeadline = DateTime.UtcNow.AddSeconds(2);
            while (!shortAlert.IsDisposed && shortAlert.Visible && DateTime.UtcNow < closeDeadline)
            {
                Application.DoEvents();
                Thread.Sleep(20);
            }
            Assert.True(shortAlert.IsDisposed || !shortAlert.Visible, "Tray alert must auto-dismiss after its timeout.");
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void RevokedCertWarnsOnAddAndEdit()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        string id = f.Add("Corporate Mail");
        f.Controller.RevocationChecker = cert =>
            cert.Thumbprint == f.Enc.Thumbprint
                ? CertificateSelector.RevocationStatus.Revoked
                : CertificateSelector.RevocationStatus.Good;
        f.Controller.ReloadCertificates();
        Assert.True(f.Controller.ActiveRevocationCheckTask.Wait(5000), "Background revocation check timed out.");

        using var main = new MainForm(f.Controller);
        var warnings = new List<string>();
        main.RevocationWarningHandler = (_, msg, _) => warnings.Add(msg);
        Show(main);

        // User can still see and read their password list.
        var list = Field<ListView>(main, "list");
        Assert.Equal(1, list.Items.Count);
        Assert.Equal("Corporate Mail", list.Items[0].Text);
        Assert.Equal(0, warnings.Count);

        // Trying to add a password warns EVERY time without opening RecordDialog.
        var addButton = Controls(main).OfType<Button>().Single(b => b.Text == "Add password");
        addButton.PerformClick();
        addButton.PerformClick();
        Application.DoEvents();
        Assert.Equal(2, warnings.Count);
        Assert.True(warnings.All(w => w.Contains("revoked", StringComparison.OrdinalIgnoreCase)), "Warning must explain certificate revocation.");
        Assert.Equal(1, f.Controller.ListRecords().Count);

        // Selecting the item and choosing Edit warns again without opening RecordDialog.
        list.Items[0].Selected = true;
        Application.DoEvents();
        var itemsMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
        itemsMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Edit").PerformClick();
        Application.DoEvents();
        Assert.Equal(3, warnings.Count);

        // Copying username/password (read) still works with zero revocation warnings.
        itemsMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Copy username").PerformClick();
        Application.DoEvents();
        Assert.Equal("synthetic-user", Clipboard.GetText());
        Assert.Equal(3, warnings.Count);
    }


    private static void CloseToTrayOnMainAndUnlock()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Add("Entry");
        using var main = new MainForm(f.Controller);
        try
        {
            Show(main);
            var tray = Field<NotifyIcon>(main, "tray");
            var toggle = tray.ContextMenuStrip!.Items.OfType<ToolStripMenuItem>().First();
            Assert.Equal("Hide", toggle.Text);

            // Closing MainForm with X hides to tray instead of disposing.
            main.Close();
            Application.DoEvents();
            Assert.False(main.IsDisposed, "Closing MainForm must not dispose it.");
            Assert.False(main.Visible || main.ShowInTaskbar, "Closing MainForm must hide it to the tray.");
            Assert.Equal("Show", toggle.Text);

            // Lock, restore UnlockForm, then close UnlockForm with X -> hides to tray without disposing.
            SessionSecurity.Lock();
            Application.DoEvents();
            main.RestoreFromTray();
            Application.DoEvents();
            Assert.True(main.UnlockWindow.Visible, "UnlockForm should be visible when restored while locked.");
            main.UnlockWindow.Close();
            Application.DoEvents();
            Assert.False(main.UnlockWindow.IsDisposed, "Closing UnlockForm must not dispose it.");
            Assert.False(main.UnlockWindow.Visible, "Closing UnlockForm must hide it to tray.");
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void UnlockFormRefreshAndPersistence()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        f.Controller.SaveSettings();
        SessionSecurity.Lock();
        using var main = new MainForm(f.Controller, showLoginOnStart: true);
        try
        {
            Show(main);
            var encCombo = Controls(main.UnlockWindow).OfType<ComboBox>().Single(c => c.Name == "LoginEncCert");
            int initialCount = encCombo.Items.Count;

            // Add a brand-new encryption certificate after the Login window is already open.
            var newEnc = f.Certificate("refreshed-enc");
            Controls(main.UnlockWindow).OfType<Button>().Single(b => b.Text == "Refresh certificates").PerformClick();
            Application.DoEvents();
            Assert.Equal(initialCount + 1, encCombo.Items.Count);

            // Select the newly added certificate and unlock -> thumbprint must persist to local-settings.json.
            int newIndex = -1;
            for (int i = 0; i < encCombo.Items.Count; i++)
            {
                if (encCombo.Items[i]?.ToString()?.Contains(newEnc.Thumbprint, StringComparison.OrdinalIgnoreCase) == true)
                {
                    newIndex = i;
                    break;
                }
            }
            Assert.True(newIndex > 0, "Refreshed certificate must appear in Encryption dropdown.");
            encCombo.SelectedIndex = newIndex;
            Controls(main.UnlockWindow).OfType<Button>().Single(b => b.Text == "Unlock vault").PerformClick();
            Application.DoEvents();

            Assert.False(SessionSecurity.IsLocked, "Unlock with refreshed certificate must succeed.");
            var persisted = AppSettings.Load(Path.Combine(f.DirectoryPath, "local-settings.json"));
            Assert.Equal(newEnc.Thumbprint, persisted.EncThumbprint);
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
            Application.DoEvents();
        }
    }

    private static void AboutAndInstallFormsBehavior()
    {
        Interactive();
        Assert.Equal("https://github.com/marcgauthier/vaultee/blob/main/docs/MANUAL.md", AboutForm.HelpManualUrl);

        using (var about = new AboutForm())
        {
            Show(about);
            var labels = Controls(about).OfType<Label>().Select(l => l.Text).ToList();
            Assert.True(labels.Any(t => t.Contains("Marc Gauthier 2026", StringComparison.Ordinal)), "AboutForm must show copyright.");
            Assert.True(labels.Any(t => t.Contains("GNU General Public License", StringComparison.Ordinal)), "AboutForm must mention GNU General Public License.");
            var link = Controls(about).OfType<LinkLabel>().Single();
            Assert.Equal("github.com/marcgauthier/vaultee", link.Text);
        }

        var paths = UserInstaller.DefaultPaths();
        using (var install = new InstallForm(paths, legacyDetected: true, cfaAvailable: true))
        {
            Show(install);
            Assert.False(install.StartWithWindows, "StartWithWindows should default to unchecked.");
            Assert.True(install.RemoveLegacy, "RemoveLegacy should default to checked when legacy is detected.");
            Assert.False(install.ConfigureCfa, "ConfigureCfa should default to unchecked.");
            var boxes = Controls(install).OfType<CheckBox>().ToList();
            Assert.Equal(3, boxes.Count);
            boxes.Single(b => b.Name == "StartWithWindows").Checked = true;
            Assert.True(install.StartWithWindows, "Checking box must enable StartWithWindows.");
            boxes.Single(b => b.Name == "ConfigureCfa").Checked = true;
            Assert.True(install.ConfigureCfa, "Checking box must enable ConfigureCfa.");
            var okBtn = Controls(install).OfType<Button>().Single(b => b.DialogResult == DialogResult.OK);
            var cancelBtn = Controls(install).OfType<Button>().Single(b => b.DialogResult == DialogResult.Cancel);
            Assert.True(okBtn.Visible && cancelBtn.Visible, "Install and Cancel buttons must be visible.");
        }

        using (var plain = new InstallForm(paths, legacyDetected: false, cfaAvailable: false))
        {
            Show(plain);
            Assert.False(plain.RemoveLegacy, "RemoveLegacy must be false without a legacy install.");
            Assert.False(plain.ConfigureCfa, "ConfigureCfa must be false when Defender is not manageable.");
            var cfa = Controls(plain).OfType<CheckBox>().Single(b => b.Name == "ConfigureCfa");
            Assert.False(cfa.Enabled, "CFA checkbox must disable when Defender is not manageable.");
        }

        using var f = new WorkflowTests.Fixture();
        using var main = new MainForm(f.Controller);
        Show(main);
        var aboutMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "About");
        var dropItems = aboutMenu.DropDownItems.OfType<ToolStripMenuItem>().Select(i => i.Text).ToList();
        Assert.True(dropItems.Contains("License…") && dropItems.Contains("Help"), "About menu must contain License… and Help.");
    }

    private static void PinLockoutWarningInMainForm()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        string id = f.Add("Locked Entry");
        string vaultId = f.Controller.Store.Load().Identity.VaultId;
        for (int i = 0; i < 4; i++)
            f.Controller.PinLockout.RecordFailure(vaultId, id);
        Assert.Throws<VaultPinLockoutException>(() => f.Controller.PinLockout.RecordFailure(vaultId, id));

        using var main = new MainForm(f.Controller);
        var lockoutWarnings = new List<string>();
        main.PinLockoutWarningHandler = (_, msg, _) => lockoutWarnings.Add(msg);
        Show(main);

        var list = Field<ListView>(main, "list");
        list.Items[0].Selected = true;
        Application.DoEvents();
        var itemsMenu = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
        itemsMenu.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "View").PerformClick();
        Application.DoEvents();

        Assert.Equal(1, lockoutWarnings.Count);
        Assert.True(lockoutWarnings[0].Contains("temporarily locked", StringComparison.OrdinalIgnoreCase),
            "MainForm must display the PIN lockout warning message.");
        Assert.False(Application.OpenForms.OfType<RecordDialog>().Any(), "Locked-out record must not open RecordDialog.");
    }

    private static void RecordDialogTags()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var saved = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "tagged");
        saved.Tags = new List<string> { "Work" };
        f.Controller.StageSave(saved);
        var id = saved.RecordId;
        using var lease = f.Controller.Lease.Acquire();
        using var record = f.Controller.OpenRecord(id, lease);
        using var clipboard = new ClipboardService();
        using var edit = new RecordDialog(RecordMode.Edit, record, clipboard, 24);
        Show(edit);
        Assert.Equal("Work", Field<TextBox>(edit, "_txtTags").Text);
        Field<TextBox>(edit, "_txtTags").Text = "Lab, Production";
        Controls(edit).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        Assert.Equal(DialogResult.OK, edit.DialogResult);
        Assert.True(edit.Result!.Tags!.SequenceEqual(new[] { "Lab", "Production" }), "Dialog did not parse tags.");
        f.Controller.StageSave(edit.Result);
        Assert.True(f.Controller.ListRecords().Single(r => r.RecordId == id).Tags.SequenceEqual(new[] { "Lab", "Production" }), "Saved tags differ.");
        using var opened = f.Controller.OpenRecord(id, lease);
        using var view = new RecordDialog(RecordMode.View, opened, clipboard, 24);
        Show(view);
        Assert.Equal("Lab, Production", Field<TextBox>(view, "_txtTags").Text);
        Assert.True(Field<TextBox>(view, "_txtTags").ReadOnly, "View permits tag editing.");
        view.Close();
    }

    private static TreeNode GroupNode(TreeView groups, string tag) =>
        groups.Nodes.Cast<TreeNode>().Single(n => n.Text.StartsWith(tag + " (", StringComparison.Ordinal));

    private static void SidebarGroups()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var alpha = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "Alpha");
        alpha.Tags = new List<string> { "Work" };
        f.Controller.StageSave(alpha);
        var beta = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "Beta");
        beta.Tags = new List<string> { "Lab" };
        f.Controller.StageSave(beta);
        var gammaId = f.Add("Gamma");
        using var main = new MainForm(f.Controller);
        Show(main);
        var list = Controls(main).OfType<ListView>().Single();
        var search = Controls(main).OfType<TextBox>().Single();
        var groups = Field<TreeView>(main, "groups");
        Assert.Equal(4, groups.Nodes.Count);
        Assert.Equal("All Items (3)", groups.Nodes[0].Text);
        Assert.Equal("Ungrouped (1)", groups.Nodes[1].Text);
        Assert.Equal("Lab (1)", groups.Nodes[2].Text);
        Assert.Equal("Work (1)", groups.Nodes[3].Text);

        // Selecting a group filters; search composes within it and
        // matches tags ("Beta" carries "Lab" only as a tag).
        groups.SelectedNode = groups.Nodes[2];
        Application.DoEvents();
        Assert.Equal(1, list.Items.Count);
        Assert.Equal("Beta", list.Items[0].Text);
        search.Text = "alpha";
        Assert.Equal(0, list.Items.Count);
        search.Text = "lab";
        Assert.Equal(1, list.Items.Count);
        search.Clear();
        groups.SelectedNode = groups.Nodes[1];
        Application.DoEvents();
        Assert.Equal(1, list.Items.Count);
        Assert.Equal("Gamma", list.Items[0].Text);
        groups.SelectedNode = groups.Nodes[0];
        Application.DoEvents();
        Assert.Equal(3, list.Items.Count);

        // Bulk move via the Items menu replaces the tag set.
        list.Items[1].Selected = true;
        list.Items[2].Selected = true;
        var items = main.MainMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Items");
        var move = items.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Move to group");
        move.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Work").PerformClick();
        Application.DoEvents();
        Assert.Equal("Work (3)", GroupNode(groups, "Work").Text);
        Assert.False(groups.Nodes.Cast<TreeNode>().Any(n => n.Text.StartsWith("Lab (", StringComparison.Ordinal)), "Empty group lingered.");
        Assert.Equal("Ungrouped (0)", groups.Nodes[1].Text);

        // Removing from the selected group keeps other entries put.
        groups.SelectedNode = GroupNode(groups, "Work");
        Application.DoEvents();
        Assert.Equal(3, list.Items.Count);
        list.SelectedItems.Clear();
        list.Items[0].Selected = true;
        var remove = items.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Remove from this group");
        Assert.True(remove.Enabled, "Remove from this group must enable with a group node and selection.");
        remove.PerformClick();
        Application.DoEvents();
        Assert.Equal("Work (2)", GroupNode(groups, "Work").Text);
        Assert.Equal("Ungrouped (1)", groups.Nodes[1].Text);
        Assert.Equal(2, list.Items.Count);
        Assert.Equal(0, f.Controller.ListRecords().Single(r => r.RecordId == alpha.RecordId).Tags.Count);
        Assert.Equal("Work", f.Controller.ListRecords().Single(r => r.RecordId == beta.RecordId).Tags.Single());
        Assert.Equal("Work", f.Controller.ListRecords().Single(r => r.RecordId == gammaId).Tags.Single());
    }

    private static void SidebarGroupRenameDelete()
    {
        Interactive();
        using var f = new WorkflowTests.Fixture();
        var saved = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), "entry");
        saved.Tags = new List<string> { "Work" };
        f.Controller.StageSave(saved);
        using var main = new MainForm(f.Controller);
        Show(main);
        var groups = Field<TreeView>(main, "groups");

        using var timer = new System.Windows.Forms.Timer { Interval = 50 };
        timer.Tick += (_, _) =>
        {
            var dialog = Application.OpenForms.OfType<GroupNameDialog>().FirstOrDefault();
            if (dialog is null)
                return;
            Field<TextBox>(dialog, "_txtName").Text = "Production";
            Controls(dialog).OfType<Button>().Single(b => b.Text == "OK").PerformClick();
        };
        timer.Start();
        groups.SelectedNode = GroupNode(groups, "Work");
        groups.ContextMenuStrip!.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Rename…").PerformClick();
        timer.Stop();
        Application.DoEvents();
        Assert.Equal("Production (1)", GroupNode(groups, "Production").Text);
        Assert.False(groups.Nodes.Cast<TreeNode>().Any(n => n.Text.StartsWith("Work (", StringComparison.Ordinal)), "Old group lingered.");
        Assert.Equal("Production", f.Controller.ListRecords().Single().Tags.Single());

        main.ConfirmHandler = (_, _, _) => DialogResult.No;
        groups.SelectedNode = GroupNode(groups, "Production");
        groups.ContextMenuStrip.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Delete…").PerformClick();
        Application.DoEvents();
        Assert.Equal("Production (1)", GroupNode(groups, "Production").Text);
        main.ConfirmHandler = (_, _, _) => DialogResult.Yes;
        groups.ContextMenuStrip.Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Delete…").PerformClick();
        Application.DoEvents();
        Assert.False(groups.Nodes.Cast<TreeNode>().Any(n => n.Text.StartsWith("Production (", StringComparison.Ordinal)), "Deleted group lingered.");
        Assert.Equal("Ungrouped (1)", groups.Nodes[1].Text);
        Assert.Equal(1, f.Controller.ListRecords().Count);
        Assert.Equal("synthetic-password", f.Password(saved.RecordId));
    }
}
