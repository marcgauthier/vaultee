using Vaultee.Core.Crypto;
using Vaultee.Core.Models;
using Vaultee.Core.Storage;
using Vaultee.Services;

namespace Vaultee.Forms;
public sealed class MainForm : Form
{
    private readonly AppController controller;
    private readonly ClipboardService clipboard = new();
    private readonly UnlockForm unlockForm;
    private readonly ToolStripMenuItem trayToggle;
    private readonly Action updateItemMenuState;
    private readonly System.Windows.Forms.Timer ageCheckTimer = new() { Interval = 6 * 60 * 60 * 1000 };
    private readonly System.Windows.Forms.Timer pkiReminderTimer = new() { Interval = 60 * 60 * 1000 };
    private PasswordAgeAlertForm? ageAlert;
    private bool ageAlertShownInSession;
    private bool allowExit;
    private readonly FlowLayoutPanel quickActions = new() { AutoSize = true, Anchor = AnchorStyles.Right, WrapContents = false, Margin = new Padding(0, 10, 0, 0) };
    private readonly ImageList rowImages = new() { ImageSize = new Size(18, 34), ColorDepth = ColorDepth.Depth32Bit };
    private readonly ListView list = new()
    {
        Dock = DockStyle.Fill,
        View = View.Details,
        FullRowSelect = true,
        MultiSelect = true,
        ShowItemToolTips = true
    };
    private readonly TreeView groups = new()
    {
        Dock = DockStyle.Fill,
        HideSelection = false,
        ShowLines = false,
    };
    private readonly ToolStripMenuItem menuMoveGroup = new("Move to group");
    private readonly ToolStripMenuItem menuRemoveFromGroup = new("Remove from this group");
    private readonly ToolStripMenuItem ctxMoveGroup = new("Move to group");
    private readonly ToolStripMenuItem ctxRemoveFromGroup = new("Remove from this group");
    private enum GroupScope { All, Ungrouped, Tag }
    private sealed record GroupKey(GroupScope Scope, string Tag);
    private GroupKey groupScope = new(GroupScope.All, "");
    private bool refreshingGroups;
    private readonly TextBox search = new()
    {
        Dock = DockStyle.Top,
        PlaceholderText = "Search by name, website, username or group"
    };
    private readonly Label status = new()
    {
        Dock = DockStyle.Bottom,
        AutoSize = true
    };
    private readonly Icon trayIcon;
    private readonly NotifyIcon tray = new()
    {
        Text = "Vaultee",
        Visible = true
    };
    public MainForm(AppController controller, bool showLoginOnStart = false)
    {
        FormAppearance.Initialize(this);
        trayIcon = FormAppearance.CreateAppIcon();
        tray.Icon = trayIcon;
        this.controller = controller;
        unlockForm = new UnlockForm(controller, (enc, sign) => Run(() => UnlockVaultWithCertificates(enc, sign), unlockForm));
        if (SessionSecurity.IsLocked)
        {
            ShowInTaskbar = false;
            Opacity = 0;
        }
        search.AccessibleName = "Search vault";
        SessionSecurity.Locked += OnLocked;
        SessionSecurity.Unlocked += OnUnlocked;
        tray.DoubleClick += (_, _) => RestoreFromTray();
        var trayMenu = new ContextMenuStrip();
        trayToggle = (ToolStripMenuItem)trayMenu.Items.Add("Hide", null, (_, _) =>
        {
            if (IsAnyFormVisible) HideToTray();
            else RestoreFromTray();
        });
        trayMenu.Items.Add("Exit", null, (_, _) => ExitApplication());
        trayMenu.Opening += (_, _) => UpdateTrayToggle();
        FormAppearance.StyleMenu(trayMenu);
        tray.ContextMenuStrip = trayMenu;
        VisibleChanged += (_, _) => UpdateTrayToggle();
        unlockForm.VisibleChanged += (_, _) => UpdateTrayToggle();
        Resize += (_, _) =>
        {
            if (WindowState != FormWindowState.Minimized)
                return;
            if (controller.Policy.LockOnMinimizeEnabled)
                SessionSecurity.Lock();
            else
                HideToTray();
        };
        FormClosing += (_, e) =>
        {
            if (!allowExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                HideToTray();
            }
        };
        Text = "Vaultee";
        ClientSize = new Size(832, 650);
        MinimumSize = new Size(720, 560);
        Padding = new Padding(16, 0, 16, 12);
        using (var warning = new Bitmap(rowImages.ImageSize.Width, rowImages.ImageSize.Height))
        {
            using (var graphics = Graphics.FromImage(warning))
                graphics.DrawIcon(SystemIcons.Warning, new Rectangle(0, 8, 18, 18));
            rowImages.Images.Add("CompromisedSigner", warning);
            _ = rowImages.Handle; // Copy the image before disposing the source bitmap.
        }
        list.SmallImageList = rowImages;
        list.BorderStyle = BorderStyle.None;
        list.HideSelection = false;
        FormAppearance.StyleList(list);
        groups.AccessibleName = "Groups";
        FormAppearance.StyleTree(groups);
        groups.AfterSelect += (_, e) =>
        {
            if (refreshingGroups || e.Node?.Tag is not GroupKey scope)
                return;
            groupScope = scope;
            Run(RefreshRecords);
        };
        controller.PinPrompt = name =>
        {
            using var dlg = new PinDialog(PinDialogMode.Access, name);
            return dlg.ShowDialog(this) == DialogResult.OK ? dlg.TakeResult() : null;
        };
        var menu = new MenuStrip();
        var file = new ToolStripMenuItem("File");
        menu.Items.Add(file);
        ToolStripMenuItem Action(ToolStripItemCollection parent, string title, Action action) =>
            (ToolStripMenuItem)parent.Add(title, null, (_, _) => Run(action));

        var menuExport = Action(file.DropDownItems, "Export encrypted vault…", () =>
        {
            using var dlg = new SaveFileDialog
            {
                Filter = "Encrypted vault|*.vaultee",
                DefaultExt = "vaultee",
                FileName = BuildExportFileName(DateTime.Now)
            };
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                status.Text = controller.Export(dlg.FileName, ReadExportReauthPin)
                    ? "Encrypted export saved."
                    : "Encrypted export saved. Backup status could not be recorded.";
            }
        });
        var menuExportPortable = Action(file.DropDownItems, "Export portable vault (TPM)…", ExportPortableVault);
        var backupStatus = (ToolStripMenuItem)file.DropDownItems.Add("Backup status…", null, (_, _) => Run(ShowBackupStatus));
        var menuImport = Action(file.DropDownItems, "Import encrypted vault…", () =>
        {
            if (ImportVault(this, controller))
            {
                clipboard.ClearOwned();
                RefreshRecords();
            }
        });
        var menuRecover = Action(file.DropDownItems, "Recover selected entries…", () =>
        {
            if (!controller.Store.Exists)
            {
                status.Text = "Create a vault before recovering entries.";
                return;
            }
            var result = RecoverVault(this, controller);
            if (result is null)
            {
                status.Text = "Recovery cancelled.";
                return;
            }
            clipboard.ClearOwned();
            RefreshRecords();
            status.Text = $"Recovery complete · {result.Imported} imported · {result.Replaced} replaced · {result.KeptBoth} kept both · {result.Skipped} skipped.";
        });
        var menuImportCsv = Action(file.DropDownItems, "Import from CSV…", ImportCsvFile);
        Action(file.DropDownItems, "Recovery sheet…", () =>
        {
            using var sheet = new RecoverySheetForm(controller.RecoveryPhrase(), controller.Policy.PrintingAllowed);
            sheet.ShowDialog(this);
        });
        Action(file.DropDownItems, "Password age report…", ShowPasswordAgeReport);
        Action(file.DropDownItems, "Password reuse check…", ShowPasswordReuseCheck);
        Action(file.DropDownItems, "Save deployment security report…", () =>
        {
            using var dialog = new SaveFileDialog { Filter = "Security report|*.json", DefaultExt = "json", FileName = "Vaultee-security-report.json" };
            if (dialog.ShowDialog(this) != DialogResult.OK) return;
            var full = ResolveDeploymentReportPath(dialog.FileName, controller.AppDirectory);
            DeploymentReport.Save(full, DeploymentReport.Collect(new[]
            {
                ("Encryption", controller.EncCert), ("Signing", controller.SignCert), ("Recovery", controller.RecoveryCert)
            }));
            status.Text = "Deployment security report saved.";
        });
        Action(file.DropDownItems, "Settings…", () =>
        {
            controller.RefreshPolicy();
            using var settings = new SettingsForm(controller);
            settings.ShowDialog(this);
            controller.BrowserService.Refresh(this);
        });
        if (!controller.RequiresHardwareEnrollment)
        {
            Action(file.DropDownItems, "Enroll selected signing certificate…", () =>
            {
                if (Confirm("Enroll the signing certificate selected in Settings? Its public key will become the authority for future saves and exports.", "Rotate signer", MessageBoxButtons.OKCancel) == DialogResult.OK)
                    controller.EnrollSelectedSigner(() => VaultImportDialogs.ReadPhrase(this, null, true));
            });
        }
        Action(file.DropDownItems, "Renew record encryption…", () =>
        {
            if (Confirm("Re-encrypt every record to the certificates selected in Settings? All old keys and record PINs are required.", "Renew encryption", MessageBoxButtons.OKCancel) == DialogResult.OK)
            {
                controller.ResealAll(false);
                RefreshRecords();
            }
        });
        Action(file.DropDownItems, "Rotate recovery phrase…", () =>
        {
            if (Confirm(
                "Create a new recovery phrase and re-encrypt every record?\n\n" +
                "Every password and secure note must be unlocked with its record PIN so it can be re-encrypted under the new recovery phrase using its own PIN. " +
                "Vaultee uses each record's cached PIN when available and prompts separately for each remaining record.\n\n" +
                "Keep the new recovery phrase safely. Older exports still need the old phrase.",
                "Rotate recovery", MessageBoxButtons.OKCancel) != DialogResult.OK)
                return;
            var phrase = controller.ResealAll(true);
            RefreshRecords();
            status.Text = $"Recovery phrase rotated · {controller.ListRecords().Count} record(s) re-encrypted.";
            using var sheet = new RecoverySheetForm(phrase, controller.Policy.PrintingAllowed);
            sheet.ShowDialog(this);
        });
        var fileUnlock = (ToolStripMenuItem)file.DropDownItems.Add("Unlock", null, (_, _) => Run(UnlockVault));
        var fileLock = (ToolStripMenuItem)file.DropDownItems.Add("Lock", null, (_, _) => Run(SessionSecurity.Lock));
        void UpdateFileLockMenu()
        {
            bool locked = SessionSecurity.IsLocked;
            fileUnlock.Available = locked;
            fileLock.Available = !locked;
            backupStatus.Enabled = !locked;
            menuExport.Enabled = controller.Policy.EncryptedExportAllowed;
            menuExportPortable.Enabled = controller.Policy.PortableExportAllowed;
            menuImport.Enabled = controller.Policy.VaultImportAllowed;
            menuRecover.Enabled = controller.Policy.VaultImportAllowed || controller.Policy.PortableImportAllowed;
            menuImportCsv.Enabled = controller.Policy.VaultImportAllowed;
        }
        file.DropDownOpening += (_, _) => UpdateFileLockMenu();
        UpdateFileLockMenu();
        Action(file.DropDownItems, "Exit", ExitApplication);
        Action(file.DropDownItems, "Generate password…", () =>
        {
            using var generator = new GenerateDialog(clipboard, controller.Settings.DefaultPasswordLength);
            generator.ShowDialog(this);
        });
        var items = new ToolStripMenuItem("Items");
        menu.Items.Add(items);
        void AddPasswordAction() => Edit(RecordMode.Add, false);
        void AddNoteAction() => Edit(RecordMode.Add, true);
        void UnlockItemAction()
        {
            using var operation = SessionSecurity.BeginOperation();
            using var lease = controller.Lease.Acquire();
            using (var record = controller.OpenRecord(Selected(), lease))
            {
            }
            int cacheMinutes = controller.Settings.EffectivePinCacheMinutes();
            status.Text = cacheMinutes > 0
                ? $"Item unlocked · PIN cached for up to {cacheMinutes} min."
                : "Item unlocked · PIN caching is disabled in Settings.";
            updateItemMenuState();
        }
        void ViewAction() => Edit(RecordMode.View, false);
        void EditAction() => Edit(RecordMode.Edit, false);
        void DeleteAction()
        {
            var ids = SelectedIds();
            if (ids.Count == 0)
                throw new InvalidOperationException("Select an item.");
            string prompt = ids.Count == 1 ? "Delete the selected item?" : $"Delete the {ids.Count} selected items?";
            if (Confirm(prompt, "Delete", MessageBoxButtons.YesNo) == DialogResult.Yes)
            {
                controller.DeleteRecords(ids);
                clipboard.ClearOwned();
                RefreshRecords();
            }
        }
        void RevokeSignerAction()
        {
            var id = Selected();
            if (Confirm("Block this signing key for all future writes? Existing exact verified copies remain readable. Transfer updated revocations to other computers manually.", "Revoke signer", MessageBoxButtons.OKCancel) == DialogResult.OK)
            {
                controller.RevokeSigner(id);
                RefreshRecords();
            }
        }
        void CopyUsernameAction()
        {
            var item = controller.ListRecords().Single(r => r.RecordId == Selected());
            clipboard.Copy(item.Username);
        }
        void CopySecretAction()
        {
            using var lease = controller.Lease.Acquire();
            using var record = controller.OpenRecord(Selected(), lease);
            clipboard.Copy(record.IsSecureNote ? record.NotesString() : record.PasswordString());
        }
        void ChangePinAction()
        {
            var id = Selected();
            using var operation = SessionSecurity.BeginOperation();
            using var lease = controller.Lease.Acquire();
            using var record = controller.OpenRecord(id, lease);
            using var pinDialog = new PinDialog(PinDialogMode.Create, record.Name);
            if (pinDialog.ShowDialog(this) != DialogResult.OK)
                return;
            using var newPin = pinDialog.TakeResult();
            if (newPin is null)
                return;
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
                record.Mfa.CopyTo(input.Mfa);
                input.PinUtf8 = newPin;
                controller.StageSave(input);
            }
            finally
            {
                input.Clear();
            }
            RefreshRecords();
            status.Text = "Record PIN changed.";
        }

        var menuAddPassword = (ToolStripMenuItem)items.DropDownItems.Add("Add password", null, (_, _) => Run(AddPasswordAction));
        var menuAddNote = (ToolStripMenuItem)items.DropDownItems.Add("Add secure note", null, (_, _) => Run(AddNoteAction));
        var menuView = (ToolStripMenuItem)items.DropDownItems.Add("View", null, (_, _) => Run(ViewAction));
        var menuEdit = (ToolStripMenuItem)items.DropDownItems.Add("Edit", null, (_, _) => Run(EditAction));
        var menuDelete = (ToolStripMenuItem)items.DropDownItems.Add("Delete", null, (_, _) => Run(DeleteAction));
        var menuRevoke = (ToolStripMenuItem)items.DropDownItems.Add("Mark signing key compromised…", null, (_, _) => Run(RevokeSignerAction));
        var menuCopyUser = (ToolStripMenuItem)items.DropDownItems.Add("Copy username", null, (_, _) => Run(CopyUsernameAction));
        var menuCopySecret = (ToolStripMenuItem)items.DropDownItems.Add("Copy password / note", null, (_, _) => Run(CopySecretAction));
        var menuChangePin = (ToolStripMenuItem)items.DropDownItems.Add("Change PIN…", null, (_, _) => Run(ChangePinAction));
        items.DropDownItems.Add(new ToolStripSeparator());
        items.DropDownItems.Add(menuMoveGroup);
        items.DropDownItems.Add(menuRemoveFromGroup);
        menuRemoveFromGroup.Click += (_, _) => Run(RemoveSelectedFromGroup);
        ToolStripMenuItem[] topAddItems = [menuAddPassword, menuAddNote];
        ToolStripMenuItem[] topSelectionOnlyItems = [menuView, menuEdit, menuRevoke, menuCopyUser, menuCopySecret];
        updateItemMenuState = () =>
        {
            UpdateFileLockMenu();
            bool unlocked = !SessionSecurity.IsLocked;
            bool hasSelection = unlocked && list.SelectedItems.Count == 1;
            bool hasAnySelection = unlocked && list.SelectedItems.Count != 0;
            foreach (var addItem in topAddItems)
                addItem.Enabled = unlocked;
            foreach (var menuItem in topSelectionOnlyItems)
                menuItem.Enabled = hasSelection;
            menuDelete.Enabled = hasAnySelection;
            menuMoveGroup.Enabled = hasAnySelection;
            menuRemoveFromGroup.Enabled = hasAnySelection && groupScope.Scope == GroupScope.Tag;
            menuChangePin.Enabled = hasSelection && controller.IsRecordUnlocked(Selected());
        };
        items.DropDownOpening += (_, _) => updateItemMenuState();
        updateItemMenuState();

        var about = new ToolStripMenuItem("About");
        menu.Items.Add(about);
        Action(about.DropDownItems, "License…", () =>
        {
            using var dlg = new AboutForm();
            dlg.ShowDialog(this);
        });
        Action(about.DropDownItems, "Help", () => AboutForm.OpenUrl(this, AboutForm.HelpManualUrl));

        var listMenu = new ContextMenuStrip();
        Action(listMenu.Items, "Add password", AddPasswordAction);
        Action(listMenu.Items, "Add secure note", AddNoteAction);
        var listMenuSeparator = new ToolStripSeparator();
        listMenu.Items.Add(listMenuSeparator);
        var ctxUnlock = (ToolStripMenuItem)listMenu.Items.Add("Unlock", null, (_, _) => Run(UnlockItemAction));
        var ctxView = (ToolStripMenuItem)listMenu.Items.Add("View", null, (_, _) => Run(ViewAction));
        var ctxEdit = (ToolStripMenuItem)listMenu.Items.Add("Edit", null, (_, _) => Run(EditAction));
        var ctxDelete = (ToolStripMenuItem)listMenu.Items.Add("Delete", null, (_, _) => Run(DeleteAction));
        var ctxRevoke = (ToolStripMenuItem)listMenu.Items.Add("Mark signing key compromised…", null, (_, _) => Run(RevokeSignerAction));
        var ctxCopyUser = (ToolStripMenuItem)listMenu.Items.Add("Copy username", null, (_, _) => Run(CopyUsernameAction));
        var ctxCopySecret = (ToolStripMenuItem)listMenu.Items.Add("Copy password / note", null, (_, _) => Run(CopySecretAction));
        var ctxChangePin = (ToolStripMenuItem)listMenu.Items.Add("Change PIN…", null, (_, _) => Run(ChangePinAction));
        listMenu.Items.Add(new ToolStripSeparator());
        listMenu.Items.Add(ctxMoveGroup);
        listMenu.Items.Add(ctxRemoveFromGroup);
        ctxRemoveFromGroup.Click += (_, _) => Run(RemoveSelectedFromGroup);
        ToolStripMenuItem[] selectionOnlyItems = [ctxView, ctxEdit, ctxRevoke, ctxCopyUser, ctxCopySecret];
        FormAppearance.StyleMenu(listMenu);
        listMenu.Opening += (_, e) =>
        {
            if (SessionSecurity.IsLocked)
            {
                e.Cancel = true;
                return;
            }
            e.Cancel = false;
            bool hasSelection = list.SelectedItems.Count == 1;
            bool hasAnySelection = list.SelectedItems.Count != 0;
            ctxUnlock.Available = hasSelection;
            ctxUnlock.Enabled = hasSelection;
            foreach (var menuItem in selectionOnlyItems)
                menuItem.Enabled = hasSelection;
            ctxDelete.Enabled = hasAnySelection;
            ctxMoveGroup.Enabled = hasAnySelection;
            ctxRemoveFromGroup.Enabled = hasAnySelection && groupScope.Scope == GroupScope.Tag;
            ctxChangePin.Enabled = hasSelection && controller.IsRecordUnlocked(Selected());
        };
        list.MouseDown += (_, e) =>
        {
            if (e.Button != MouseButtons.Right) return;
            var hit = list.HitTest(e.Location);
            if (hit.Item is null)
                list.SelectedItems.Clear();
            else if (!hit.Item.Selected)
            {
                list.SelectedItems.Clear();
                hit.Item.Selected = true;
            }
        };
        list.ContextMenuStrip = listMenu;
        var groupMenu = new ContextMenuStrip();
        var grpNew = (ToolStripMenuItem)groupMenu.Items.Add("New group…", null, (_, _) => Run(NewGroupAction));
        var grpRename = (ToolStripMenuItem)groupMenu.Items.Add("Rename…", null, (_, _) => Run(RenameGroupAction));
        var grpDelete = (ToolStripMenuItem)groupMenu.Items.Add("Delete…", null, (_, _) => Run(DeleteGroupAction));
        FormAppearance.StyleMenu(groupMenu);
        groupMenu.Opening += (_, e) =>
        {
            if (SessionSecurity.IsLocked)
            {
                e.Cancel = true;
                return;
            }
            e.Cancel = false;
            bool isTag = groupScope.Scope == GroupScope.Tag;
            grpNew.Enabled = list.SelectedItems.Count != 0;
            grpRename.Enabled = isTag;
            grpDelete.Enabled = isTag;
        };
        groups.MouseDown += (_, e) =>
        {
            if (e.Button != MouseButtons.Right) return;
            var hit = groups.HitTest(e.Location);
            if (hit.Node is not null)
                groups.SelectedNode = hit.Node;
        };
        groups.ContextMenuStrip = groupMenu;
        list.Columns.Add("Name", 220);
        list.Columns.Add("URL", 220);
        list.Columns.Add("Username", 160);
        list.Resize += (_, _) =>
        {
            list.Columns[2].Width = Math.Max(160, list.ClientSize.Width - list.Columns[0].Width - list.Columns[1].Width);
        };
        list.SelectedIndexChanged += (_, _) =>
        {
            clipboard.ClearOwned();
            updateItemMenuState();
        };
        search.TextChanged += (_, _) => Run(RefreshRecords);
        list.DoubleClick += (_, _) => Run(() =>
        {
            if (list.SelectedItems.Count == 1)
                Edit(RecordMode.View, false);
        });
        // Minimum sizes and the distance are applied on first show:
        // the constructor-time default width cannot satisfy them.
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
        };
        split.Panel1.Controls.Add(groups);
        split.Panel2.Controls.Add(list);
        Controls.Add(split);
        var searchArea = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 2,
            AutoSize = true, Padding = new Padding(8, 12, 8, 14) };
        searchArea.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        searchArea.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var logo = FormAppearance.CreateLogoBox(this, new Size(180, 60));
        logo.Margin = new Padding(0, 0, 12, 8);
        searchArea.Controls.Add(logo, 0, 0);
        var addPassword = new Button { Text = "Add password", Name = "PrimaryAction" };
        addPassword.Click += (_, _) => Run(() => Edit(RecordMode.Add, false));
        var addNote = new Button { Text = "Add secure note" };
        addNote.Click += (_, _) => Run(() => Edit(RecordMode.Add, true));
        quickActions.Controls.Add(addPassword);
        quickActions.Controls.Add(addNote);
        searchArea.Controls.Add(quickActions, 1, 0);
        search.MinimumSize = new Size(0, 32);
        search.PlaceholderText = "Search by name, website, username or group";
        searchArea.Controls.Add(search, 0, 1);
        searchArea.SetColumnSpan(search, 2);
        Controls.Add(searchArea);
        status.Padding = new Padding(8, 12, 8, 0);
        Controls.Add(status);
        Controls.Add(menu);
        MainMenuStrip = menu;
        ageCheckTimer.Tick += (_, _) =>
        {
            if (SessionSecurity.IsLocked) return;
            ageAlertShownInSession = false;
            Run(() => CheckPasswordAgeAlert());
        };
        pkiReminderTimer.Tick += (_, _) => CheckPkiCertificateReminders();
        Shown += (_, _) =>
        {
            split.Panel1MinSize = 120;
            split.Panel2MinSize = 300;
            split.SplitterDistance = Math.Max(split.Panel1MinSize,
                Math.Min(190, split.Width - split.Panel2MinSize - split.SplitterWidth));
            CheckPkiCertificateReminders();
            pkiReminderTimer.Start();
            if (SessionSecurity.IsLocked)
            {
                OnLocked(this, EventArgs.Empty);
                Opacity = 1;
                if (showLoginOnStart)
                    RestoreFromTray();
            }
            else
            {
                Opacity = 1;
                Run(RefreshRecords);
                Run(() => CheckPasswordAgeAlert());
                ageCheckTimer.Start();
            }
            controller.BrowserService.Refresh(this);
        };
    }

    internal UnlockForm UnlockWindow => unlockForm;
    private bool IsAnyFormVisible => (Visible && WindowState != FormWindowState.Minimized) || unlockForm.Visible;

    private void UpdateTrayToggle()
    {
        if (!IsDisposed && !Disposing)
            trayToggle.Text = IsAnyFormVisible ? "Hide" : "Show";
    }

    internal void HideToTray()
    {
        if (IsDisposed || Disposing) return;
        list.ContextMenuStrip?.Close();
        groups.ContextMenuStrip?.Close();
        unlockForm.HideToTray();
        Hide();
        ShowInTaskbar = false;
        UpdateTrayToggle();
    }

    private void ExitApplication()
    {
        allowExit = true;
        Close();
    }

    private void ShowPasswordAgeReport()
    {
        SessionSecurity.RequireUnlocked();
        PasswordAgeReportForm? report = null;
        report = new PasswordAgeReportForm(controller, id => Run(() => EditRecord(RecordMode.Edit, id, report), report));
        using (report)
            report.ShowDialog(this);
    }

    private void ImportCsvFile()
    {
        SessionSecurity.RequireUnlocked();
        using var picker = new OpenFileDialog { Filter = "CSV files|*.csv", CheckFileExists = true };
        if (picker.ShowDialog(this) != DialogResult.OK)
            return;
        string text;
        try
        {
            if (new FileInfo(picker.FileName).Length > CsvImport.MaxCsvBytes)
                throw new InvalidDataException($"CSV files larger than {CsvImport.MaxCsvBytes} characters are not supported.");
            text = File.ReadAllText(picker.FileName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        IReadOnlyList<CsvRow> rows;
        try
        {
            rows = CsvImport.Parse(text);
        }
        catch (ArgumentException ex)
        {
            MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        if (rows.Count < 2)
        {
            status.Text = "No entries found in the CSV file.";
            return;
        }
        using var mapping = new CsvMappingForm(rows[0].Fields);
        if (mapping.ShowDialog(this) != DialogResult.OK || mapping.Mapping is null)
            return;
        var preview = CsvImport.BuildPreview(controller.ListRecords(), rows, mapping.Mapping);
        using var form = new CsvPreviewForm(preview);
        if (form.ShowDialog(this) != DialogResult.OK || form.Selected is null)
            return;
        var selected = form.Selected;
        if (Confirm($"All {selected.Count} imported entries will share the PIN you set next. Sharing one PIN across entries is weaker than individual PINs; you can set individual PINs afterwards with Change PIN….\n\nContinue with a shared batch PIN?", "Import from CSV", MessageBoxButtons.OKCancel) != DialogResult.OK)
            return;
        using var pinDialog = new PinDialog(PinDialogMode.Create, $"CSV import ({selected.Count} entries)");
        if (pinDialog.ShowDialog(this) != DialogResult.OK || pinDialog.TakeResult() is not { } pin)
            return;
        using (pin)
        {
            int imported = controller.ImportCsv(selected, pin, (done, total) =>
                status.Text = $"Importing from CSV… {done}/{total}.");
            clipboard.ClearOwned();
            RefreshRecords();
            status.Text = $"CSV import complete · {imported} imported · {preview.Skipped.Count} skipped.";
        }
    }

    private void ShowPasswordReuseCheck()
    {
        SessionSecurity.RequireUnlocked();
        PasswordReuseResult result;
        try
        {
            result = controller.CheckPasswordReuse((done, total) =>
                status.Text = $"Checking password reuse… {done}/{total}.");
        }
        catch (OperationCanceledException)
        {
            status.Text = "Reuse check cancelled.";
            return;
        }
        PasswordReuseReportForm? report = null;
        report = new PasswordReuseReportForm(result, id => Run(() => EditRecord(RecordMode.Edit, id, report), report));
        using (report)
            report.ShowDialog(this);
    }

    private void CloseAgeAlert()
    {
        var current = ageAlert;
        ageAlert = null;
        if (current is not null && !current.IsDisposed)
        {
            current.Close();
            current.Dispose();
        }
    }

    internal PasswordAgeAlertForm? CheckPasswordAgeAlert(Func<DateTimeOffset>? clock = null, TimeSpan? autoDismiss = null)
    {
        if (IsDisposed || Disposing || SessionSecurity.IsLocked || ageAlertShownInSession)
            return null;
        int limit = controller.Settings.EffectivePasswordMaxAgeDays();
        var entries = PasswordAgeReport.Evaluate(controller.ListRecords(), limit, clock?.Invoke());
        if (entries.Count == 0)
            return null;
        int overdue = entries.Count(e => e.Status == PasswordAgeStatus.Overdue);
        int dueSoon = entries.Count - overdue;
        ageAlertShownInSession = true;
        CloseAgeAlert();
        var popup = new PasswordAgeAlertForm(overdue, dueSoon, limit, () =>
        {
            if (IsDisposed || Disposing || SessionSecurity.IsLocked) return;
            RestoreFromTray();
            Run(ShowPasswordAgeReport);
        }, autoDismiss);
        popup.FormClosed += (_, _) =>
        {
            if (ReferenceEquals(ageAlert, popup))
                ageAlert = null;
            popup.Dispose();
        };
        ageAlert = popup;
        popup.Show();
        return popup;
    }

    private void OnLocked(object? sender, EventArgs e)
    {
        // A queued notification from an older session must not hide a newly unlocked one.
        if (IsDisposed || Disposing || !SessionSecurity.IsLocked) return;
        try
        {
            ageCheckTimer.Stop();
            ageAlertShownInSession = false;
            CloseAgeAlert();
            ApplyLockedPresentation();
            foreach (var dialog in OwnedForms.ToArray())
            {
                if (dialog.IsDisposed) continue;
                if (dialog is SecretForm secret) secret.AbortSecret();
                else { dialog.DialogResult = DialogResult.Cancel; dialog.Close(); }
            }
        }
        finally
        {
            HideToTray();
        }
    }

    private void OnUnlocked(object? sender, EventArgs e)
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired)
        {
            try { BeginInvoke(new Action(() => controller.BrowserService.Refresh(this))); } catch { }
            return;
        }
        controller.BrowserService.Refresh(this);
    }

    private void ApplyLockedPresentation()
    {
        list.ContextMenuStrip?.Close();
        groups.ContextMenuStrip?.Close();
        list.Items.Clear();
        search.Clear();
        ResetGroups();
        updateItemMenuState();
        tray.Text = "Vaultee — locked";
        status.Text = "Locked · choose Unlock vault to continue";
    }

    private void ApplyUnlockedPresentation()
    {
        tray.Text = "Vaultee";
    }

    internal void RestoreFromTray()
    {
        if (IsDisposed || Disposing) return;
        CheckPkiCertificateReminders();
        if (SessionSecurity.IsLocked)
        {
            ApplyLockedPresentation();
            Hide();
            ShowInTaskbar = false;
            unlockForm.ShowPrompt();
            UpdateTrayToggle();
            return;
        }
        unlockForm.HideToTray();
        ApplyUnlockedPresentation();
        Opacity = 1;
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        UpdateTrayToggle();
    }

    private void CheckPkiCertificateReminders()
    {
        if (IsDisposed || Disposing)
            return;
        try
        {
            controller.CheckPkiCertificateReminders(DateTimeOffset.UtcNow,
                PkiReminderPresenter ?? ShowPkiCertificateReminder);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            // A background reminder should not interrupt login or vault use.
        }
    }

    private void ShowPkiCertificateReminder(IReadOnlyList<PkiCertificateNotice> notices)
    {
        string dates = string.Join(Environment.NewLine, notices.Select(notice =>
        {
            string unit = notice.DaysRemaining == 1 ? "day" : "days";
            return $"{notice.Role} expires {notice.ExpiresUtc.ToLocalTime():d} ({notice.DaysRemaining} {unit}).";
        }));
        tray.ShowBalloonTip(12000, "VAULTEE PKI certificate expiry",
            dates + Environment.NewLine + "Create and verify an encrypted export while you can still unlock your vault.",
            ToolTipIcon.Warning);
    }

    private void UnlockVaultWithCertificates(string? encThumbprint, string? signThumbprint)
    {
        if (controller.RequiresHardwareEnrollment)
        {
            UnlockVault();
            return;
        }
        if (string.IsNullOrWhiteSpace(encThumbprint) || string.IsNullOrWhiteSpace(signThumbprint))
        {
            MessageBox.Show(unlockForm, "Select encryption and signing certificates.", "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        string? prevEnc = controller.Settings.EncThumbprint;
        string? prevSign = controller.Settings.SignThumbprint;
        try
        {
            controller.Settings.EncThumbprint = encThumbprint;
            controller.Settings.SignThumbprint = signThumbprint;
            UnlockVault();
            if (encThumbprint != prevEnc || signThumbprint != prevSign)
                controller.SaveSettings();
        }
        catch
        {
            controller.Settings.EncThumbprint = prevEnc;
            controller.Settings.SignThumbprint = prevSign;
            controller.ReloadCertificates();
            throw;
        }
    }

    private void UnlockVault()
    {
        controller.RefreshPolicy();
        SessionSecurity.Unlock(attempt =>
        {
            controller.ReloadCertificates();
            if (controller.ReadHardwareBinding()?.Mode == VaultHardwareBinding.Tpm)
            {
                TpmVaultKey.RequireAvailable();
                using var pinDialog = new PinDialog(PinDialogMode.Access, "your TPM vault", vaultPin: true, unlockAttempt: attempt);
                using var pin = pinDialog.ShowDialog(unlockForm) == DialogResult.OK ? pinDialog.TakeResult() : null;
                controller.VerifyTpmUnlock(pin ?? throw new OperationCanceledException(), attempt);
            }
            else
                controller.VerifyUnlock(() => VaultImportDialogs.ReadPhrase(unlockForm, attempt, true), attempt);
        });
        unlockForm.HideToTray();
        ApplyUnlockedPresentation();
        RefreshRecords();
        Opacity = 1;
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        UpdateTrayToggle();
        ageAlertShownInSession = false;
        CheckPkiCertificateReminders();
        Run(() => CheckPasswordAgeAlert());
        ageCheckTimer.Start();
    }


    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<IWin32Window, string, string>? RevocationWarningHandler { get; set; }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<IReadOnlyList<PkiCertificateNotice>>? PkiReminderPresenter { get; set; }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<IWin32Window, string, string>? PkiExpiryWarningHandler { get; set; }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Action<IWin32Window, string, string>? PinLockoutWarningHandler { get; set; }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Func<string, string, MessageBoxButtons, DialogResult>? ConfirmHandler { get; set; }

    private DialogResult Confirm(string text, string caption, MessageBoxButtons buttons) =>
        ConfirmHandler is null
            ? MessageBox.Show(this, text, caption, buttons, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2)
            : ConfirmHandler(text, caption, buttons);

    internal static string BuildExportFileName(DateTime timestamp) =>
        "Vaultee-" + timestamp.ToString("yyyyMMdd-HHmmss") + ".vaultee";

    internal static string BuildPortableExportFileName(DateTime timestamp) =>
        "Vaultee-portable-" + timestamp.ToString("yyyyMMdd-HHmmss") + ".vaultee";

    // TPM PIN reader for export re-authentication. Only invoked when the
    // RequireReauthOnExport policy is set on a TPM vault; card vaults
    // re-prove with private-key operations instead.
    private SecretBuffer? ReadExportReauthPin()
    {
        using var pinDialog = new PinDialog(PinDialogMode.Access, "export", vaultPin: true);
        return pinDialog.ShowDialog(this) == DialogResult.OK ? pinDialog.TakeResult() : null;
    }

    private void ExportPortableVault()
    {
        if (controller.RequiresHardwareEnrollment && controller.ReadHardwareBinding()?.Mode != VaultHardwareBinding.Tpm)
        {
            MessageBox.Show(this, "Portable export is available for TPM-backed vaults. Card vaults move with their card or recovery card.",
                "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        using var choice = new PortableExportChoiceForm();
        if (choice.ShowDialog(this) != DialogResult.OK || choice.Choice is not { } kind)
            return;
        using var dlg = new SaveFileDialog
        {
            Filter = "Encrypted vault|*.vaultee",
            DefaultExt = "vaultee",
            FileName = BuildPortableExportFileName(DateTime.Now)
        };
        if (dlg.ShowDialog(this) != DialogResult.OK)
            return;
        if (kind == ExportSecretKind.GeneratedCode)
        {
            using var code = VaultTransfer.GenerateExportCode();
            string phrase = VaultMnemonic.ToPhrase(code.Span);
            bool recorded = controller.ExportPortable(dlg.FileName, code, kind, ReadExportReauthPin);
            status.Text = recorded
                ? "Portable export saved. Write down the code, then delete the file after importing."
                : "Portable export saved. Backup status could not be recorded.";
            using var sheet = new RecoverySheetForm(phrase, "Portable export code", "Your export code",
                "Write it down before closing.",
                "This code plus the portable file opens your vault on any computer, together with the recovery phrase and each record PIN. " +
                "Store the code separately from the file, and delete the file after importing.",
                "Vaultee portable export code", "Vaultee export code", controller.Policy.PrintingAllowed);
            sheet.ShowDialog(this);
        }
        else
        {
            using var prompt = new ExportPasswordForm(requireConfirmation: true, minLength: controller.Policy.ExportPassphraseFloor);
            if (prompt.ShowDialog(this) != DialogResult.OK || prompt.Result is not { } secret)
                return;
            bool recorded;
            using (secret)
            {
                prompt.Result = null;
                recorded = controller.ExportPortable(dlg.FileName, secret, kind, ReadExportReauthPin);
            }
            status.Text = recorded
                ? "Portable export saved. Keep the password separate from the file; delete the file after importing."
                : "Portable export saved. Backup status could not be recorded.";
        }
    }

    private void ShowBackupStatus()
    {
        using var dialog = new BackupStatusForm(controller.GetBackupStatus());
        dialog.VerifyRequested += (_, _) => Run(() =>
        {
            if (VerifyBackup(dialog, controller) is not { } result)
                return;
            dialog.ShowStatus(controller.GetBackupStatus());
            dialog.ShowVerification(result);
        }, dialog);
        dialog.ShowDialog(this);
    }

    internal static BackupVerification? VerifyBackup(Form owner, AppController controller, IVaultImportDialogs? dialogs = null)
    {
        using var operation = SessionSecurity.BeginOperation(out var session);
        using var read = ReadImportCandidate(owner, controller, dialogs ?? new VaultImportDialogs());
        return read is null ? null
            : controller.VerifyBackup(read.Snapshot, read.Master, read.Portable, read.ShaHex, session);
    }

    internal static string ResolveDeploymentReportPath(string fileName, string appDirectory)
    {
        var full = Path.GetFullPath(fileName);
        var app = Path.GetFullPath(appDirectory) + Path.DirectorySeparatorChar;
        if (full.StartsWith(app, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetExtension(full).Equals(".json", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Choose a report destination outside the vault directory.");
        return full;
    }

    private string Selected() => list.SelectedItems.Count == 1 ? (string)list.SelectedItems[0].Tag! : throw new InvalidOperationException("Select an item.");
    private List<string> SelectedIds() => list.SelectedItems.Cast<ListViewItem>().Select(i => (string)i.Tag!).ToList();
    private void Run(Action action, IWin32Window? owner = null)
    {
        try
        {
            action();
        }
        catch (OperationCanceledException)
        {
        }
        catch (VaultPinLockoutException ex)
        {
            if (PinLockoutWarningHandler is not null)
                PinLockoutWarningHandler(owner ?? this, ex.Message, "Vaultee");
            else
                MessageBox.Show(owner ?? this, ex.Message, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (RecoveryCertificateUnavailableException ex)
        {
            MessageBox.Show(owner ?? this, ex.Message, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (PkiCertificateExpiredException ex)
        {
            const string caption = "Vaultee — PKI certificate expired";
            if (PkiExpiryWarningHandler is not null)
                PkiExpiryWarningHandler(owner ?? this, ex.Message, caption);
            else
                MessageBox.Show(owner ?? this, ex.Message, caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (SmartCardMonitoringException ex)
        {
            MessageBox.Show(owner ?? this, ex.Message, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (TpmUnavailableException ex)
        {
            MessageBox.Show(owner ?? this, ex.Message, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (RevocationCheckPendingException ex)
        {
            MessageBox.Show(owner ?? this, ex.Message, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (PinRetryStateMissingException ex)
        {
            MessageBox.Show(owner ?? this, ex.Message, "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (VaultCertificateRevokedException ex)
        {
            if (RevocationWarningHandler is not null)
                RevocationWarningHandler(owner ?? this, ex.Message, "Vaultee — Revoked certificate");
            else
                MessageBox.Show(owner ?? this, ex.Message, "Vaultee — Revoked certificate", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Exception)
        {
            MessageBox.Show(owner ?? this, "The operation could not complete safely. Check the selected item, card, PIN, recovery phrase and file permissions.", "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void RefreshRecords()
    {
        var selectedIds = SelectedIds().ToHashSet(StringComparer.Ordinal);
        list.Items.Clear();
        try { SessionSecurity.RequireUnlocked(); }
        catch (InvalidOperationException) { ResetGroups(); status.Text = "Locked · choose Unlock vault to continue"; return; }
        var entries = controller.ListRecordEntries();
        RefreshGroups(entries);
        foreach (var (item, hasCompromisedSigner) in entries)
        {
            if (!InSelectedGroup(item))
                continue;
            if (!string.Join(" ", item.Name, item.Url, item.Username).Contains(search.Text, StringComparison.OrdinalIgnoreCase) &&
                !item.Tags.Any(tag => tag.Contains(search.Text, StringComparison.OrdinalIgnoreCase)))
                continue;
            var row = new ListViewItem(new[] { item.Name, item.Url, item.Username })
            {
                Tag = item.RecordId
            };
            if (hasCompromisedSigner)
            {
                row.ImageKey = "CompromisedSigner";
                row.ToolTipText = "Signing key marked compromised.";
            }
            row.BackColor = FormAppearance.RowBackground(list.Items.Count);
            list.Items.Add(row);
            if (selectedIds.Contains(item.RecordId))
                row.Selected = true;
        }

        RebuildMoveMenus(entries);
        status.Text = "Saved locally · " + controller.Store.FilePath;
        updateItemMenuState();
    }

    private void RefreshGroups(IReadOnlyList<(CredentialMetadata Metadata, bool HasCompromisedSigner)> entries)
    {
        refreshingGroups = true;
        try
        {
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var (item, _) in entries)
                foreach (string tag in item.Tags)
                    counts[tag] = counts.TryGetValue(tag, out int count) ? count + 1 : 1;
            int ungrouped = entries.Count(e => e.Metadata.Tags.Count == 0);
            groups.BeginUpdate();
            groups.Nodes.Clear();
            var all = new TreeNode($"All Items ({entries.Count})") { Tag = new GroupKey(GroupScope.All, "") };
            groups.Nodes.Add(all);
            groups.Nodes.Add(new TreeNode($"Ungrouped ({ungrouped})") { Tag = new GroupKey(GroupScope.Ungrouped, "") });
            foreach (string tag in counts.Keys.OrderBy(t => t, StringComparer.OrdinalIgnoreCase))
                groups.Nodes.Add(new TreeNode($"{tag} ({counts[tag]})") { Tag = new GroupKey(GroupScope.Tag, tag) });
            groups.EndUpdate();
            var match = groups.Nodes.Cast<TreeNode>().FirstOrDefault(n => SameScope(n.Tag, groupScope));
            groups.SelectedNode = match ?? all;
            groupScope = match?.Tag as GroupKey ?? new GroupKey(GroupScope.All, "");
        }
        finally
        {
            refreshingGroups = false;
        }
    }

    private void ResetGroups()
    {
        refreshingGroups = true;
        try
        {
            groups.Nodes.Clear();
            groupScope = new GroupKey(GroupScope.All, "");
        }
        finally
        {
            refreshingGroups = false;
        }
    }

    private bool InSelectedGroup(CredentialMetadata item) => groupScope.Scope switch
    {
        GroupScope.All => true,
        GroupScope.Ungrouped => item.Tags.Count == 0,
        _ => item.Tags.Contains(groupScope.Tag, StringComparer.OrdinalIgnoreCase),
    };

    private static bool SameScope(object? nodeTag, GroupKey scope) =>
        nodeTag is GroupKey node && node.Scope == scope.Scope &&
        (node.Scope != GroupScope.Tag || node.Tag.Equals(scope.Tag, StringComparison.OrdinalIgnoreCase));

    private void RebuildMoveMenus(IReadOnlyList<(CredentialMetadata Metadata, bool HasCompromisedSigner)> entries)
    {
        var tags = entries.SelectMany(e => e.Metadata.Tags)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t, StringComparer.OrdinalIgnoreCase)
            .ToList();
        foreach (var parent in new[] { menuMoveGroup, ctxMoveGroup })
        {
            parent.DropDownItems.Clear();
            foreach (string tag in tags)
            {
                string target = tag;
                parent.DropDownItems.Add(target, null, (_, _) => Run(() => MoveSelectedToGroup(target)));
            }
            if (tags.Count != 0)
                parent.DropDownItems.Add(new ToolStripSeparator());
            parent.DropDownItems.Add("New group…", null, (_, _) => Run(NewGroupAction));
            FormAppearance.StyleMenu(parent.DropDown);
        }
    }

    private void MoveSelectedToGroup(string tag)
    {
        var ids = SelectedIds();
        if (ids.Count == 0)
            throw new InvalidOperationException("Select an item.");
        controller.SetRecordTags(ids, [tag]);
        RefreshRecords();
        status.Text = ids.Count == 1 ? $"Moved to {tag}." : $"Moved {ids.Count} items to {tag}.";
    }

    private void RemoveSelectedFromGroup()
    {
        if (groupScope.Scope != GroupScope.Tag)
            throw new InvalidOperationException("Select a group first.");
        var ids = SelectedIds();
        if (ids.Count == 0)
            throw new InvalidOperationException("Select an item.");
        controller.RemoveRecordTag(ids, groupScope.Tag);
        RefreshRecords();
    }

    private void NewGroupAction()
    {
        var ids = SelectedIds();
        if (ids.Count == 0)
        {
            MessageBox.Show(this, "Select one or more entries first.", "Vaultee", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        using var dialog = new GroupNameDialog("New group", "Group name:", "");
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.GroupName is not { } name)
            return;
        controller.SetRecordTags(ids, [name]);
        groupScope = new GroupKey(GroupScope.Tag, name);
        RefreshRecords();
        status.Text = ids.Count == 1 ? $"Moved to {name}." : $"Moved {ids.Count} items to {name}.";
    }

    private void RenameGroupAction()
    {
        if (groupScope.Scope != GroupScope.Tag)
            throw new InvalidOperationException("Select a group first.");
        string old = groupScope.Tag;
        using var dialog = new GroupNameDialog("Rename group", "Group name:", old);
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.GroupName is not { } name)
            return;
        controller.RenameTag(old, name);
        groupScope = new GroupKey(GroupScope.Tag, name);
        RefreshRecords();
        status.Text = $"Renamed group to {name}.";
    }

    private void DeleteGroupAction()
    {
        if (groupScope.Scope != GroupScope.Tag)
            throw new InvalidOperationException("Select a group first.");
        string tag = groupScope.Tag;
        int count = controller.ListRecords().Count(r => r.Tags.Contains(tag, StringComparer.OrdinalIgnoreCase));
        if (Confirm($"Remove the group {tag} from {count} item(s)? The items themselves are kept.", "Delete group", MessageBoxButtons.YesNo) != DialogResult.Yes)
            return;
        controller.DeleteTag(tag);
        groupScope = new GroupKey(GroupScope.All, "");
        RefreshRecords();
    }

    private void Edit(RecordMode mode, bool note)
    {
        if (mode == RecordMode.Add)
            EditCore(mode, null, note, this);
        else
            EditRecord(mode, Selected(), this);
    }

    private void EditRecord(RecordMode mode, string recordId, IWin32Window? owner = null) => EditCore(mode, recordId, false, owner);

    private void EditCore(RecordMode mode, string? recordId, bool note, IWin32Window? owner)
    {
        using var operation = SessionSecurity.BeginOperation();
        if (mode != RecordMode.View)
            controller.EnsureSelectedCertificatesNotRevokedForWrite();
        using var lease = controller.Lease.Acquire();
        bool hasCompromisedSigner = false;
        using var record = mode == RecordMode.Add ? null : controller.OpenRecord(recordId!, lease, out hasCompromisedSigner);
        using var dialog = new RecordDialog(mode, record, clipboard, controller.Settings.DefaultPasswordLength, note,
            controller.Settings.EffectivePasswordRevealSeconds(), hasCompromisedSigner,
            controller.Settings.EffectivePasswordMaxAgeDays());
        if (dialog.ShowDialog(owner ?? this) == DialogResult.OK && dialog.Result is not null)
        {
            controller.StageSave(dialog.Result);
            RefreshRecords();
        }
    }

    internal static bool ImportVault(Form owner, AppController controller, IVaultImportDialogs? dialogs = null)
    {
        dialogs ??= new VaultImportDialogs();
        using var lease = controller.RequiresHardwareEnrollment ? null : controller.Lease.Acquire();
        return ImportVaultCore(owner, controller, dialogs,
            (candidate, master) => controller.Import(candidate, master, () => VaultImportDialogs.ReadPhrase(owner, null, true)),
            (archive, master) => controller.ImportPortable(archive, master, () => VaultImportDialogs.ReadPhrase(owner, null, true), lease));
    }

    internal static bool ImportVaultFresh(Form owner, AppController controller, VaultHardwareBinding hardware, IVaultImportDialogs? dialogs = null)
    {
        dialogs ??= new VaultImportDialogs();
        return ImportVaultCore(owner, controller, dialogs,
            (candidate, master) => controller.ImportFresh(candidate, master, hardware),
            (archive, master) => controller.ImportFreshPortable(archive, master, hardware));
    }

    // A decrypted, phrase-verified import source ready for full
    // replacement, selective recovery, or backup verification.
    // Owns the master and portable-archive buffers.
    private sealed record ImportCandidate(LocalVaultSnapshot Snapshot, SecretBuffer Master, PortableArchive? Portable, string ShaHex) : IDisposable
    {
        public void Dispose()
        {
            Master.Dispose();
            Portable?.Dispose();
        }
    }

    // Shared pre-steps for vault import, selective recovery, and
    // backup verification: file pick, archive peek, PQ ceremony,
    // signer pick, archive decrypt/verify, and recovery-phrase
    // check. Returns null when the user cancels at any prompt;
    // trust failures throw.
    private static ImportCandidate? ReadImportCandidate(Form owner, AppController controller, IVaultImportDialogs dialogs)
    {
        string? file = dialogs.SelectFile(owner);
        if (file is null)
            return null;
        var data = LocalVaultStore.ReadBounded(file);
        using var header = new MemoryStream(data, writable: false);
        ExportPeek peek = VaultTransfer.PeekExport(header);
        string? expectedPq = null;
        if (peek.Version is 3 or 4)
        {
            PqSignatures.RequireSupported();
            header.Position = 0;
            string fingerprint = VaultTransfer.PeekPqFingerprint(header);
            if (!dialogs.ConfirmPqFingerprint(owner, fingerprint))
                return null;
            expectedPq = fingerprint;
        }
        string shaHex = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));
        if (peek is { Version: 2 or 4, SecretKind: { } portableKind })
        {
            using var portableSigner = dialogs.SelectSigner(owner, controller.SignCert);
            if (portableSigner is null)
                return null;
            using var secret = dialogs.ReadExportSecret(owner, portableKind);
            if (secret is null)
                return null;
            var archive = peek.Version == 4
                ? controller.ReadPortableImportV4(data, portableSigner, secret, expectedPq!)
                : controller.ReadPortableImport(data, portableSigner, secret);
            return ReadRecoveryPhrase(archive.Snapshot, archive);
        }
        using var sourceSigner = dialogs.SelectSigner(owner, controller.SignCert);
        if (sourceSigner is null)
            return null;
        LocalVaultSnapshot candidate;
        LocalVaultSnapshot ReadStandard(System.Security.Cryptography.X509Certificates.X509Certificate2? card) =>
            peek.Version == 3
                ? controller.ReadImportV3(data, sourceSigner, expectedPq!, card)
                : controller.ReadImport(data, sourceSigner, card);
        try
        {
            candidate = ReadStandard(null);
        }
        catch (System.Security.Cryptography.CryptographicException) when (controller.RequiresHardwareEnrollment)
        {
            var certificates = controller.AvailableCertificates();
            try
            {
                var cards = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection();
                cards.AddRange(certificates.Cast<System.Security.Cryptography.X509Certificates.X509Certificate2>()
                    .Where(AppController.IsCardCertificate).ToArray());
                if (cards.Count == 0)
                    throw;
                var selected = System.Security.Cryptography.X509Certificates.X509Certificate2UI.SelectFromCollection(cards,
                    "Source or recovery card", "Select the card certificate that can decrypt this archive.",
                    System.Security.Cryptography.X509Certificates.X509SelectionFlag.SingleSelection, owner.Handle);
                if (selected.Count == 0)
                    return null;
                using var sourceCard = selected[0];
                candidate = ReadStandard(sourceCard);
            }
            finally
            {
                foreach (var certificate in certificates)
                    certificate.Dispose();
            }
        }
        return ReadRecoveryPhrase(candidate, null);

        ImportCandidate? ReadRecoveryPhrase(LocalVaultSnapshot snapshot, PortableArchive? archive)
        {
            SecretBuffer? master = null;
            bool accepted = false;
            try
            {
                master = dialogs.ReadPhrase(owner);
                if (master is null)
                    return null;
                if (!System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                    LocalVaultStore.Verifier(master.Span, snapshot.Identity.VaultId), snapshot.MasterVerifier))
                    throw new InvalidOperationException("Incorrect recovery phrase.");
                var result = new ImportCandidate(snapshot, master, archive, shaHex);
                accepted = true;
                return result;
            }
            finally
            {
                if (!accepted)
                {
                    master?.Dispose();
                    archive?.Dispose();
                }
            }
        }
    }

    private static bool ImportVaultCore(Form owner, AppController controller, IVaultImportDialogs dialogs,
        Action<LocalVaultSnapshot, SecretBuffer> import, Action<PortableArchive, SecretBuffer> importPortable)
    {
        using var read = ReadImportCandidate(owner, controller, dialogs);
        if (read is null)
            return false;
        if (!dialogs.ConfirmReplacement(owner, read.Snapshot, controller.Store.Exists))
            return false;
        if (read.Portable is null)
            import(read.Snapshot, read.Master);
        else
            importPortable(read.Portable, read.Master);
        return true;
    }

    // Selective recovery orchestration: reads the archive through
    // the same verified pre-steps as import, previews
    // new/conflicting/identical entries, and merges the user's
    // selection. Null means cancelled or nothing selected; the
    // live vault keeps its identity either way.
    internal static AppController.MergeApplyResult? RecoverVault(Form owner, AppController controller, IVaultImportDialogs? dialogs = null)
    {
        dialogs ??= new VaultImportDialogs();
        if (!controller.Store.Exists)
            return null;
        using var read = ReadImportCandidate(owner, controller, dialogs);
        if (read is null)
            return null;
        var rows = VaultMerge.Compare(controller.Store.Load(), read.Snapshot);
        var plan = dialogs.SelectMergePlan(owner, read.Snapshot, rows);
        if (plan is null)
            return null;
        var normalized = VaultMerge.ValidatePlan(rows, plan);
        if (normalized.All(p => p.Action == MergeResolution.Skip))
            return null;
        return read.Portable is null
            ? controller.MergeStandard(read.Snapshot, read.Master, plan)
            : controller.MergePortable(read.Portable, read.Master, plan);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            SessionSecurity.Locked -= OnLocked;
            SessionSecurity.Unlocked -= OnUnlocked;
            ageCheckTimer.Stop();
            ageCheckTimer.Dispose();
            pkiReminderTimer.Stop();
            pkiReminderTimer.Dispose();
            CloseAgeAlert();
            unlockForm.ForceClose();
            unlockForm.Dispose();
            list.ContextMenuStrip?.Dispose();
            groups.ContextMenuStrip?.Dispose();
            tray.Visible = false;
            tray.ContextMenuStrip?.Dispose();
            tray.Dispose();
            trayIcon.Dispose();
            clipboard.Dispose();
            rowImages.Dispose();
        }

        base.Dispose(disposing);
    }
}
