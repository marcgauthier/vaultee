using System.Drawing;
using Vaultee.Core.Storage;

namespace Vaultee.Forms;

// Selective-recovery preview: lists incoming archive entries as
// new, conflicting, or identical next to the live vault and
// collects the user's merge plan. New rows default to import;
// conflicts default to take-incoming with per-row Take incoming /
// Keep both / Skip via the Action button or right-click menu;
// identical and revoked-signer rows are unselectable. Metadata
// only: no passwords are shown. Null Plan means cancellation.
public sealed class MergePreviewForm : Form
{
    private readonly ImageList rowSpacing = new() { ImageSize = new Size(1, 32) };
    private readonly ListView list = new()
    {
        Dock = DockStyle.Fill,
        View = View.Details,
        FullRowSelect = true,
        MultiSelect = false,
        CheckBoxes = true,
        BorderStyle = BorderStyle.None,
        HideSelection = false
    };
    private readonly Label summary = new() { AutoSize = true };
    private readonly Button actionButton = new() { Text = "Action…", Width = 100, Enabled = false };
    private readonly Button okButton = new() { Text = "Recover selected", Name = "PrimaryAction", Width = 140 };
    private readonly Dictionary<string, MergeResolution> conflictChoices = new(StringComparer.Ordinal);
    private readonly HashSet<string> lockedIds = new(StringComparer.Ordinal);
    private readonly ContextMenuStrip rowMenu = new();
    private bool suppressCheck;

    public IReadOnlyList<MergeChoice>? Plan
    {
        get; private set;
    }

    public MergePreviewForm(LocalVaultSnapshot candidate, IReadOnlyList<MergeRow> rows)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(rows);
        FormAppearance.Initialize(this);

        Text = "Recover selected entries";
        ClientSize = new Size(780, 520);
        MinimizeBox = false;

        list.SmallImageList = rowSpacing;
        FormAppearance.StyleList(list);
        list.Columns.Add("Status", 80);
        list.Columns.Add("Name", 150);
        list.Columns.Add("App/URL", 150);
        list.Columns.Add("Username", 115);
        list.Columns.Add("Incoming changed", 96);
        list.Columns.Add("Version", 90);
        list.Columns.Add("Action", 130);
        list.ItemCheck += OnItemCheck;
        list.SelectedIndexChanged += (_, _) => UpdateSelectionState();
        list.DoubleClick += (_, _) => CycleConflictAction();

        var takeIncoming = new ToolStripMenuItem("Take incoming", null, (_, _) => SetConflictAction(MergeResolution.Replace));
        var keepBoth = new ToolStripMenuItem("Keep both copies", null, (_, _) => SetConflictAction(MergeResolution.KeepBoth));
        var skipRow = new ToolStripMenuItem("Skip this entry", null, (_, _) => SetConflictAction(MergeResolution.Skip));
        rowMenu.Items.AddRange(new ToolStripItem[] { takeIncoming, keepBoth, skipRow });
        rowMenu.Opening += (_, e) =>
        {
            bool conflict = SelectedConflictId() is not null;
            takeIncoming.Enabled = keepBoth.Enabled = skipRow.Enabled = conflict;
            if (!conflict)
                e.Cancel = true;
        };
        list.ContextMenuStrip = rowMenu;
        actionButton.Click += (_, _) =>
        {
            if (SelectedConflictId() is null)
                return;
            rowMenu.Show(actionButton, new Point(0, actionButton.Height));
        };

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(24, 8, 24, 20)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        summary.ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted;
        layout.Controls.Add(summary, 0, 0);
        layout.Controls.Add(list, 0, 1);

        var actions = FormAppearance.Actions();
        actions.Controls.Add(new Button { Text = "Cancel", DialogResult = DialogResult.Cancel });
        actions.Controls.Add(actionButton);
        actions.Controls.Add(okButton);
        okButton.Click += (_, _) => AcceptPlan();
        layout.Controls.Add(actions, 0, 2);
        Controls.Add(layout);

        int fresh = 0, conflicts = 0, identical = 0, blocked = 0;
        foreach (var row in rows)
        {
            bool selectable = row.Status != MergeRowStatus.Identical && !row.RevokedSigner;
            if (row.RevokedSigner) blocked++;
            else if (row.Status == MergeRowStatus.New) fresh++;
            else if (row.Status == MergeRowStatus.Conflict) { conflicts++; conflictChoices[row.RecordId] = MergeResolution.Replace; }
            else identical++;
            string status = row.RevokedSigner ? "Blocked" : row.Status.ToString();
            string changed = row.IncomingChanged.Length >= 10 ? row.IncomingChanged[..10] : row.IncomingChanged;
            string version = row.CurrentVersion is null
                ? $"v{row.IncomingVersion}"
                : $"v{row.CurrentVersion} → v{row.IncomingVersion}";
            var item = new ListViewItem(new[]
            {
                status,
                row.IsSecureNote ? "Secure note" : row.Name,
                row.Url,
                row.Username,
                changed,
                version,
                row.RevokedSigner ? "Revoked signer" : row.Status == MergeRowStatus.Identical ? "—"
                    : row.Status == MergeRowStatus.New ? "Import" : "Take incoming"
            })
            {
                Tag = row.RecordId,
                Checked = selectable,
                BackColor = FormAppearance.RowBackground(list.Items.Count)
            };
            if (!selectable)
            {
                item.ForeColor = SystemInformation.HighContrast ? SystemColors.GrayText : Color.Gray;
                lockedIds.Add(row.RecordId);
            }
            list.Items.Add(item);
        }
        UpdateOkState();

        FormAppearance.Heading(
            this,
            "Recover selected entries",
            $"Archive vault {candidate.Identity.VaultId} from {candidate.Created:u} · {candidate.Records.Count} item(s).");
        summary.Text = $"{fresh} new · {conflicts} conflicts · {identical} identical · {blocked} blocked (revoked signer). Uncheck entries to skip them.";
        UpdateSelectionState();
    }

    internal ContextMenuStrip RowMenu => rowMenu;

    private string? SelectedConflictId()
    {
        if (list.SelectedItems.Count != 1)
            return null;
        string id = (string)list.SelectedItems[0].Tag!;
        return conflictChoices.ContainsKey(id) ? id : null;
    }

    private void UpdateSelectionState()
    {
        actionButton.Enabled = SelectedConflictId() is not null;
    }

    private void OnItemCheck(object? sender, ItemCheckEventArgs e)
    {
        if (suppressCheck)
            return;
        var item = list.Items[e.Index];
        // Identical and revoked-signer rows stay unselected.
        if (item.ForeColor == (SystemInformation.HighContrast ? SystemColors.GrayText : Color.Gray) && e.NewValue == CheckState.Checked)
            e.NewValue = CheckState.Unchecked;
        // Manually re-checking a skipped conflict restores its
        // default resolution so the plan matches the display.
        string id = (string)item.Tag!;
        if (conflictChoices.TryGetValue(id, out var current) && e.NewValue == CheckState.Checked && current == MergeResolution.Skip)
        {
            conflictChoices[id] = MergeResolution.Replace;
            item.SubItems[6].Text = "Take incoming";
        }
        UpdateOkState(e.Index, e.NewValue == CheckState.Checked);
    }

    private void UpdateOkState(int changedIndex = -1, bool changedChecked = false)
    {
        bool any = false;
        for (int i = 0; i < list.Items.Count; i++)
        {
            bool checkedNow = i == changedIndex ? changedChecked : list.Items[i].Checked;
            if (checkedNow && !lockedIds.Contains((string)list.Items[i].Tag!))
            {
                any = true;
                break;
            }
        }
        okButton.Enabled = any;
    }

    private void CycleConflictAction()
    {
        string? id = SelectedConflictId();
        if (id is null)
            return;
        SetConflictAction(conflictChoices[id] switch
        {
            MergeResolution.Replace => MergeResolution.KeepBoth,
            MergeResolution.KeepBoth => MergeResolution.Skip,
            _ => MergeResolution.Replace,
        });
    }

    private void SetConflictAction(MergeResolution action)
    {
        string? id = SelectedConflictId();
        if (id is null)
            return;
        conflictChoices[id] = action;
        var item = list.SelectedItems[0];
        item.SubItems[6].Text = action switch
        {
            MergeResolution.Replace => "Take incoming",
            MergeResolution.KeepBoth => "Keep both",
            _ => "Skip",
        };
        suppressCheck = true;
        item.Checked = action != MergeResolution.Skip;
        suppressCheck = false;
        UpdateOkState();
    }

    private void AcceptPlan()
    {
        var plan = new List<MergeChoice>(list.Items.Count);
        foreach (ListViewItem item in list.Items)
        {
            string id = (string)item.Tag!;
            if (!item.Checked)
            {
                plan.Add(new MergeChoice(id, MergeResolution.Skip));
                continue;
            }
            if (conflictChoices.TryGetValue(id, out var action))
            {
                plan.Add(new MergeChoice(id, action));
                continue;
            }
            plan.Add(new MergeChoice(id, item.SubItems[0].Text == "New" ? MergeResolution.Import : MergeResolution.Skip));
        }
        if (plan.All(p => p.Action == MergeResolution.Skip))
            return;
        Plan = plan;
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        list.Items.Clear();
        base.OnFormClosed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            rowSpacing.Dispose();
            rowMenu.Dispose();
        }
        base.Dispose(disposing);
    }
}
