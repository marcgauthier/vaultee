using Vaultee.Core.Storage;
using Vaultee.Services;

namespace Vaultee.Forms;

// Shows password records that share the same password, from a
// completed on-demand reuse scan. Displays entry metadata only,
// never passwords or hashes. The view is a snapshot: changing a
// password does not refresh it (refreshing would re-open every
// record), so the user re-runs the check instead.
public sealed class PasswordReuseReportForm : Form
{
    private readonly PasswordReuseResult result;
    private readonly Action<string>? onChangePassword;
    private readonly ImageList rowSpacing = new() { ImageSize = new Size(1, 32) };
    private readonly ListView list = new()
    {
        Dock = DockStyle.Fill,
        View = View.Details,
        FullRowSelect = true,
        MultiSelect = false,
        BorderStyle = BorderStyle.None,
        HideSelection = false,
        ShowGroups = true
    };
    private readonly Label summary = new() { AutoSize = true };
    private readonly Button changeButton = new() { Text = "Change password…", Name = "PrimaryAction", Enabled = false };

    public PasswordReuseReportForm(PasswordReuseResult result, Action<string>? onChangePassword = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        FormAppearance.Initialize(this);
        this.result = result;
        this.onChangePassword = onChangePassword;

        Text = "Password reuse check";
        ClientSize = new Size(704, 520);
        MinimizeBox = false;

        list.SmallImageList = rowSpacing;
        FormAppearance.StyleList(list);
        list.Columns.Add("Name", 150);
        list.Columns.Add("App/URL", 150);
        list.Columns.Add("Username", 115);
        list.Columns.Add("Details", 200);
        list.Resize += (_, _) =>
        {
            int used = list.Columns[0].Width + list.Columns[1].Width + list.Columns[2].Width;
            list.Columns[3].Width = Math.Max(200, list.ClientSize.Width - used);
        };
        list.SelectedIndexChanged += (_, _) => UpdateSelectionState();
        list.DoubleClick += (_, _) => TriggerChangePassword();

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
        var closeButton = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        actions.Controls.Add(closeButton);
        if (onChangePassword is not null)
        {
            changeButton.Click += (_, _) => TriggerChangePassword();
            actions.Controls.Add(changeButton);
        }
        layout.Controls.Add(actions, 0, 2);
        Controls.Add(layout);

        int reusedEntries = 0;
        foreach (var group in result.Groups)
            reusedEntries += group.Entries.Count;
        FormAppearance.Heading(
            this,
            "Password reuse check",
            result.Groups.Count == 0
                ? "No two checked passwords match. Re-run the check after changing passwords."
                : "Entries below share a password. Re-run File → Password reuse check… after changing passwords.");

        int index = 0;
        foreach (var group in result.Groups)
        {
            index++;
            var listGroup = new ListViewGroup($"Shared password {index} · {group.Entries.Count} entries");
            list.Groups.Add(listGroup);
            foreach (var entry in group.Entries)
            {
                var row = new ListViewItem(new[]
                {
                    entry.Name,
                    entry.Url,
                    entry.Username,
                    group.Entries.Count == 2 ? "Shared with 1 other entry" : $"Shared with {group.Entries.Count - 1} other entries"
                })
                {
                    Tag = entry.RecordId,
                    Group = listGroup,
                    BackColor = FormAppearance.RowBackground(list.Items.Count)
                };
                list.Items.Add(row);
            }
        }
        if (result.Skipped.Count > 0)
        {
            var skippedGroup = new ListViewGroup("Not checked");
            list.Groups.Add(skippedGroup);
            foreach (var entry in result.Skipped)
            {
                var row = new ListViewItem(new[]
                {
                    entry.Name,
                    "",
                    "",
                    entry.Reason
                })
                {
                    Tag = entry.RecordId,
                    Group = skippedGroup,
                    BackColor = FormAppearance.RowBackground(list.Items.Count)
                };
                list.Items.Add(row);
            }
        }

        summary.Text = result.Groups.Count == 0
            ? $"No reused passwords · {result.CheckedCount} checked · {result.Skipped.Count} not checked."
            : $"{result.Groups.Count} shared passwords across {reusedEntries} entries · {result.CheckedCount} checked · {result.Skipped.Count} not checked.";
        UpdateSelectionState();
    }

    private void UpdateSelectionState()
    {
        changeButton.Enabled = onChangePassword is not null && list.SelectedItems.Count == 1;
    }

    private void TriggerChangePassword()
    {
        if (onChangePassword is null || list.SelectedItems.Count != 1)
            return;
        SessionSecurity.RequireUnlocked();
        string recordId = (string)list.SelectedItems[0].Tag!;
        onChangePassword(recordId);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        list.Items.Clear();
        base.OnFormClosed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            rowSpacing.Dispose();
        base.Dispose(disposing);
    }
}
