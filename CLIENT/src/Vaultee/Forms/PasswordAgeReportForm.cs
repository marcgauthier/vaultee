using Vaultee.Core.Storage;
using Vaultee.Services;

namespace Vaultee.Forms;

// Shows passwords past or approaching the configured change-age limit using vault metadata only.
public sealed class PasswordAgeReportForm : Form
{
    private readonly Func<IReadOnlyList<PasswordAgeEntry>> loadEntries;
    private readonly Func<int> getLimitDays;
    private readonly Action<string>? onChangePassword;
    private readonly ImageList rowSpacing = new() { ImageSize = new Size(1, 32) };
    private readonly ListView list = new()
    {
        Dock = DockStyle.Fill,
        View = View.Details,
        FullRowSelect = true,
        MultiSelect = false,
        BorderStyle = BorderStyle.None,
        HideSelection = false
    };
    private readonly Label summary = new() { AutoSize = true };
    private readonly Button changeButton = new() { Text = "Change password…", Name = "PrimaryAction", Enabled = false };

    public PasswordAgeReportForm(
        AppController controller,
        Action<string>? onChangePassword = null,
        Func<DateTimeOffset>? clock = null)
        : this(
            () => PasswordAgeReport.Evaluate(
                controller.ListRecords(),
                controller.Settings.EffectivePasswordMaxAgeDays(),
                clock?.Invoke()),
            () => controller.Settings.EffectivePasswordMaxAgeDays(),
            onChangePassword)
    {
    }

    internal PasswordAgeReportForm(
        Func<IReadOnlyList<PasswordAgeEntry>> loadEntries,
        Func<int> getLimitDays,
        Action<string>? onChangePassword = null)
    {
        FormAppearance.Initialize(this);
        this.loadEntries = loadEntries;
        this.getLimitDays = getLimitDays;
        this.onChangePassword = onChangePassword;

        Text = "Password age report";
        ClientSize = new Size(704, 520);
        MinimizeBox = false;

        list.SmallImageList = rowSpacing;
        FormAppearance.StyleList(list);
        list.Columns.Add("Name", 150);
        list.Columns.Add("App/URL", 150);
        list.Columns.Add("Username", 115);
        list.Columns.Add("Changed", 88);
        list.Columns.Add("Age", 56);
        list.Columns.Add("Status", 105);
        list.Columns.Add("Limit", 80);
        list.Resize += (_, _) =>
        {
            int used = list.Columns[0].Width + list.Columns[1].Width + list.Columns[2].Width
                + list.Columns[3].Width + list.Columns[4].Width + list.Columns[5].Width;
            list.Columns[6].Width = Math.Max(80, list.ClientSize.Width - used);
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

        int limit = getLimitDays();
        FormAppearance.Heading(
            this,
            "Password age report",
            $"Passwords past or approaching their change limit (policy: {limit} days; per-entry limits apply where set).");

        RefreshEntries();
    }

    internal void RefreshEntries()
    {
        SessionSecurity.RequireUnlocked();
        list.Items.Clear();
        int limit = getLimitDays();
        var entries = loadEntries();
        int overdue = 0, dueSoon = 0;
        foreach (var entry in entries)
        {
            if (entry.Status == PasswordAgeStatus.Overdue) overdue++;
            else dueSoon++;
            var row = new ListViewItem(new[]
            {
                entry.Name,
                entry.Url,
                entry.Username,
                entry.PasswordChangedUtc.ToString("yyyy-MM-dd"),
                $"{entry.AgeDays} d",
                FormatStatus(entry),
                $"{entry.LimitDays} d"
            })
            {
                Tag = entry.RecordId,
                BackColor = FormAppearance.RowBackground(list.Items.Count)
            };
            list.Items.Add(row);
        }

        summary.Text = entries.Count == 0
            ? $"All passwords are within their change limit (policy: {limit} days)."
            : $"{overdue} overdue · {dueSoon} due soon (policy: {limit} days)";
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
        if (!IsDisposed && !SessionSecurity.IsLocked)
            RefreshEntries();
    }

    private static string FormatStatus(PasswordAgeEntry entry)
    {
        if (entry.Status == PasswordAgeStatus.Overdue)
            return entry.DaysUntilDue == 0 ? "Due today" : $"Overdue by {-entry.DaysUntilDue} d";
        return $"Due in {entry.DaysUntilDue} d";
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
