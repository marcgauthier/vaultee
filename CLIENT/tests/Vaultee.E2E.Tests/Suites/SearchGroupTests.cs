using System.Windows.Automation;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Search box and tag-group sidebar with real typing and clicks.
internal static class SearchGroupTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/search-filters-list", SearchFiltersList);
        TestRunner.Add("e2e/search-cleared-restores-list", SearchClearedRestoresList);
        TestRunner.Add("e2e/group-select-filters", GroupSelectFilters);
        TestRunner.Add("e2e/group-new-rename-delete", GroupNewRenameDelete);
        TestRunner.Add("e2e/group-move-and-remove", GroupMoveAndRemove);
        TestRunner.Add("e2e/search-no-match", SearchNoMatch);
        TestRunner.Add("e2e/group-ungrouped-shows-untagged", UngroupedShowsUntagged);
        TestRunner.Add("e2e/group-rename-invalid", RenameInvalid);
    }

    private static void SearchFiltersList()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.TypeInto(main, "Search vault", "Bank", Step);
        Thread.Sleep(600);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Search hid the matching record.");
        Assert.False(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Search kept a non-matching note.");
    }

    private static void SearchClearedRestoresList()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.TypeInto(main, "Search vault", "", Step);
        Thread.Sleep(600);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Cleared search hid record A.");
        Assert.True(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Cleared search hid the note.");
    }

    private static void GroupSelectFilters()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        var groups = UiQuery.Find(main, "Groups", ControlType.Tree, Step);
        var bank = FindTreeNode(groups, "bank (");
        UiQuery.Click(bank);
        Thread.Sleep(600);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Group filter hid record A.");
        Assert.False(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Group filter kept the note.");
        var groupsAgain = UiQuery.Find(live, "Groups", ControlType.Tree, Step);
        UiQuery.Click(FindTreeNode(groupsAgain, "All Items ("));
        Thread.Sleep(600);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.NoteListName),
            "All Items did not restore the note.");
    }

    private static void GroupNewRenameDelete()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        var groups = UiQuery.Find(main, "Groups", ControlType.Tree, Step);
        VaultFlows.ContextMenuClick(groups, "New group…");
        var dialog = UiQuery.FindWindow("New group", Step);
        UiQuery.TypeInto(dialog, "Group name", "e2e-new", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("New group did not close.");
        Thread.Sleep(600);

        var live = VaultFlows.MainWindow();
        var fresh = UiQuery.Find(live, "Groups", ControlType.Tree, Step);
        var node = FindTreeNode(fresh, "e2e-new (");
        UiQuery.Click(node);
        Thread.Sleep(400);
        var refound = UiQuery.Find(VaultFlows.MainWindow(), "Groups", ControlType.Tree, Step);
        VaultFlows.ContextMenuClick(FindTreeNode(refound, "e2e-new ("), "Rename…");
        var rename = UiQuery.FindWindow("Rename group", Step);
        UiQuery.TypeInto(rename, "Group name", "e2e-renamed", Step);
        UiQuery.ClickButton(rename, "OK", Step);
        if (!UiQuery.WaitClosed(rename, Step))
            throw new InvalidOperationException("Rename group did not close.");
        Thread.Sleep(600);

        var relive = VaultFlows.MainWindow();
        var retree = UiQuery.Find(relive, "Groups", ControlType.Tree, Step);
        Assert.True(HasTreeNode(retree, "e2e-renamed ("), "Renamed group missing.");
        Assert.False(HasTreeNode(retree, "e2e-new ("), "Old group name still present.");
        var renamed = FindTreeNode(retree, "e2e-renamed (");
        UiQuery.Click(renamed);
        Thread.Sleep(400);
        var retree2 = UiQuery.Find(VaultFlows.MainWindow(), "Groups", ControlType.Tree, Step);
        VaultFlows.ContextMenuClick(FindTreeNode(retree2, "e2e-renamed ("), "Delete…");
        VaultFlows.AnswerMessage("Delete group", "Yes");
        Thread.Sleep(600);
        var final = UiQuery.Find(VaultFlows.MainWindow(), "Groups", ControlType.Tree, Step);
        Assert.False(HasTreeNode(final, "e2e-renamed ("), "Deleted group still present.");
        var all = FindTreeNode(final, "All Items (");
        UiQuery.Click(all);
        Thread.Sleep(400);
    }

    private static void GroupMoveAndRemove()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Move to group", "e2e");
        Thread.Sleep(600);
        var live = VaultFlows.MainWindow();
        var groups = UiQuery.Find(live, "Groups", ControlType.Tree, Step);
        UiQuery.Click(FindTreeNode(groups, "e2e ("));
        Thread.Sleep(600);
        var scoped = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(scoped, E2EContext.RecordNameA), "Moved record missing from group.");
        VaultFlows.SelectListItem(scoped, E2EContext.RecordNameA);
        UiQuery.MenuClick(scoped, "Items", "Remove from this group");
        Thread.Sleep(600);
        var unscoped = VaultFlows.MainWindow();
        var ungroups = UiQuery.Find(unscoped, "Groups", ControlType.Tree, Step);
        UiQuery.Click(FindTreeNode(ungroups, "All Items ("));
        Thread.Sleep(400);
    }

    private static void SearchNoMatch()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.TypeInto(main, "Search vault", "zzz-no-such-record", Step);
        Thread.Sleep(600);
        var live = VaultFlows.MainWindow();
        Assert.False(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "No-match search kept record A.");
        Assert.False(VaultFlows.HasListItem(live, E2EContext.NoteListName), "No-match search kept the note.");
        UiQuery.TypeInto(live, "Search vault", "", Step);
        Thread.Sleep(600);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Cleared search hid record A.");
    }

    private static void UngroupedShowsUntagged()
    {
        // Record A lost its tags in the move/remove test; the note is
        // still tagged, so Ungrouped shows exactly record A.
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        var groups = UiQuery.Find(main, "Groups", ControlType.Tree, Step);
        UiQuery.Click(FindTreeNode(groups, "Ungrouped ("));
        Thread.Sleep(600);
        var live = VaultFlows.MainWindow();
        Assert.True(VaultFlows.HasListItem(live, E2EContext.RecordNameA), "Ungrouped hid untagged record A.");
        Assert.False(VaultFlows.HasListItem(live, E2EContext.NoteListName), "Ungrouped showed the tagged note.");
        var groupsAgain = UiQuery.Find(live, "Groups", ControlType.Tree, Step);
        UiQuery.Click(FindTreeNode(groupsAgain, "All Items ("));
        Thread.Sleep(400);
    }

    private static void RenameInvalid()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        var groups = UiQuery.Find(main, "Groups", ControlType.Tree, Step);
        var node = FindTreeNode(groups, "e2e (");
        UiQuery.Click(node);
        Thread.Sleep(400);
        // Re-find: selecting rebuilds tree nodes, killing the handle.
        var fresh = UiQuery.Find(VaultFlows.MainWindow(), "Groups", ControlType.Tree, Step);
        VaultFlows.ContextMenuClick(FindTreeNode(fresh, "e2e ("), "Rename…");
        var dialog = UiQuery.FindWindow("Rename group", Step);
        UiQuery.TypeInto(dialog, "Group name", "bad,name", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        VaultFlows.AnswerMessageExcluding("Rename group", "OK", dialog);
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Rename group did not close on Cancel.");
        Thread.Sleep(400);
        var live = UiQuery.Find(VaultFlows.MainWindow(), "Groups", ControlType.Tree, Step);
        Assert.True(HasTreeNode(live, "e2e ("), "Failed rename lost the e2e group.");
        UiQuery.Click(FindTreeNode(live, "All Items ("));
        Thread.Sleep(400);
    }

    private static AutomationElement FindTreeNode(AutomationElement tree, string prefix)
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            foreach (var node in UiQuery.FindAll(tree, ControlType.TreeItem))
            {
                try
                {
                    if (UiQuery.ReadLabel(node).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                        return node;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(300);
        }
        throw UiQuery.Fail($"Group node '{prefix}…' not found.", tree);
    }

    private static bool HasTreeNode(AutomationElement tree, string prefix)
    {
        foreach (var node in UiQuery.FindAll(tree, ControlType.TreeItem))
        {
            try
            {
                if (UiQuery.ReadLabel(node).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return false;
    }
}
