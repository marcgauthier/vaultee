using System.Windows.Automation;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests.Suites;

// Password and secure-note lifecycle with real typing: add, validation
// errors, weak-password choice, view, edit, delete, and delete-cancel.
internal static class RecordTests
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    public static void Register()
    {
        TestRunner.Add("e2e/record-add-password-full", AddPasswordFull);
        TestRunner.Add("e2e/record-add-empty-name-rejected", EmptyNameRejected);
        TestRunner.Add("e2e/record-add-empty-password-rejected", EmptyPasswordRejected);
        TestRunner.Add("e2e/record-add-bad-tags-rejected", BadTagsRejected);
        TestRunner.Add("e2e/record-weak-password-save-anyway", WeakPasswordSaveAnyway);
        TestRunner.Add("e2e/record-add-note", AddNote);
        TestRunner.Add("e2e/record-add-second", AddSecond);
        TestRunner.Add("e2e/record-view", ViewRecord);
        TestRunner.Add("e2e/record-view-note", ViewNote);
        TestRunner.Add("e2e/record-edit-notes", EditNotes);
        TestRunner.Add("e2e/record-delete", DeleteRecord);
        TestRunner.Add("e2e/record-delete-cancel-keeps", DeleteCancelKeeps);
    }

    private static void AddPasswordFull()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", E2EContext.RecordNameA, Step);
        UiQuery.TypeInto(dialog, "App/URL", "https://bank.e2e.example", Step);
        UiQuery.TypeInto(dialog, "Username", "e2e.user", Step);
        UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
        UiQuery.TypeInto(dialog, "Notes", "E2E note line one.", Step);
        UiQuery.TypeInto(dialog, "Tags", "e2e, bank", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.RecordPinA);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close.");
        VaultFlows.FindListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA, Step);
    }

    private static void EmptyNameRejected()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        AnswerValidation(dialog, "Add password", "Name is required.");
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close on Cancel.");
    }

    private static void EmptyPasswordRejected()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", "E2E NoPass", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        AnswerValidation(dialog, "Add password", "Password is required.");
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close on Cancel.");
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), "E2E NoPass"),
            "Rejected record appeared in the list.");
    }

    private static void BadTagsRejected()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", "E2E BadTags", Step);
        UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
        UiQuery.TypeInto(dialog, "Tags", new string('t', 1025), Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        AnswerValidation(dialog, "Add password", "Tags are too long or too many.");
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close on Cancel.");
    }

    private static void WeakPasswordSaveAnyway()
    {
        const string name = "E2E Weak";
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", name, Step);
        UiQuery.TypeInto(dialog, "Password", "password", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        var weak = UiQuery.FindWindow("Weak password", Step);
        UiQuery.ClickButton(weak, "Save anyway", Step);
        if (!UiQuery.WaitClosed(weak, Step))
            throw new InvalidOperationException("Weak password dialog did not close.");
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.RecordPinB);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close.");
        var live = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(live, name);
        UiQuery.MenuClick(live, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), name),
            "Weak test record was not deleted.");
    }

    private static void AddNote()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add secure note");
        var dialog = UiQuery.FindWindow("Add secure note", Step);
        UiQuery.TypeInto(dialog, "Title", E2EContext.NoteName, Step);
        UiQuery.TypeInto(dialog, "Content", "E2E secret note body.", Step);
        UiQuery.TypeInto(dialog, "Tags", "e2e", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.RecordPinC);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add secure note did not close.");
        VaultFlows.FindListItem(VaultFlows.MainWindow(), E2EContext.NoteListName, Step);
    }

    private static void AddSecond()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", E2EContext.RecordNameB, Step);
        UiQuery.TypeInto(dialog, "App/URL", "https://mail.e2e.example", Step);
        UiQuery.TypeInto(dialog, "Username", "e2e.mail", Step);
        UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
        UiQuery.TypeInto(dialog, "Tags", "e2e, mail", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        var pin = UiQuery.FindWindow("Set record pin", Step);
        VaultFlows.TypeCreatePin(pin, E2EContext.RecordPinB);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close.");
        VaultFlows.FindListItem(VaultFlows.MainWindow(), E2EContext.RecordNameB, Step);
    }

    private static void ViewRecord()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPinA);
        var view = UiQuery.FindWindow("View password", Step);
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");
    }

    private static void ViewNote()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.NoteListName);
        UiQuery.MenuClick(main, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPinC);
        var view = UiQuery.FindWindow("View secure note", Step);
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View secure note did not close.");
    }

    private static void EditNotes()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Edit");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPinA);
        var dialog = UiQuery.FindWindow("Replace password", Step);
        var notes = UiQuery.Find(dialog, "Notes", Step);
        UiQuery.Click(notes);
        Thread.Sleep(120);
        NativeInput.Key(NativeInput.VK_END);
        UiQuery.TypeRaw(" Edited.");
        UiQuery.ClickButton(dialog, "OK", Step);
        // A second PIN prompt here depends on cache state; answer if shown.
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            var followUp = UiQuery.TryFindWindow("Record PIN required");
            if (followUp is null)
                break;
            VaultFlows.TypeAccessPin(followUp, E2EContext.RecordPinA);
            deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        }
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Replace password did not close.");
        VaultFlows.FindListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA, Step);
    }

    private static void DeleteRecord()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameB);
        UiQuery.MenuClick(main, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(500);
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameB),
            "Deleted record is still listed.");
    }

    private static void DeleteCancelKeeps()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "No");
        Thread.Sleep(500);
        Assert.True(VaultFlows.HasListItem(VaultFlows.MainWindow(), E2EContext.RecordNameA),
            "Delete-cancel removed the record.");
    }

    // Validation message boxes share the dialog caption, so find the box
    // by its message text instead of by title alone.
    private static void AnswerValidation(AutomationElement dialog, string title, string messageStart)
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            foreach (AutomationElement candidate in UiQuery.Desktop.FindAll(
                TreeScope.Children, new PropertyCondition(AutomationElement.NameProperty, title)))
            {
                try
                {
                    if (candidate.Current.NativeWindowHandle == dialog.Current.NativeWindowHandle)
                        continue;
                    var labels = UiQuery.FindAll(candidate, ControlType.Text);
                    foreach (var label in labels)
                    {
                        if (UiQuery.ReadLabel(label).StartsWith(messageStart, StringComparison.Ordinal))
                        {
                            UiQuery.ClickButton(candidate, "OK", Step);
                            if (!UiQuery.WaitClosed(candidate, Step))
                                throw new InvalidOperationException("Validation message did not close.");
                            return;
                        }
                    }
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(250);
        }
        throw new InvalidOperationException($"Validation message '{messageStart}' did not appear.");
    }
}
