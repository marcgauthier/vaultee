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
        TestRunner.Add("e2e/record-add-cancel", AddCancel);
        TestRunner.Add("e2e/record-edit-cancel-keeps", EditCancelKeeps);
        TestRunner.Add("e2e/record-show-autohide", ShowAutohide);
        TestRunner.Add("e2e/record-dialog-copy", DialogCopy);
        TestRunner.Add("e2e/record-limit-custom", LimitCustom);
        TestRunner.Add("e2e/record-multi-delete", MultiDelete);
        TestRunner.Add("e2e/record-mfa-set-on-edit", MfaSetOnEdit);
        TestRunner.Add("e2e/record-mfa-view-shows", MfaViewShows);
        TestRunner.Add("e2e/record-note-content-required", NoteContentRequired);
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

    private static void AddCancel()
    {
        const string name = "E2E Cancelled";
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "Items", "Add password");
        var dialog = UiQuery.FindWindow("Add password", Step);
        UiQuery.TypeInto(dialog, "Name", name, Step);
        UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add password did not close on Cancel.");
        Assert.False(VaultFlows.HasListItem(VaultFlows.MainWindow(), name),
            "Cancelled add created a record.");
    }

    private static void EditCancelKeeps()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Edit");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var dialog = UiQuery.FindWindow("Replace password", Step);
        var notes = UiQuery.Find(dialog, "Notes", Step);
        UiQuery.Click(notes);
        Thread.Sleep(120);
        NativeInput.Key(NativeInput.VK_END);
        UiQuery.TypeRaw(" Cancelled-edit.");
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Replace password did not close on Cancel.");

        var live = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(live, E2EContext.RecordNameA);
        UiQuery.MenuClick(live, "Items", "View");
        var viewPin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(viewPin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var view = UiQuery.FindWindow("View password", Step);
        var field = UiQuery.Find(view, "Notes", Step);
        var value = (ValuePattern)field.GetCurrentPattern(ValuePattern.Pattern);
        Assert.False(value.Current.Value.Contains("Cancelled-edit.", StringComparison.Ordinal),
            "Cancelled edit changed the notes.");
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");
    }

    private static void ShowAutohide()
    {
        SetRevealSeconds("1");
        try
        {
            VaultFlows.EnsureApp();
            var main = VaultFlows.MainWindow();
            VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
            UiQuery.MenuClick(main, "Items", "View");
            var pin = UiQuery.FindWindow("Record PIN required", Step);
            VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
            var view = UiQuery.FindWindow("View password", Step);
            UiQuery.ClickButton(view, "Show password", Step);
            DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
            bool hidden = false;
            while (DateTime.UtcNow < deadline)
            {
                var show = UiQuery.TryFind(view, "Show password");
                if (show is not null)
                {
                    hidden = true;
                    break;
                }
                Thread.Sleep(300);
            }
            Assert.True(hidden, "Revealed password did not auto-hide.");
            UiQuery.ClickButton(view, "Close", Step);
            if (!UiQuery.WaitClosed(view, Step))
                throw new InvalidOperationException("View password did not close.");
        }
        finally
        {
            SetRevealSeconds("16");
        }
    }

    private static void SetRevealSeconds(string seconds)
    {
        var main = VaultFlows.MainWindow();
        UiQuery.MenuClick(main, "File", "Settings…");
        var settings = UiQuery.FindWindow("Certificates and preferences", Step);
        var spinners = UiQuery.FindAll(settings, ControlType.Spinner);
        UiQuery.Click(spinners[3]);
        Thread.Sleep(150);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.TypeText(seconds);
        Thread.Sleep(120);
        UiQuery.ClickButton(settings, "Save", Step);
        if (!UiQuery.WaitClosed(settings, Step))
            throw new InvalidOperationException("Settings did not close on Save.");
    }

    private static void DialogCopy()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var view = UiQuery.FindWindow("View password", Step);
        UiQuery.ClickButton(view, "Copy", Step);
        Thread.Sleep(500);
        Assert.Equal(E2EContext.StrongPassword, ReadClipboardText());
        System.Windows.Forms.Clipboard.Clear();
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");
    }

    private static void LimitCustom()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Edit");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var dialog = UiQuery.FindWindow("Replace password", Step);
        UiQuery.SelectComboItem(dialog, "Change limit", "Custom…", Step);
        var days = UiQuery.Find(dialog, "Custom limit (days)", Step);
        UiQuery.Click(days);
        Thread.Sleep(120);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.TypeText("45");
        Thread.Sleep(120);
        UiQuery.ClickButton(dialog, "OK", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Replace password did not close.");

        var live = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(live, E2EContext.RecordNameA);
        UiQuery.MenuClick(live, "Items", "Edit");
        var reopenPin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(reopenPin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var reopened = UiQuery.FindWindow("Replace password", Step);
        var combo = UiQuery.Find(reopened, "Change limit", Step);
        var value = (ValuePattern)combo.GetCurrentPattern(ValuePattern.Pattern);
        Assert.True(value.Current.Value.Contains("Custom", StringComparison.Ordinal),
            "Custom age limit did not persist.");
        UiQuery.ClickButton(reopened, "Cancel", Step);
        if (!UiQuery.WaitClosed(reopened, Step))
            throw new InvalidOperationException("Replace password did not close on Cancel.");
    }

    private static void MultiDelete()
    {
        string[] temps = ["E2E Temp1", "E2E Temp2"];
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        foreach (string name in temps)
        {
            UiQuery.MenuClick(main, "Items", "Add password");
            var dialog = UiQuery.FindWindow("Add password", Step);
            UiQuery.TypeInto(dialog, "Name", name, Step);
            UiQuery.TypeInto(dialog, "Password", E2EContext.StrongPassword, Step);
            UiQuery.ClickButton(dialog, "OK", Step);
            var pin = UiQuery.FindWindow("Set record pin", Step);
            VaultFlows.TypeCreatePin(pin, E2EContext.RecordPinB);
            if (!UiQuery.WaitClosed(dialog, Step))
                throw new InvalidOperationException("Add password did not close.");
            main = VaultFlows.MainWindow();
        }
        UiQuery.Click(VaultFlows.FindListItem(main, temps[0], Step));
        Thread.Sleep(150);
        NativeInput.KeyDown(NativeInput.VK_CONTROL);
        try
        {
            UiQuery.Click(VaultFlows.FindListItem(main, temps[1], Step));
        }
        finally
        {
            NativeInput.KeyUp(NativeInput.VK_CONTROL);
        }
        Thread.Sleep(300);
        UiQuery.MenuClick(main, "Items", "Delete");
        VaultFlows.AnswerMessage("Delete", "Yes");
        Thread.Sleep(800);
        var live = VaultFlows.MainWindow();
        foreach (string name in temps)
            Assert.False(VaultFlows.HasListItem(live, name), $"Multi-delete kept {name}.");
    }

    private static void MfaSetOnEdit()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "Edit");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var dialog = UiQuery.FindWindow("Replace password", Step);
        UiQuery.SelectComboItem(dialog, "Account MFA status", "Enabled", Step);
        UiQuery.CheckBox(dialog, "Authenticator app", true, Step);
        UiQuery.TypeInto(dialog, "Authenticator app hint", "e2e work phone", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Replace password did not close.");
    }

    private static void MfaViewShows()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        VaultFlows.SelectListItem(main, E2EContext.RecordNameA);
        UiQuery.MenuClick(main, "Items", "View");
        var pin = UiQuery.FindWindow("Record PIN required", Step);
        VaultFlows.TypeAccessPin(pin, E2EContext.RecordPins[E2EContext.RecordNameA]);
        var view = UiQuery.FindWindow("View password", Step);
        var check = UiQuery.Find(view, "Authenticator app", ControlType.CheckBox, Step);
        var toggle = (TogglePattern)check.GetCurrentPattern(TogglePattern.Pattern);
        Assert.True(toggle.Current.ToggleState == ToggleState.On, "MFA method was not saved.");
        var hint = UiQuery.Find(view, "Authenticator app hint", Step);
        var value = (ValuePattern)hint.GetCurrentPattern(ValuePattern.Pattern);
        Assert.Equal("e2e work phone", value.Current.Value);
        UiQuery.ClickButton(view, "Close", Step);
        if (!UiQuery.WaitClosed(view, Step))
            throw new InvalidOperationException("View password did not close.");
    }

    private static void NoteContentRequired()
    {
        VaultFlows.EnsureApp();
        var main = VaultFlows.MainWindow();
        int before = CountListItems(main, E2EContext.NoteListName);
        UiQuery.MenuClick(main, "Items", "Add secure note");
        var dialog = UiQuery.FindWindow("Add secure note", Step);
        UiQuery.TypeInto(dialog, "Title", "E2E Empty", Step);
        UiQuery.ClickButton(dialog, "OK", Step);
        Thread.Sleep(1000);
        NativeInput.Key(NativeInput.VK_RETURN);
        Thread.Sleep(500);
        UiQuery.ClickButton(dialog, "Cancel", Step);
        if (!UiQuery.WaitClosed(dialog, Step))
            throw new InvalidOperationException("Add secure note did not close on Cancel.");
        Thread.Sleep(500);
        Assert.Equal(before, CountListItems(VaultFlows.MainWindow(), E2EContext.NoteListName));
    }

    private static int CountListItems(AutomationElement main, string fragment)
    {
        int count = 0;
        foreach (var item in UiQuery.FindAll(main, ControlType.ListItem)
            .Concat(UiQuery.FindAll(main, ControlType.DataItem)))
        {
            try
            {
                if (UiQuery.ReadLabel(item).Contains(fragment, StringComparison.Ordinal))
                    count++;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return count;
    }

    private static string ReadClipboardText()
    {
        for (int attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                if (System.Windows.Forms.Clipboard.ContainsText())
                    return System.Windows.Forms.Clipboard.GetText();
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
            }
            Thread.Sleep(250);
        }
        throw new InvalidOperationException("Clipboard has no text.");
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
