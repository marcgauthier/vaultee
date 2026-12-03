using System.Windows.Automation;

namespace Vaultee.E2E.Tests.Harness;

// Reusable multi-step user flows: unlock, PIN entry, recovery-sheet
// reading, native file dialogs, and message boxes. All input stays real.
internal static class VaultFlows
{
    private static readonly TimeSpan Step = UiQuery.DefaultTimeout;

    // The real main window: same-caption message boxes are skipped by
    // requiring the menu bar, so stale dialogs can never hijack it.
    public static AutomationElement MainWindow()
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            foreach (AutomationElement candidate in UiQuery.FindAllWindows("Vaultee"))
            {
                try
                {
                    if (UiQuery.TryFindByType(candidate, ControlType.MenuBar) is not null)
                        return candidate;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(250);
        }
        throw UiQuery.Fail("Window 'Vaultee' did not appear.", UiQuery.Desktop);
    }

    public static void EnsureApp()
    {
        if (!AppDriver.IsRunning)
        {
            AppDriver.Launch();
            Thread.Sleep(1000);
        }
        DismissStrayDialogs();
        EnsureUnlocked();
        EnsureNeutralView();
    }

    // Resets search and group filters so a failed test cannot hide
    // records from every later test: clears the search box and selects
    // the All Items group. Runs only on the unlocked main window.
    public static void EnsureNeutralView()
    {
        var main = MainWindow();
        var search = UiQuery.Find(main, "Search vault", Step);
        UiQuery.Click(search);
        Thread.Sleep(120);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.Key(NativeInput.VK_DELETE);
        Thread.Sleep(200);
        var groups = UiQuery.Find(main, "Groups", ControlType.Tree, Step);
        foreach (var node in UiQuery.FindAll(groups, ControlType.TreeItem))
        {
            try
            {
                if (UiQuery.ReadLabel(node).StartsWith("All Items (", StringComparison.OrdinalIgnoreCase))
                {
                    UiQuery.Click(node);
                    Thread.Sleep(300);
                    return;
                }
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        throw UiQuery.Fail("All Items group not found.", main);
    }

    // Closes dialogs a failed test abandoned so failures cannot cascade.
    // Only touches top-level windows owned by the test application:
    // recovery sheets via Close, everything else via Escape.
    public static void DismissStrayDialogs()
    {
        int? pid = AppDriver.TrackedId;
        if (pid is null)
            return;
        // First close any open menu or dropdown: one Escape is harmless
        // when nothing is open and dismisses popups otherwise.
        NativeInput.Key(NativeInput.VK_ESCAPE);
        Thread.Sleep(300);
        for (int round = 0; round < 8; round++)
        {
            var strays = new List<AutomationElement>();
            foreach (AutomationElement window in UiQuery.FindAllAppWindows(pid.Value))
            {
                try
                {
                    string name = window.Current.Name ?? "";
                    if (name is "Vaultee" or "Vaultee — Login" or "Vaultee — create or import a local vault")
                        continue;
                    strays.Add(window);
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            if (strays.Count == 0)
                return;
            // Dismiss one focusable stray per round; a window blocked by
            // its own nested dialog is skipped until the inner one goes.
            foreach (AutomationElement stray in strays)
            {
                try
                {
                    string name = stray.Current.Name ?? "";
                    if (name is "Vault recovery sheet" or "Portable export code")
                        UiQuery.ClickButton(stray, "Close", TimeSpan.FromSeconds(5));
                    else
                    {
                        stray.SetFocus();
                        Thread.Sleep(150);
                        NativeInput.Key(NativeInput.VK_ESCAPE);
                    }
                    break;
                }
                catch (Exception ex) when (ex is ElementNotAvailableException or InvalidOperationException)
                {
                }
            }
            Thread.Sleep(400);
        }
    }

    // Leaves the app unlocked with the main window visible, starting
    // from any state: already unlocked, login showing, or hidden to
    // tray (tray restore is the real user path back).
    public static void EnsureUnlocked()
    {
        if (UiQuery.TryFindWindow("Vaultee — Login") is not null)
        {
            UnlockFromLogin();
            return;
        }
        if (UiQuery.TryFindWindow("Vaultee") is not null)
            return;
        RestoreFromTray();
        if (UiQuery.TryFindWindow("Vaultee — Login") is not null)
            UnlockFromLogin();
        MainWindow();
    }

    private static void UnlockFromLogin()
    {
        var login = UiQuery.FindWindow("Vaultee — Login", Step);
        UiQuery.ClickButton(login, "Unlock vault", Step);
        var pin = UiQuery.FindWindow("Vault PIN required", Step);
        TypeAccessPin(pin, E2EContext.VaultPin);
        if (!UiQuery.WaitClosed(login, UiQuery.SlowTimeout))
            throw new InvalidOperationException("Login window did not close after unlock.");
        MainWindow();
    }

    // Types into a settings NumericUpDown by row (0=cache, 1=idle,
    // 2=max age, 3=reveal). Focuses Save programmatically, Shift+Tabs
    // back to the row, and types for real. Avoids spinner coordinates,
    // which UIA reports unreliably for these controls.
    public static void TypeSettingValue(AutomationElement settings, int rowFromTop, string text)
    {
        var save = UiQuery.Find(settings, "Save", ControlType.Button, Step);
        try
        {
            save.SetFocus();
        }
        catch (ElementNotAvailableException)
        {
            throw UiQuery.Fail("Save button vanished.", settings);
        }
        Thread.Sleep(150);
        for (int i = 0; i < 6 - rowFromTop; i++)
            NativeInput.ShiftTab();
        Thread.Sleep(150);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.TypeText(text);
        Thread.Sleep(120);
        NativeInput.Key(NativeInput.VK_TAB);
        Thread.Sleep(150);
    }

    // Double-clicks the tray icon and waits for the login window (locked)
    // or the main window (unlocked) to come back.
    public static void RestoreFromTray()
    {
        UiQuery.TrayDoubleClick("Vaultee", Step);
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow("Vaultee — Login") is not null ||
                UiQuery.TryFindWindow("Vaultee") is not null)
                return;
            Thread.Sleep(300);
        }
        throw new InvalidOperationException("Tray restore showed no window.");
    }

    public static void LockApp()
    {
        var main = MainWindow();
        UiQuery.MenuClick(main, "File", "Lock");
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            if (UiQuery.TryFindWindow("Vaultee") is null)
                return;
            Thread.Sleep(300);
        }
        throw new InvalidOperationException("Main window did not hide to tray on lock.");
    }

    // Types a 6-digit PIN into an Access-mode dialog (auto-submits).
    // Retypes while the dialog stays open: typing into a half-focused
    // field lands partial digits, and TypeInto clears first, so a
    // retype is always safe.
    public static void TypeAccessPin(AutomationElement dialog, string pin)
    {
        string field = dialog.Current.Name.Contains("Vault", StringComparison.Ordinal) ? "Vault PIN" : "Record PIN";
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            UiQuery.TypeInto(dialog, field, pin, TimeSpan.FromSeconds(10));
            Thread.Sleep(2500);
            try
            {
                _ = dialog.Current.ProcessId;
            }
            catch (ElementNotAvailableException)
            {
                return;
            }
        }
        throw UiQuery.Fail("PIN dialog did not submit.", dialog);
    }

    // Types a 6-digit PIN twice into a Create-mode dialog (auto-submits).
    public static void TypeCreatePin(AutomationElement dialog, string pin)
    {
        bool vault = dialog.Current.Name.Contains("vault", StringComparison.Ordinal);
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            UiQuery.TypeInto(dialog, vault ? "Vault PIN" : "Record PIN", pin, TimeSpan.FromSeconds(10));
            var confirm = UiQuery.Find(dialog, vault ? "Confirm vault pin" : "Confirm record pin", TimeSpan.FromSeconds(10));
            UiQuery.Click(confirm);
            Thread.Sleep(120);
            UiQuery.TypeRaw(pin);
            Thread.Sleep(2500);
            try
            {
                _ = dialog.Current.ProcessId;
            }
            catch (ElementNotAvailableException)
            {
                return;
            }
        }
        throw UiQuery.Fail("PIN create dialog did not submit.", dialog);
    }

    // Answers sequential per-record PIN prompts, routing each PIN by the
    // record name shown in the dialog. Stops when no prompt appears.
    public static void PumpRecordPins(IReadOnlyDictionary<string, string> pinsByName, TimeSpan idle)
    {
        DateTime quietUntil = DateTime.UtcNow + idle;
        int answered = 0;
        while (DateTime.UtcNow < quietUntil)
        {
            var prompt = UiQuery.TryFindWindow("Record PIN required");
            if (prompt is null)
            {
                Thread.Sleep(250);
                continue;
            }
            string name = ReadPinDialogRecord(prompt);
            if (!pinsByName.TryGetValue(name, out string? pin))
                throw UiQuery.Fail($"Unexpected PIN prompt for '{name}'.", prompt);
            if (++answered > 40)
                throw new InvalidOperationException("Too many PIN prompts; aborting.");
            TypeAccessPin(prompt, pin);
            quietUntil = DateTime.UtcNow + idle;
        }
    }

    private static string ReadPinDialogRecord(AutomationElement dialog)
    {
        foreach (var label in UiQuery.FindAll(dialog, ControlType.Text))
        {
            string text = UiQuery.ReadLabel(label);
            int start = text.IndexOf("PIN for '", StringComparison.Ordinal);
            if (start >= 0)
            {
                start += "PIN for '".Length;
                int end = text.IndexOf("'.", start, StringComparison.Ordinal);
                if (end > start)
                    return text[start..end];
            }
        }
        throw UiQuery.Fail("PIN dialog does not name its record.", dialog);
    }

    // Reads the 12 numbered words from a recovery sheet. The phrase stays
    // in memory and is never written to any log.
    public static string ReadRecoverySheet(AutomationElement sheet)
    {
        foreach (var label in UiQuery.FindAll(sheet, ControlType.Text))
        {
            string text = UiQuery.ReadLabel(label);
            if (!text.StartsWith("1. ", StringComparison.Ordinal))
                continue;
            var words = new List<string>();
            foreach (string line in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                int dot = line.IndexOf(". ", StringComparison.Ordinal);
                if (dot > 0 && int.TryParse(line[..dot].Trim(), out _))
                    words.Add(line[(dot + 2)..].Trim());
            }
            if (words.Count == 12)
                return string.Join(' ', words);
        }
        throw UiQuery.Fail("Recovery sheet words not found.", sheet);
    }

    public static void CloseRecoverySheet(AutomationElement sheet)
    {
        UiQuery.ClickUntilClosed(sheet, "Close", Step);
    }

    // Answers a message box that shares its caption with another window
    // (validation errors reuse the form caption) by skipping one handle.
    public static void AnswerMessageExcluding(string title, string button, AutomationElement exclude)
    {
        IntPtr skip = exclude.Current.NativeWindowHandle;
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            foreach (AutomationElement candidate in UiQuery.FindAllWindows(title))
            {
                try
                {
                    if (candidate.Current.NativeWindowHandle == skip)
                        continue;
                    UiQuery.ClickUntilClosed(candidate, button, Step);
                    return;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(250);
        }
        throw new InvalidOperationException($"Message '{title}' did not appear.");
    }

    // Reads a message box's text without dismissing it. Skips one
    // same-caption handle (the main window for "Vaultee" boxes).
    public static string ReadMessageText(string title, AutomationElement exclude)
    {
        IntPtr skip = exclude.Current.NativeWindowHandle;
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            foreach (AutomationElement candidate in UiQuery.FindAllWindows(title))
            {
                try
                {
                    if (candidate.Current.NativeWindowHandle == skip)
                        continue;
                    foreach (var label in UiQuery.FindAll(candidate, ControlType.Text))
                        return UiQuery.ReadLabel(label);
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(250);
        }
        throw new InvalidOperationException($"Message '{title}' did not appear.");
    }

    // Clicks a button on a message box until it closes.
    public static void AnswerMessage(string title, string button)
    {
        var box = UiQuery.FindWindow(title, Step);
        UiQuery.ClickUntilClosed(box, button, Step);
    }

    public static bool TryAnswerMessage(string title, string button, TimeSpan wait)
    {
        DateTime deadline = DateTime.UtcNow + wait;
        while (DateTime.UtcNow < deadline)
        {
            var box = UiQuery.TryFindWindow(title);
            if (box is not null)
            {
                UiQuery.ClickUntilClosed(box, button, Step);
                return true;
            }
            Thread.Sleep(250);
        }
        return false;
    }

    // Types a full path into a native Open/Save dialog and confirms.
    // Native dialogs are found by title; the edit is "File name:".
    public static void NativeFileDialog(string title, string path, bool save)
    {
        var dialog = UiQuery.FindWindow(title, Step);
        UiQuery.TypeInto(dialog, "File name:", path, Step);
        ClickNativeButtonUntilClosed(dialog, title, save ? "Save" : "Open");
    }

    public static void CancelNativeDialog(string title)
    {
        var dialog = UiQuery.FindWindow(title, Step);
        ClickNativeButtonUntilClosed(dialog, title, "Cancel");
    }

    private static void ClickNativeButtonUntilClosed(AutomationElement dialog, string title, string accept)
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                _ = dialog.Current.ProcessId;
            }
            catch (ElementNotAvailableException)
            {
                return;
            }
            var button = UiQuery.FindAll(dialog, ControlType.Button)
                .FirstOrDefault(b =>
                {
                    try { return UiQuery.ReadLabel(b).TrimStart('&') == accept; }
                    catch (ElementNotAvailableException) { return false; }
                });
            if (button is not null)
            {
                UiQuery.AssertFocus(button);
                UiQuery.Click(button);
            }
            Thread.Sleep(1200);
        }
        throw UiQuery.Fail($"Native dialog '{title}' did not close.", UiQuery.Desktop);
    }

    // Finds a vault list row by record name. Exact match first, then
    // substring, so tag-decorated rows still resolve.
    public static AutomationElement FindListItem(AutomationElement main, string name, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var items = UiQuery.FindAll(main, ControlType.ListItem)
                .Concat(UiQuery.FindAll(main, ControlType.DataItem)).ToList();
            foreach (var item in items)
            {
                try
                {
                    if (UiQuery.ReadLabel(item) == name)
                        return item;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            foreach (var item in items)
            {
                try
                {
                    if (UiQuery.ReadLabel(item).Contains(name, StringComparison.Ordinal))
                        return item;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(300);
        }
        throw UiQuery.Fail($"List item '{name}' not found.", main);
    }

    public static bool HasListItem(AutomationElement main, string name)
    {
        var items = UiQuery.FindAll(main, ControlType.ListItem)
            .Concat(UiQuery.FindAll(main, ControlType.DataItem));
        foreach (var item in items)
        {
            try
            {
                if (UiQuery.ReadLabel(item).Contains(name, StringComparison.Ordinal))
                    return true;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return false;
    }

    public static void SelectListItem(AutomationElement main, string name)
    {
        UiQuery.Click(FindListItem(main, name, Step));
        Thread.Sleep(200);
    }

    // Right-clicks an anchor control, then real-clicks a context menu item
    // by name. The item is resolved as a visible menu entry desktop-wide:
    // WinForms popups may nest under their owner instead of appearing
    // top-level. Retries the right-click: a click on an inactive window
    // only activates it.
    public static void ContextMenuClick(AutomationElement anchor, string itemName)
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            UiQuery.RightClick(anchor);
            DateTime opened = DateTime.UtcNow + TimeSpan.FromSeconds(3);
            while (DateTime.UtcNow < opened)
            {
                var candidates = UiQuery.Desktop.FindAll(TreeScope.Descendants, new AndCondition(
                    new PropertyCondition(AutomationElement.NameProperty, itemName),
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.MenuItem)));
                foreach (AutomationElement candidate in candidates)
                {
                    try
                    {
                        if (candidate.Current.IsOffscreen)
                            continue;
                        UiQuery.Click(candidate);
                        Thread.Sleep(300);
                        return;
                    }
                    catch (ElementNotAvailableException)
                    {
                    }
                }
                Thread.Sleep(200);
            }
        }
        throw new InvalidOperationException($"Context menu item '{itemName}' did not appear.");
    }

    // Clicks an item in an already-open popup menu (shown by an Action…
    // button rather than a right-click). Resolved as a visible entry
    // desktop-wide: WinForms popups may nest under their owner.
    public static void ClickPopupItem(string itemName)
    {
        DateTime deadline = DateTime.UtcNow + Step;
        while (DateTime.UtcNow < deadline)
        {
            var candidates = UiQuery.Desktop.FindAll(TreeScope.Descendants, new AndCondition(
                new PropertyCondition(AutomationElement.NameProperty, itemName),
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.MenuItem)));
            foreach (AutomationElement candidate in candidates)
            {
                try
                {
                    if (candidate.Current.IsOffscreen)
                        continue;
                    UiQuery.Click(candidate);
                    Thread.Sleep(300);
                    return;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(200);
        }
        throw new InvalidOperationException($"Popup menu item '{itemName}' did not appear.");
    }

    // A visible top-level window with this exact title, skipping hidden
    // windows (the tray-hidden main window must not shadow message boxes
    // that share its caption).
    public static AutomationElement FindVisibleWindow(string title, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            foreach (AutomationElement candidate in UiQuery.FindAllWindows(title))
            {
                try
                {
                    if (!candidate.Current.IsOffscreen)
                        return candidate;
                }
                catch (ElementNotAvailableException)
                {
                }
            }
            Thread.Sleep(250);
        }
        throw UiQuery.Fail($"Visible window '{title}' did not appear.", UiQuery.Desktop);
    }
}
