using System.Text;
using System.Windows.Automation;

namespace Vaultee.E2E.Tests.Harness;

// UI Automation element discovery plus real-input actions. UIA is used only
// to FIND controls and read non-secret labels; every click and keystroke
// goes through NativeInput so the application receives genuine user input.
// Failure dumps never include control values, which may hold secrets.
internal static class UiQuery
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan SlowTimeout = TimeSpan.FromSeconds(180);

    public static AutomationElement Desktop => AutomationElement.RootElement;

    // All top-level or nested windows with an exact title. WinForms
    // modal dialogs nest under their owner in the UI tree instead of
    // appearing as desktop children, so this searches descendants.
    public static IReadOnlyList<AutomationElement> FindAllWindows(string title)
    {
        var found = Desktop.FindAll(TreeScope.Descendants, new AndCondition(
            new PropertyCondition(AutomationElement.NameProperty, title),
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window)));
        var list = new List<AutomationElement>(found.Count);
        foreach (AutomationElement element in found)
            list.Add(element);
        return list;
    }

    public static AutomationElement FindWindow(string title, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var found = FindAllWindows(title);
            if (found.Count != 0)
                return found[0];
            Thread.Sleep(250);
        }
        throw Fail($"Window '{title}' did not appear.", Desktop);
    }

    public static AutomationElement? TryFindWindow(string title)
    {
        var found = FindAllWindows(title);
        return found.Count != 0 ? found[0] : null;
    }

    public static void AssertClosed(AutomationElement window, string what, TimeSpan timeout)
    {
        if (!WaitClosed(window, timeout))
            throw Fail($"{what} did not close.", Desktop);
    }

    public static bool WaitClosed(AutomationElement window, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                _ = window.Current.ProcessId;
            }
            catch (ElementNotAvailableException)
            {
                return true;
            }
            Thread.Sleep(200);
        }
        return false;
    }

    public static AutomationElement Find(AutomationElement root, string name, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var found = root.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.NameProperty, name));
            if (found is not null)
                return found;
            Thread.Sleep(200);
        }
        throw Fail($"Control '{name}' not found.", root);
    }

    public static AutomationElement Find(AutomationElement root, string name, ControlType type, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        var condition = new AndCondition(
            new PropertyCondition(AutomationElement.NameProperty, name),
            new PropertyCondition(AutomationElement.ControlTypeProperty, type));
        while (DateTime.UtcNow < deadline)
        {
            var found = root.FindFirst(TreeScope.Descendants, condition);
            if (found is not null)
                return found;
            Thread.Sleep(200);
        }
        throw Fail($"Control '{name}' ({type.ProgrammaticName}) not found.", root);
    }

    public static AutomationElement? TryFind(AutomationElement root, string name)
    {
        return root.FindFirst(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.NameProperty, name));
    }

    public static IReadOnlyList<AutomationElement> FindAll(AutomationElement root, ControlType type)
    {
        var found = root.FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, type));
        var list = new List<AutomationElement>(found.Count);
        foreach (AutomationElement element in found)
            list.Add(element);
        return list;
    }

    public static void Click(AutomationElement element)
    {
        var point = ClickPoint(element);
        NativeInput.LeftClick(point.X, point.Y);
    }

    public static void RightClick(AutomationElement element)
    {
        var point = ClickPoint(element);
        NativeInput.RightClick(point.X, point.Y);
    }

    private static System.Drawing.Point ClickPoint(AutomationElement element)
    {
        try
        {
            if (!element.TryGetClickablePoint(out System.Windows.Point point))
            {
                var rect = element.Current.BoundingRectangle;
                if (rect == System.Windows.Rect.Empty)
                    throw Fail("Control has no clickable point.", element);
                point = new System.Windows.Point(rect.X + rect.Width / 2, rect.Y + rect.Height / 2);
            }
            return new System.Drawing.Point((int)point.X, (int)point.Y);
        }
        catch (ElementNotAvailableException)
        {
            throw Fail("Control vanished before the click.", element);
        }
    }

    public static void ClickButton(AutomationElement root, string name, TimeSpan timeout)
    {
        var button = Find(root, name, ControlType.Button, timeout);
        WaitEnabled(button, timeout);
        AssertFocus(button);
        Click(button);
    }

    // Clicks a dialog-dismissing button until the dialog actually closes,
    // re-finding and re-clicking along the way: a click swallowed by a
    // focus race must not fail the test when the next one lands.
    public static void ClickUntilClosed(AutomationElement dialog, string button, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (IsClosed(dialog))
                return;
            try
            {
                var found = Find(dialog, button, ControlType.Button, TimeSpan.FromSeconds(3));
                WaitEnabled(found, TimeSpan.FromSeconds(3));
                AssertFocus(found);
                Click(found);
            }
            catch (InvalidOperationException)
            {
            }
            Thread.Sleep(1200);
        }
        if (!IsClosed(dialog))
            throw Fail($"'{button}' did not close the dialog.", Desktop);
    }

    private static bool IsClosed(AutomationElement window)
    {
        try
        {
            _ = window.Current.ProcessId;
            return false;
        }
        catch (ElementNotAvailableException)
        {
            return true;
        }
    }

    // Brings the control's window forward before clicking: a click on an
    // inactive window only activates it. Best effort; the real click
    // follows regardless.
    public static void AssertFocus(AutomationElement element)
    {
        try
        {
            element.SetFocus();
        }
        catch (Exception ex) when (ex is ElementNotAvailableException or InvalidOperationException)
        {
        }
        Thread.Sleep(120);
    }

    // Focuses a text-capable control with a real click, clears it, and
    // types real keystrokes. Never uses ValuePattern: typing is the test.
    public static void TypeInto(AutomationElement root, string name, string text, TimeSpan timeout)
    {
        var field = Find(root, name, timeout);
        AssertFocus(field);
        Click(field);
        Thread.Sleep(120);
        NativeInput.SelectAll();
        Thread.Sleep(80);
        NativeInput.Key(NativeInput.VK_DELETE);
        Thread.Sleep(80);
        NativeInput.TypeText(text);
        Thread.Sleep(120);
    }

    // Types into the currently focused control without clicking first.
    public static void TypeRaw(string text)
    {
        NativeInput.TypeText(text);
        Thread.Sleep(120);
    }

    public static void WaitEnabled(AutomationElement element, TimeSpan timeout)
    {
        string name;
        try
        {
            name = element.Current.Name ?? "?";
        }
        catch (ElementNotAvailableException)
        {
            throw Fail("Control vanished while waiting for enabled state.", element);
        }
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (element.Current.IsEnabled)
                    return;
            }
            catch (ElementNotAvailableException)
            {
                throw Fail("Control vanished while waiting for enabled state.", element);
            }
            Thread.Sleep(150);
        }
        throw Fail($"Control '{name}' never became enabled.", element);
    }

    public static AutomationElement? TryFindByType(AutomationElement root, ControlType type)
    {
        return root.FindFirst(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, type));
    }

    public static IReadOnlyList<AutomationElement> FindAllAppWindows(int pid)
    {
        var found = Desktop.FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window));
        var list = new List<AutomationElement>();
        foreach (AutomationElement element in found)
        {
            try
            {
                if (element.Current.ProcessId == pid)
                    list.Add(element);
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return list;
    }

    // Opens a menu path with real clicks: File -> "Add password". Every
    // level is resolved as a VISIBLE menu item desktop-wide after really
    // clicking its parent: real dropdowns are popups, and the static tree
    // also carries invisible items with stale states. Activates the owner
    // first and retries each level, since a click on an inactive window
    // only activates it without opening anything.
    public static void MenuClick(AutomationElement window, params string[] path)
    {
        if (path.Length == 0)
            throw new ArgumentException("Menu path is empty.", nameof(path));
        try
        {
            window.SetFocus();
        }
        catch (ElementNotAvailableException)
        {
            throw Fail("Menu owner window is gone.", Desktop);
        }
        Thread.Sleep(250);
        for (int level = 0; level < path.Length; level++)
        {
            if (level < path.Length - 1)
                OpenSubmenu(window, path[level], path[level + 1]);
            else
            {
                var item = FindVisibleMenuItem(path[level], DefaultTimeout);
                WaitEnabled(item, DefaultTimeout);
                Click(item);
            }
        }
        Thread.Sleep(300);
    }

    // Clicks a parent menu until its child dropdown is visibly open, up
    // to three attempts: a click on an inactive window only activates it.
    // Re-asserts activation every attempt so a stolen foreground cannot
    // wedge the whole suite.
    private static void OpenSubmenu(AutomationElement owner, string parent, string child)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                owner.SetFocus();
            }
            catch (ElementNotAvailableException)
            {
                throw Fail("Menu owner window is gone.", Desktop);
            }
            catch (InvalidOperationException)
            {
            }
            Thread.Sleep(200);
            var item = FindVisibleMenuItem(parent, TimeSpan.FromSeconds(5));
            Click(item);
            Thread.Sleep(400);
            if (TryFindVisibleMenuItem(child, TimeSpan.FromSeconds(3)) is not null)
                return;
        }
        throw Fail($"Menu '{parent}' did not open '{child}'.", Desktop);
    }

    private static AutomationElement? TryFindVisibleMenuItem(string name, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var found = TryFindVisibleMenuItem(name);
            if (found is not null)
                return found;
            Thread.Sleep(200);
        }
        return null;
    }

    private static AutomationElement FindVisibleMenuItem(string name, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var found = TryFindVisibleMenuItem(name);
            if (found is not null)
                return found;
            Thread.Sleep(200);
        }
        throw Fail($"Visible menu item '{name}' not found.", Desktop);
    }

    // Prefers matches living in a popup window over matches in the static
    // menu tree, which can carry stale states; falls back to any visible
    // match when popups nest under their owner.
    private static AutomationElement? TryFindVisibleMenuItem(string name)
    {
        var candidates = Desktop.FindAll(TreeScope.Descendants, new AndCondition(
            new PropertyCondition(AutomationElement.NameProperty, name),
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.MenuItem)));
        AutomationElement? fallback = null;
        var walker = TreeWalker.ControlViewWalker;
        foreach (AutomationElement candidate in candidates)
        {
            try
            {
                if (candidate.Current.IsOffscreen)
                    continue;
                fallback ??= candidate;
                var top = candidate;
                var parent = walker.GetParent(candidate);
                while (parent is not null)
                {
                    top = parent;
                    parent = walker.GetParent(parent);
                }
                if (top.Current.ControlType == ControlType.Window &&
                    !string.Equals(top.Current.Name, "Vaultee", StringComparison.Ordinal))
                    return candidate;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return fallback;
    }

    // Selects a drop-down list entry with real clicks.
    public static void SelectComboItem(AutomationElement root, string comboName, string itemName, TimeSpan timeout)
    {
        var combo = Find(root, comboName, ControlType.ComboBox, timeout);
        Click(combo);
        Thread.Sleep(300);
        var item = Find(combo, itemName, ControlType.ListItem, timeout);
        Click(item);
        Thread.Sleep(200);
    }

    public static void CheckBox(AutomationElement root, string name, bool check, TimeSpan timeout)
    {
        var box = Find(root, name, ControlType.CheckBox, timeout);
        var toggle = (TogglePattern)box.GetCurrentPattern(TogglePattern.Pattern);
        bool on = toggle.Current.ToggleState == ToggleState.On;
        if (on != check)
            Click(box);
        Thread.Sleep(150);
    }

    // Clicks a radio button and verifies it actually selected, retrying
    // while the deadline lasts: a click swallowed by a layout shift or
    // focus race must not silently run the test down the default path.
    public static void ClickRadioButton(AutomationElement root, string name, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var radio = Find(root, name, ControlType.RadioButton, TimeSpan.FromSeconds(5));
            var select = (SelectionItemPattern)radio.GetCurrentPattern(SelectionItemPattern.Pattern);
            if (select.Current.IsSelected)
                return;
            WaitEnabled(radio, TimeSpan.FromSeconds(5));
            AssertFocus(radio);
            Click(radio);
            Thread.Sleep(400);
        }
        throw Fail($"Radio button '{name}' did not select.", root);
    }

    // Sets a ListView row checkbox through its toggle pattern: the glyph
    // is too small to hit reliably with the mouse at any DPI.
    public static void SetRowChecked(AutomationElement row, bool check)
    {
        var toggle = (TogglePattern)row.GetCurrentPattern(TogglePattern.Pattern);
        if ((toggle.Current.ToggleState == ToggleState.On) != check)
            toggle.Toggle();
        Thread.Sleep(200);
    }

    // Double-clicks a notification-area icon by tooltip prefix, opening
    // the overflow flyout if the icon is hidden. Real mouse input.
    public static void TrayDoubleClick(string prefix, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        bool overflowOpened = false;
        while (DateTime.UtcNow < deadline)
        {
            var button = FindTrayButton(prefix);
            if (button is not null)
            {
                DoubleClick(button);
                return;
            }
            if (!overflowOpened)
            {
                var chevron = FindTrayButton("Show Hidden Icons");
                if (chevron is not null)
                {
                    Click(chevron);
                    overflowOpened = true;
                }
            }
            Thread.Sleep(400);
        }
        throw Fail($"Tray icon '{prefix}…' not found.", Desktop);
    }

    public static void DoubleClick(AutomationElement element)
    {
        var point = ClickPoint(element);
        NativeInput.DoubleClick(point.X, point.Y);
    }

    private static AutomationElement? FindTrayButton(string prefix)
    {
        var buttons = Desktop.FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button));
        foreach (AutomationElement button in buttons)
        {
            try
            {
                string name = button.Current.Name ?? "";
                if (name.StartsWith(prefix, StringComparison.Ordinal))
                    return button;
            }
            catch (ElementNotAvailableException)
            {
            }
        }
        return null;
    }

    // Reads a label's visible text. For non-secret labels only; callers
    // must never pass secret fields here.
    public static string ReadLabel(AutomationElement element)
    {
        return element.Current.Name;
    }

    public static InvalidOperationException Fail(string message, AutomationElement context)
    {
        var dump = new StringBuilder();
        dump.Append(message);
        dump.AppendLine(" Control tree (names only, no values):");
        Dump(context, dump, 0);
        return new InvalidOperationException(dump.ToString());
    }

    private static void Dump(AutomationElement element, StringBuilder dump, int depth)
    {
        if (depth > 6)
            return;
        try
        {
            string name = element.Current.Name ?? "";
            if (name.Length > 80)
                name = name[..80];
            string type = "?";
            try
            {
                type = element.Current.ControlType?.ProgrammaticName?.Split('.').LastOrDefault() ?? "?";
            }
            catch (ElementNotAvailableException)
            {
            }
            dump.Append(' ', depth * 2).Append(type).Append(" '").Append(name).AppendLine("'");
            var children = element.FindAll(TreeScope.Children, Condition.TrueCondition);
            int count = 0;
            foreach (AutomationElement child in children)
            {
                if (++count > 40)
                    break;
                Dump(child, dump, depth + 1);
            }
        }
        catch (Exception ex) when (ex is ElementNotAvailableException or InvalidOperationException or NullReferenceException)
        {
            dump.Append(' ', depth * 2).AppendLine("<unavailable>");
        }
    }
}
