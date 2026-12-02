using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Vaultee.Core.Crypto;

namespace Vaultee.Forms;

// The window and accessibility objects never hold the digits. Paint only masks.
internal sealed class SecurePinField : Control
{
    private SecretBuffer? _digits;
    private readonly CancellationToken _lifetime;
    private int _length, _caret, _anchor;

    internal SecurePinField(CancellationToken lifetime)
    {
        _lifetime = lifetime;
        SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.Selectable, true);
        TabStop = true;
        ImeMode = ImeMode.Disable;
        MinimumSize = new Size(0, 28);
        Margin = new Padding(0, 4, 0, 12);
        Cursor = Cursors.IBeam;
    }

    [AllowNull]
    public override string Text
    {
        get => "";
        set { }
    }

    private ReadOnlySpan<byte> Digits => _digits is null ? [] : _digits.Span[.._length];
    private int SelectionStart => Math.Min(_caret, _anchor);
    private int SelectionEnd => Math.Max(_caret, _anchor);
    internal bool IsComplete => _length == RecordPin.Length;
    internal bool Matches(SecurePinField other) => CryptographicOperations.FixedTimeEquals(Digits, other.Digits);

    // Fired on the UI thread whenever typing completes all six digits.
    internal event EventHandler? Completed;

    internal SecretBuffer TakePin()
    {
        RecordPin.ValidatePin(Digits);
        var pin = _digits!;
        _digits = null;
        _length = _caret = _anchor = 0;
        return pin;
    }

    internal void Clear()
    {
        _digits?.Dispose();
        _digits = null;
        _length = _caret = _anchor = 0;
        Invalidate();
    }

    protected override bool IsInputKey(Keys keyData) => (keyData & Keys.KeyCode) is Keys.Left or Keys.Right
        or Keys.Home or Keys.End or Keys.Back or Keys.Delete || base.IsInputKey(keyData);

    protected override void OnKeyDown(KeyEventArgs e)
    {
        if (e.Control)
        {
            if (e.KeyCode == Keys.A && !e.Alt)
            {
                _anchor = 0;
                _caret = _length;
                Invalidate();
            }
            e.SuppressKeyPress = true;
            return;
        }
        if (e.Alt)
            return;

        switch (e.KeyCode)
        {
            case Keys.Left:
                MoveCaret(!e.Shift && _anchor != _caret ? SelectionStart : _caret - 1, e.Shift);
                break;
            case Keys.Right:
                MoveCaret(!e.Shift && _anchor != _caret ? SelectionEnd : _caret + 1, e.Shift);
                break;
            case Keys.Home:
                MoveCaret(0, e.Shift);
                break;
            case Keys.End:
                MoveCaret(_length, e.Shift);
                break;
            case Keys.Back:
                Remove(SelectionStart == SelectionEnd ? Math.Max(0, _caret - 1) : SelectionStart, SelectionEnd);
                break;
            case Keys.Delete when !e.Shift:
                Remove(SelectionStart, SelectionStart == SelectionEnd ? Math.Min(_length, _caret + 1) : SelectionEnd);
                break;
            case Keys.Delete: // Shift+Delete is a clipboard shortcut.
            case Keys.Insert:
                break;
            default:
                base.OnKeyDown(e);
                return;
        }
        e.SuppressKeyPress = true;
    }

    protected override void OnKeyPress(KeyPressEventArgs e)
    {
        e.Handled = true;
        if (_lifetime.IsCancellationRequested || e.KeyChar is < '0' or > '9' ||
            (_length == RecordPin.Length && _anchor == _caret))
            return;

        Remove(SelectionStart, SelectionEnd);
        _digits ??= new SecretBuffer(RecordPin.Length);
        var bytes = _digits.Span;
        bytes.Slice(_caret, _length - _caret).CopyTo(bytes[(_caret + 1)..]);
        bytes[_caret] = (byte)e.KeyChar;
        _length++;
        MoveCaret(_caret + 1, false);
        if (_length == RecordPin.Length)
            Completed?.Invoke(this, EventArgs.Empty);
    }

    private void Remove(int start, int end)
    {
        if (start == end || _digits is null)
            return;
        var bytes = _digits.Span;
        bytes[end.._length].CopyTo(bytes[start..]);
        int newLength = _length - (end - start);
        CryptographicOperations.ZeroMemory(bytes[newLength.._length]);
        _length = newLength;
        if (_length == 0)
            Clear();
        else
            MoveCaret(start, false);
    }

    private void MoveCaret(int offset, bool extendSelection)
    {
        _caret = Math.Clamp(offset, 0, _length);
        if (!extendSelection)
            _anchor = _caret;
        Invalidate();
    }

    private int CellWidth => Math.Max(10, Font.Height);
    private int LeftInset => Math.Max(4, Font.Height / 3);
    private int PositionAt(int x) => (x - LeftInset + CellWidth / 2) / CellWidth;

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left)
            return;
        Focus();
        MoveCaret(PositionAt(e.X), (ModifierKeys & Keys.Shift) != 0);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (Capture && e.Button == MouseButtons.Left)
            MoveCaret(PositionAt(e.X), true);
    }

    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        bool highContrast = SystemInformation.HighContrast;
        Color ink = highContrast ? SystemColors.WindowText : FormAppearance.Ink;
        e.Graphics.Clear(highContrast ? SystemColors.Window : FormAppearance.Input);
        ControlPaint.DrawBorder(e.Graphics, ClientRectangle, Focused ? SystemColors.Highlight :
            (highContrast ? SystemColors.WindowText : SystemColors.ControlDark), ButtonBorderStyle.Solid);
        for (int i = 0; i < _length; i++)
        {
            var cell = new Rectangle(LeftInset + i * CellWidth, 2, CellWidth, Math.Max(0, Height - 4));
            bool selected = Focused && i >= SelectionStart && i < SelectionEnd;
            if (selected)
                e.Graphics.FillRectangle(SystemBrushes.Highlight, cell);
            TextRenderer.DrawText(e.Graphics, "●", Font, cell, selected ? SystemColors.HighlightText : ink,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
        }
        if (Focused)
        {
            using var pen = new Pen(ink);
            int x = LeftInset + _caret * CellWidth;
            e.Graphics.DrawLine(pen, x, 4, x, Height - 5);
        }
    }

    protected override void WndProc(ref Message m)
    {
        const int SetText = 0x000C, ReplaceSelection = 0x00C2, ContextMenu = 0x007B;
        const int Cut = 0x0300, Copy = 0x0301, Paste = 0x0302, ClearText = 0x0303, Undo = 0x0304;
        if (m.Msg is SetText or ReplaceSelection or ContextMenu or Cut or Copy or Paste or ClearText or Undo)
            return;
        base.WndProc(ref m);
    }

    protected override AccessibleObject CreateAccessibilityInstance() => new PinAccessibleObject(this);

    private sealed class PinAccessibleObject(SecurePinField owner) : ControlAccessibleObject(owner)
    {
        public override AccessibleRole Role => AccessibleRole.Text;
        public override AccessibleStates State => base.State | AccessibleStates.Protected;
        public override string? Value { get => null; set { } }
    }

    protected override void OnHandleDestroyed(EventArgs e)
    {
        Clear();
        base.OnHandleDestroyed(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            Clear();
        base.Dispose(disposing);
    }
}
