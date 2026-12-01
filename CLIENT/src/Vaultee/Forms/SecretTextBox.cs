namespace Vaultee.Forms;

// The explicit Copy buttons use ClipboardService. Never let the native edit
// control publish plaintext independently of that service's clipboard owner.
internal sealed class SecretTextBox : TextBox
{
    public SecretTextBox() => ShortcutsEnabled = false;

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        switch (keyData)
        {
            case Keys.Control | Keys.A:
                SelectAll();
                return true;
            case Keys.Control | Keys.V:
            case Keys.Shift | Keys.Insert:
                if (!ReadOnly) Paste();
                return true;
            case Keys.Control | Keys.C:
            case Keys.Control | Keys.X:
            case Keys.Control | Keys.Insert:
            case Keys.Shift | Keys.Delete:
                return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    protected override void WndProc(ref Message m)
    {
        const int WmCut = 0x0300, WmCopy = 0x0301, WmContextMenu = 0x007b;
        const int WmChar = 0x0102;
        if (m.Msg is WmCut or WmCopy or WmContextMenu ||
            (m.Msg == WmChar && (m.WParam == 3 || m.WParam == 24))) // Ctrl+C / Ctrl+X
            return;
        base.WndProc(ref m);
    }
}
