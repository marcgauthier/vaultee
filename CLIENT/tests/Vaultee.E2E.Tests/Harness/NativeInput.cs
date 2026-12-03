using System.Runtime.InteropServices;

namespace Vaultee.E2E.Tests.Harness;

// Real OS-level keyboard and mouse input via SendInput. No test hooks, no
// ValuePattern writes: the application under test receives genuine input
// exactly like a user typing and clicking. Unicode keystrokes keep tests
// independent of the machine's keyboard layout.
internal static class NativeInput
{
    public const ushort VK_RETURN = 0x0D;
    public const ushort VK_ESCAPE = 0x1B;
    public const ushort VK_TAB = 0x09;
    public const ushort VK_SPACE = 0x20;
    public const ushort VK_LEFT = 0x25;
    public const ushort VK_UP = 0x26;
    public const ushort VK_RIGHT = 0x27;
    public const ushort VK_DOWN = 0x28;
    public const ushort VK_DELETE = 0x2E;
    public const ushort VK_HOME = 0x24;
    public const ushort VK_END = 0x23;
    public const ushort VK_CONTROL = 0x11;
    public const ushort VK_SHIFT = 0x10;
    public const ushort VK_MENU = 0x12;
    public const ushort VK_F4 = 0x73;
    public const ushort VK_A = 0x41;

    private const int INPUT_KEYBOARD = 1;
    private const uint KEYEVENTF_KEYUP = 0x0002;
    private const uint KEYEVENTF_UNICODE = 0x0004;
    private const uint MOUSEEVENTF_MOVE = 0x0001;
    private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    private const uint MOUSEEVENTF_LEFTUP = 0x0004;
    private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    private const uint MOUSEEVENTF_ABSOLUTE = 0x8000;
    private const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;
    private const int SM_XVIRTUALSCREEN = 76;
    private const int SM_YVIRTUALSCREEN = 77;
    private const int SM_CXVIRTUALSCREEN = 78;
    private const int SM_CYVIRTUALSCREEN = 79;

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {
        public int Type;
        public InputUnion U;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT Mi;
        [FieldOffset(0)] public KEYBDINPUT Ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int Dx;
        public int Dy;
        public uint MouseData;
        public uint DwFlags;
        public uint Time;
        public UIntPtr DwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort WVk;
        public ushort WScan;
        public uint DwFlags;
        public uint Time;
        public UIntPtr DwExtraInfo;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint nInputs,
        [MarshalAs(UnmanagedType.LPArray), In] INPUT[] pInputs, int cbSize);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex,
        IntPtr pvInfo, int nLength, out int lpnLengthNeeded);

    private static void Send(INPUT[] inputs)
    {
        uint sent = SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<INPUT>());
        if (sent != inputs.Length)
            throw new InvalidOperationException($"SendInput delivered {sent} of {inputs.Length} inputs (Win32 {Marshal.GetLastWin32Error()}).");
    }

    private static INPUT KeyInput(ushort vk, char unicode, bool up)
    {
        return new INPUT
        {
            Type = INPUT_KEYBOARD,
            U = new InputUnion
            {
                Ki = new KEYBDINPUT
                {
                    WVk = vk,
                    WScan = (ushort)unicode,
                    DwFlags = (vk == 0 ? KEYEVENTF_UNICODE : 0) | (up ? KEYEVENTF_KEYUP : 0),
                }
            }
        };
    }

    // Types printable text as real Unicode keystrokes. '\n' presses Enter.
    public static void TypeText(string text, int perCharMs = 12)
    {
        foreach (char ch in text)
        {
            if (ch == '\r')
                continue;
            if (ch == '\n')
            {
                Key(VK_RETURN);
                continue;
            }
            Send([KeyInput(0, ch, up: false), KeyInput(0, ch, up: true)]);
            if (perCharMs > 0)
                Thread.Sleep(perCharMs);
        }
    }

    public static void Key(ushort virtualKey)
    {
        Send([KeyInput(virtualKey, '\0', up: false), KeyInput(virtualKey, '\0', up: true)]);
        Thread.Sleep(30);
    }

    public static void KeyDown(ushort virtualKey)
    {
        Send([KeyInput(virtualKey, '\0', up: false)]);
        Thread.Sleep(20);
    }

    public static void KeyUp(ushort virtualKey)
    {
        Send([KeyInput(virtualKey, '\0', up: true)]);
        Thread.Sleep(20);
    }

    public static void SelectAll()
    {
        KeyDown(VK_CONTROL);
        try { Key(VK_A); }
        finally { KeyUp(VK_CONTROL); }
    }

    public static void ShiftTab()
    {
        KeyDown(VK_SHIFT);
        try { Key(VK_TAB); }
        finally { KeyUp(VK_SHIFT); }
    }

    private static INPUT MouseInput(int x, int y, uint flags)
    {
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        int nx = (int)Math.Round((x - vx) * 65535.0 / Math.Max(1, vw - 1));
        int ny = (int)Math.Round((y - vy) * 65535.0 / Math.Max(1, vh - 1));
        return new INPUT
        {
            Type = 0,
            U = new InputUnion
            {
                Mi = new MOUSEINPUT { Dx = nx, Dy = ny, DwFlags = flags | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK }
            }
        };
    }

    public static void LeftClick(int x, int y)
    {
        Send([MouseInput(x, y, MOUSEEVENTF_MOVE)]);
        Thread.Sleep(60);
        Send([MouseInput(x, y, MOUSEEVENTF_LEFTDOWN)]);
        Thread.Sleep(40);
        Send([MouseInput(x, y, MOUSEEVENTF_LEFTUP)]);
        Thread.Sleep(120);
    }

    public static void RightClick(int x, int y)
    {
        Send([MouseInput(x, y, MOUSEEVENTF_MOVE)]);
        Thread.Sleep(60);
        Send([MouseInput(x, y, MOUSEEVENTF_RIGHTDOWN)]);
        Thread.Sleep(40);
        Send([MouseInput(x, y, MOUSEEVENTF_RIGHTUP)]);
        Thread.Sleep(150);
    }

    public static void DoubleClick(int x, int y)
    {
        LeftClick(x, y);
        Thread.Sleep(80);
        LeftClick(x, y);
    }

    // True when the calling session is on the interactive Default desktop.
    // A locked session or screensaver fails this preflight instead of
    // producing flakes halfway through the suite.
    public static bool IsInteractiveDesktop()
    {
        IntPtr desktop = OpenInputDesktop(0, false, 0x0001);
        if (desktop == IntPtr.Zero)
            return false;
        try
        {
            GetUserObjectInformation(desktop, 2, IntPtr.Zero, 0, out int needed);
            if (needed <= 0 || needed > 256)
                return false;
            IntPtr buffer = Marshal.AllocHGlobal(needed);
            try
            {
                if (!GetUserObjectInformation(desktop, 2, buffer, needed, out _))
                    return false;
                return Marshal.PtrToStringUni(buffer) == "Default";
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            CloseDesktop(desktop);
        }
    }
}
