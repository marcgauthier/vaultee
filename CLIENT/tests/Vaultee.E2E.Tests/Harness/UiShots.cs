using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Automation;

namespace Vaultee.E2E.Tests.Harness;

// Window captures for visual verification of dialog layout (DPI fit,
// clipped buttons). Saved under %TEMP%\vaultee-e2e-shots, outside
// TempRoot so they survive CleanupTemp.
internal static class UiShots
{
    public static string Capture(AutomationElement window, string name)
    {
        var rect = window.Current.BoundingRectangle;
        int x = Math.Max(0, (int)rect.X);
        int y = Math.Max(0, (int)rect.Y);
        int w = Math.Max(1, (int)rect.Width);
        int h = Math.Max(1, (int)rect.Height);
        string dir = Path.Combine(Path.GetTempPath(), "vaultee-e2e-shots");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, $"{DateTime.Now:yyyyMMdd-HHmmss}-{name}.png");
        using var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
            g.CopyFromScreen(x, y, 0, 0, new Size(w, h), CopyPixelOperation.SourceCopy);
        bmp.Save(path, ImageFormat.Png);
        Console.WriteLine($"SHOT {path}");
        return path;
    }

    static UiShots()
    {
        // UIA reports physical pixels; capture in the same space so the
        // grab matches the window rect above 100% DPI.
        try { _ = SetProcessDpiAwarenessContext(new IntPtr(-4)); }
        catch { }
    }

    [DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);
}
