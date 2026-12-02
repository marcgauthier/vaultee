using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace Vaultee.Forms;

// Native controls retain keyboard navigation, focus cues, DPI scaling and accessibility.
internal static class FormAppearance
{
    internal static readonly Color Background = Color.FromArgb(16, 23, 34);
    internal static readonly Color Ink = Color.FromArgb(233, 238, 247);
    internal static readonly Color Muted = Color.FromArgb(175, 189, 209);
    internal static readonly Color Accent = Color.FromArgb(40, 104, 214);

    internal static readonly Color Surface = Color.FromArgb(28, 38, 53);
    internal static readonly Color Input = Color.FromArgb(18, 28, 42);
    internal static readonly Color Alternate = Color.FromArgb(32, 45, 63);
    private static readonly Color Border = Color.FromArgb(66, 84, 109);
    private static readonly Color Hover = Color.FromArgb(46, 62, 85);

    internal static void Initialize(Form form)
    {
        var font = new Font("Segoe UI", 10f);
        var compactFont = new Font(font.FontFamily, 9f);
        var appIcon = CreateAppIcon();
        form.Font = font;
        form.Icon = appIcon;
        form.Disposed += (_, _) => { appIcon.Dispose(); compactFont.Dispose(); font.Dispose(); };
        form.HandleCreated += (_, _) => StyleTitleBar(form);
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.StartPosition = FormStartPosition.CenterParent;
        if (!SystemInformation.HighContrast)
        {
            form.BackColor = Background;
            form.ForeColor = Ink;
        }
        form.Load += (_, _) =>
        {
            Apply(form, compactFont);
            if (form is not MainForm)
            {
                form.MinimumSize = form.Size;
                var buttons = Descendants(form).OfType<Button>().ToArray();
                form.CancelButton = buttons.FirstOrDefault(b => b.DialogResult == DialogResult.Cancel || b.Text == "Close");
                form.AcceptButton = buttons.FirstOrDefault(b => b.Text is "OK" or "Save" or "Use" or "Unlock vault" or "Install");
            }
        };
    }

    private static IEnumerable<Control> Descendants(Control parent)
        => parent.Controls.Cast<Control>().SelectMany(c => new[] { c }.Concat(Descendants(c)));

    private static void Apply(Control parent, Font compactFont)
    {
        foreach (Control control in parent.Controls)
        {
            switch (control)
            {
                case Button button:
                    bool compact = button.Name == "InlineAction";
                    button.AutoSize = !compact;
                    if (compact)
                    {
                        button.Font = compactFont;
                        button.Width = Math.Max(button.Width, TextRenderer.MeasureText(button.Text, compactFont).Width + 12);
                        button.Height = 30;
                    }
                    button.MinimumSize = compact ? new Size(58, 28) : new Size(96, 36);
                    button.Padding = compact ? new Padding(5, 1, 5, 1) : new Padding(10, 4, 10, 4);
                    button.Margin = compact ? new Padding(6, 4, 0, 12) : new Padding(4);
                    if (!SystemInformation.HighContrast)
                    {
                        bool primary = button.Name == "PrimaryAction" || button.Text is "OK" or "Save" or "Use" or "Create vault";
                        button.FlatStyle = FlatStyle.Flat;
                        button.FlatAppearance.BorderSize = 1;
                        button.FlatAppearance.BorderColor = primary ? Accent : Border;
                        button.BackColor = primary ? Accent : Surface;
                        button.ForeColor = primary ? Color.White : Ink;
                        button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(32, 91, 189) : Hover;
                        button.FlatAppearance.MouseDownBackColor = primary ? Color.FromArgb(23, 72, 150) : Alternate;
                        button.UseVisualStyleBackColor = false;
                    }
                    break;
                case TextBox box:
                    box.Margin = new Padding(0, 4, 0, 12);
                    if (!box.Multiline) box.MinimumSize = new Size(0, 28);
                    if (!SystemInformation.HighContrast)
                    {
                        box.BackColor = box.ReadOnly ? Surface : Input;
                        box.ForeColor = Ink;
                        box.BorderStyle = BorderStyle.FixedSingle;
                    }
                    break;
                case ComboBox combo:
                    combo.Margin = new Padding(0, 4, 0, 12);
                    combo.DropDownWidth = Math.Max(combo.Width, 480);
                    if (!SystemInformation.HighContrast)
                    {
                        combo.BackColor = Input; combo.ForeColor = Ink; combo.FlatStyle = FlatStyle.Flat;
                    }
                    break;
                case NumericUpDown number:
                    number.Margin = new Padding(0, 4, 0, 12);
                    number.MinimumSize = new Size(90, 28);
                    if (!SystemInformation.HighContrast) { number.BackColor = Input; number.ForeColor = Ink; }
                    break;
                case ToolStrip strip:
                    StyleMenu(strip);
                    break;
                case Label label:
                    label.Margin = new Padding(0, 7, 12, 10);
                    break;
                case CheckBox check:
                    check.Margin = new Padding(4, 9, 12, 9);
                    if (!SystemInformation.HighContrast) check.UseVisualStyleBackColor = false;
                    break;
            }
            Apply(control, compactFont);
        }
    }


    internal static Color RowBackground(int index) => SystemInformation.HighContrast
        ? SystemColors.Window : index % 2 == 0 ? Surface : Alternate;

    internal static void StyleList(ListView list)
    {
        if (SystemInformation.HighContrast) return;
        list.BackColor = Surface;
        list.ForeColor = Ink;
        list.OwnerDraw = true;
        list.DrawColumnHeader += (_, e) =>
        {
            using var brush = new SolidBrush(Surface);
            using var border = new Pen(Border);
            e.Graphics.FillRectangle(brush, e.Bounds);
            e.Graphics.DrawLine(border, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
            var textBounds = Rectangle.Inflate(e.Bounds, -8, 0);
            TextRenderer.DrawText(e.Graphics, e.Header?.Text ?? "", list.Font, textBounds, Muted,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        };
        list.DrawItem += (_, e) => e.DrawDefault = true;
        list.DrawSubItem += (_, e) => e.DrawDefault = true;
    }

    internal static void StyleTree(TreeView tree)
    {
        if (SystemInformation.HighContrast) return;
        tree.BackColor = Surface;
        tree.ForeColor = Ink;
        tree.BorderStyle = BorderStyle.None;
    }

    internal static void StyleMenu(ToolStrip strip)
    {
        if (SystemInformation.HighContrast) return;
        strip.BackColor = Background;
        strip.ForeColor = Ink;
        strip.Renderer = new DarkMenuRenderer();
        foreach (ToolStripItem item in strip.Items)
        {
            item.ForeColor = Ink;
            if (item is ToolStripMenuItem menu && menu.HasDropDownItems) StyleMenu(menu.DropDown);
        }
    }

    private sealed class DarkMenuRenderer() : ToolStripProfessionalRenderer(new DarkColors())
    {
        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = e.Item?.Enabled == false ? Muted : Ink;
            base.OnRenderArrow(e);
        }
        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = e.Item.Enabled ? Ink : Muted;
            base.OnRenderItemText(e);
        }
    }
    private sealed class DarkColors : ProfessionalColorTable
    {
        internal DarkColors() { UseSystemColors = false; }
        public override Color MenuStripGradientBegin => Background;
        public override Color MenuStripGradientEnd => Background;
        public override Color ToolStripDropDownBackground => Surface;
        public override Color ImageMarginGradientBegin => Surface;
        public override Color ImageMarginGradientMiddle => Surface;
        public override Color ImageMarginGradientEnd => Surface;
        public override Color MenuItemSelected => Hover;
        public override Color MenuItemBorder => Border;
        public override Color MenuBorder => Border;
        public override Color MenuItemSelectedGradientBegin => Hover;
        public override Color MenuItemSelectedGradientEnd => Hover;
        public override Color MenuItemPressedGradientBegin => Surface;
        public override Color MenuItemPressedGradientMiddle => Surface;
        public override Color MenuItemPressedGradientEnd => Surface;
        public override Color SeparatorDark => Border;
        public override Color SeparatorLight => Surface;
        public override Color CheckBackground => Surface;
        public override Color CheckSelectedBackground => Hover;
        public override Color CheckPressedBackground => Alternate;
    }

    // Only window-frame colors change; capture exclusion is owned by SecretForm.
    private static void StyleTitleBar(Form form)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)) return;
        int dark = SystemInformation.HighContrast ? 0 : 1;
        int caption = SystemInformation.HighContrast ? -1 : ColorRef(Background);
        int text = SystemInformation.HighContrast ? -1 : ColorRef(Ink);
        _ = DwmSetWindowAttribute(form.Handle, 20, ref dark, sizeof(int));
        _ = DwmSetWindowAttribute(form.Handle, 35, ref caption, sizeof(int));
        _ = DwmSetWindowAttribute(form.Handle, 36, ref text, sizeof(int));
    }
    private static int ColorRef(Color color) => color.R | (color.G << 8) | (color.B << 16);
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr window, uint attribute, ref int value, int size);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    internal static Icon CreateAppIcon(int size = 32)
    {
        using var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.Clear(Color.Transparent);

            float s = size / 32f;
            using var path = new GraphicsPath();
            path.AddPolygon(new[]
            {
                new PointF(16.0f * s, 1.5f * s),
                new PointF(29.5f * s, 5.5f * s),
                new PointF(28.0f * s, 19.5f * s),
                new PointF(16.0f * s, 30.5f * s),
                new PointF(4.0f * s, 19.5f * s),
                new PointF(2.5f * s, 5.5f * s)
            });
            using var bgBrush = new SolidBrush(Background);
            using var borderPen = new Pen(Color.FromArgb(30, 144, 255), 2.2f * s) { LineJoin = LineJoin.Round };
            g.FillPath(bgBrush, path);
            g.DrawPath(borderPen, path);

            using var whiteBrush = new SolidBrush(Color.FromArgb(240, 245, 252));
            using var blueBrush = new SolidBrush(Color.FromArgb(24, 152, 255));
            g.FillPolygon(whiteBrush, new[]
            {
                new PointF(7.2f * s, 8.2f * s),
                new PointF(11.8f * s, 8.2f * s),
                new PointF(16.0f * s, 19.8f * s),
                new PointF(18.2f * s, 14.2f * s),
                new PointF(21.2f * s, 17.2f * s),
                new PointF(16.0f * s, 25.5f * s)
            });
            g.FillPolygon(blueBrush, new[]
            {
                new PointF(20.2f * s, 8.2f * s),
                new PointF(25.0f * s, 8.2f * s),
                new PointF(21.4f * s, 16.4f * s),
                new PointF(17.6f * s, 13.6f * s)
            });
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    internal static Image LoadLogo()
    {
        using var stream = typeof(FormAppearance).Assembly.GetManifestResourceStream("Vaultee.vaultee.jpg")
            ?? throw new InvalidOperationException("Missing embedded Vaultee logo resource.");
        using var source = Image.FromStream(stream);
        return new Bitmap(source);
    }

    internal static PictureBox CreateLogoBox(Form owner, Size size)
    {
        var image = LoadLogo();
        owner.Disposed += (_, _) => image.Dispose();
        return new PictureBox
        {
            Name = "VaulteeLogo",
            AccessibleName = "Vaultee",
            Image = image,
            Size = size,
            MinimumSize = size,
            MaximumSize = size,
            SizeMode = PictureBoxSizeMode.Zoom,
            BackColor = Color.Transparent,
            TabStop = false
        };
    }

    internal static FlowLayoutPanel Actions() => new()
    {
        Dock = DockStyle.Fill,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        FlowDirection = FlowDirection.RightToLeft,
        WrapContents = true,
        Margin = new Padding(0, 12, 0, 0)
    };

    internal static void Heading(Form form, string title, string subtitle)
    {
        var header = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true,
            ColumnCount = 1, Padding = new Padding(24, 14, 24, 8) };
        var titleFont = new Font(form.Font.FontFamily, 18, FontStyle.Bold);
        form.Disposed += (_, _) => titleFont.Dispose();
        header.Controls.Add(new Label { Text = title, Font = titleFont, AutoSize = true,
            Margin = Padding.Empty, MaximumSize = new Size(Math.Max(300, form.ClientSize.Width - 64), 0) });
        header.Controls.Add(new Label { Text = subtitle, AutoSize = true,
            MaximumSize = new Size(Math.Max(300, form.ClientSize.Width - 64), 0),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : Muted });
        form.Controls.Add(header);
    }
}
