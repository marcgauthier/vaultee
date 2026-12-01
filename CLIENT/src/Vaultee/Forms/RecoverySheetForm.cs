using System.Drawing;
using System.Drawing.Printing;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using Vaultee.Core.Crypto;
using Vaultee.Services;

namespace Vaultee.Forms;

// One-time vault recovery sheet: the 12 numbered words plus a fixed
// Version 7-M QR of the phrase for scanning onto a new device. The
// window is capture-excluded and wiped on session lock like every
// secret form; managed strings cannot be zeroized, so the sheet must
// not be screenshotted or left open. Print goes to the user's chosen
// printer only — nothing is written to disk by this form.
public sealed class RecoverySheetForm : SecretForm
{
    private const int QuietModules = 4;
    private const int ModulePixels = 6;

    private readonly string _phrase;
    private readonly Label _lblWords = new() { AutoSize = true, Font = new Font(FontFamily.GenericMonospace, 11) };
    private readonly PictureBox _picQr = new() { SizeMode = PictureBoxSizeMode.CenterImage };
    private readonly Label _lblWarn = new() { AutoSize = true, MaximumSize = new Size(550, 0) };

    public RecoverySheetForm(string phrase)
    {
        FormAppearance.Initialize(this);
        ArgumentException.ThrowIfNullOrEmpty(phrase);
        _phrase = phrase;
        _ = Handle; // Capture exclusion must succeed before showing secret controls.
        Text = "Vault recovery sheet";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(608, 620);
        MinimizeBox = false;
        MaximizeBox = false;

        string[] words = phrase.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var numbered = new StringBuilder();
        for (int i = 0; i < words.Length; i++)
        {
            numbered.Append(i + 1).Append(". ").AppendLine(words[i]);
        }
        _lblWords.Text = numbered.ToString();
        _picQr.Image = RenderQr(phrase);
        _picQr.Width = _picQr.Image.Width;
        _picQr.Height = _picQr.Image.Height;
        _lblWarn.Text = "These words, the matching smart card or recovery private key, and each record PIN are required on a new device. " +
            "Store this sheet where only you can reach it. A lost sheet matters only if every " +
            "device copy is also gone — but without any copy, the records stay sealed forever.";

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            Padding = new Padding(24, 12, 24, 20),
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.AutoScroll = true;
        _picQr.Dock = DockStyle.Fill;
        _picQr.MinimumSize = new Size(_picQr.Image.Width, _picQr.Image.Height);
        grid.Controls.Add(_lblWords, 0, 0);
        grid.Controls.Add(_picQr, 1, 0);
        grid.Controls.Add(_lblWarn, 0, 1);
        grid.SetColumnSpan(_lblWarn, 2);

        var bottom = FormAppearance.Actions();
        bottom.Dock = DockStyle.Bottom;
        bottom.Padding = new Padding(20, 8, 20, 16);
        var btnClose = new Button { Text = "Close", DialogResult = DialogResult.OK, Width = 90 };
        var btnPrint = new Button { Text = "Print…", Width = 90 };
        btnPrint.Click += OnPrint;
        bottom.Controls.Add(btnClose);
        bottom.Controls.Add(btnPrint);

        Controls.Add(grid);
        Controls.Add(bottom);
        FormAppearance.Heading(this, "Your recovery phrase", "Keep a private copy somewhere safe.");
    }

    // Renders the fixed 45x45 matrix with a 4-module quiet zone. Dark
    // modules are painted from the oracle-proven encoder output.
    internal static Bitmap RenderQr(string phrase)
    {
        byte[] payload = Encoding.UTF8.GetBytes(phrase);
        try
        {
            bool[,] matrix = VaultQr.Encode(payload);
            int modules = VaultQr.Size + (2 * QuietModules);
            var bitmap = new Bitmap(modules * ModulePixels, modules * ModulePixels);
            try
            {
                using (Graphics g = Graphics.FromImage(bitmap))
                {
                    g.Clear(Color.White);
                    for (int y = 0; y < VaultQr.Size; y++)
                    {
                        for (int x = 0; x < VaultQr.Size; x++)
                        {
                            if (matrix[y, x])
                            {
                                g.FillRectangle(
                                    Brushes.Black,
                                    (x + QuietModules) * ModulePixels,
                                    (y + QuietModules) * ModulePixels,
                                    ModulePixels,
                                    ModulePixels);
                            }
                        }
                    }
                }
                return bitmap;
            }
            catch
            {
                bitmap.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private void OnPrint(object? sender, EventArgs e)
    {
        SessionSecurity.RequireUnlocked();
        using var doc = new PrintDocument();
        doc.DocumentName = "Vaultee recovery sheet";
        string[] words = _phrase.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        doc.PrintPage += (_, args) =>
        {
            Graphics g = args.Graphics!;
            float y = args.MarginBounds.Top;
            using var title = new Font(FontFamily.GenericSansSerif, 16, FontStyle.Bold);
            using var body = new Font(FontFamily.GenericMonospace, 12);
            using var small = new Font(FontFamily.GenericSansSerif, 9);
            g.DrawString("Vaultee vault recovery sheet", title, Brushes.Black, args.MarginBounds.Left, y);
            y += 40;
            for (int i = 0; i < words.Length; i++)
            {
                g.DrawString($"{i + 1}. {words[i]}", body, Brushes.Black, args.MarginBounds.Left, y);
                y += 20;
            }
            y += 12;
            using (Bitmap qr = RenderQr(_phrase))
            {
                int size = Math.Min(280, args.MarginBounds.Width);
                g.DrawImage(qr, args.MarginBounds.Left, y, size, size);
                y += size + 12;
            }
            var wrap = new RectangleF(args.MarginBounds.Left, y, args.MarginBounds.Width, args.MarginBounds.Bottom - y);
            g.DrawString(_lblWarn.Text, small, Brushes.Black, wrap);
            args.HasMorePages = false;
        };
        using var dialog = new PrintDialog { Document = doc, UseEXDialog = true };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            doc.Print();
        }
    }

    protected override void ClearSecretControls()
    {
        _lblWords.Text = "";
        if (_picQr.Image is not null)
        {
            _picQr.Image.Dispose();
            _picQr.Image = null;
        }
    }
}
