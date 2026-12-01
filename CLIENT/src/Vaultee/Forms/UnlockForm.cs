using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Certificates;
using Vaultee.Services;

namespace Vaultee.Forms;

// Login window shown on first show and when restoring a locked vault; never holds vault metadata or secrets.
public sealed class UnlockForm : Form
{
    internal const string CopyrightText = "Copyright (c) Marc Gauthier 2026";
    internal const string RepositoryUrl = "https://github.com/marcgauthier/vaultee";
    internal const string RepositoryDisplay = "github.com/marcgauthier/vaultee";
    internal const string LicenseText =
        "This program is free software: you can redistribute it and/or modify it under the terms of the " +
        "GNU General Public License as published by the Free Software Foundation, either version 3 of the " +
        "License, or (at your option) any later version. This program is distributed in the hope that it " +
        "will be useful, but WITHOUT ANY WARRANTY.";


    private readonly AppController controller;
    private readonly ComboBox encBox;
    private readonly ComboBox signBox;
    private readonly Label prompt;
    private bool allowClose;

    public UnlockForm(AppController controller, Action<string?, string?> onUnlock)
    {
        FormAppearance.Initialize(this);
        this.controller = controller;
        Text = "Vaultee — Login";
        ClientSize = new Size(448, 585);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 6,
            Padding = new Padding(24, 18, 24, 14)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var logo = FormAppearance.CreateLogoBox(this, new Size(270, 90));
        logo.Anchor = AnchorStyles.None;
        logo.Margin = new Padding(0, 0, 0, 10);
        layout.Controls.Add(logo, 0, 0);

        prompt = new Label
        {
            Text = "Insert your card, confirm your certificates, and choose Unlock vault to continue.",
            AutoSize = true,
            TextAlign = ContentAlignment.MiddleCenter,
            Anchor = AnchorStyles.None,
            MaximumSize = new Size(390, 0),
            Margin = new Padding(0, 0, 0, 10),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        layout.Controls.Add(prompt, 0, 1);

        var certGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 4,
            Margin = new Padding(0, 2, 0, 8)
        };
        certGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int row = 0; row < 4; row++)
            certGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        encBox = CreateCertCombo("Encryption certificate", "LoginEncCert");
        signBox = CreateCertCombo("Signing certificate", "LoginSignCert");
        certGrid.Controls.Add(new Label { Text = "Encryption certificate", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        certGrid.Controls.Add(encBox, 0, 1);
        certGrid.Controls.Add(new Label { Text = "Signing certificate", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 2);
        certGrid.Controls.Add(signBox, 0, 3);
        layout.Controls.Add(certGrid, 0, 2);

        var buttonRow = new FlowLayoutPanel
        {
            AutoSize = true,
            Anchor = AnchorStyles.None,
            WrapContents = false,
            Margin = new Padding(0, 2, 0, 12)
        };
        var refreshButton = new Button
        {
            Text = "Refresh certificates",
            AutoSize = true
        };
        refreshButton.Click += (_, _) => RefreshCertificates();
        var unlockButton = new Button
        {
            Text = "Unlock vault",
            Name = "PrimaryAction",
            MinimumSize = new Size(150, 38)
        };
        unlockButton.Click += (_, _) =>
        {
            string? selectedEnc = (encBox.SelectedItem as CertItem)?.Thumbprint;
            string? selectedSign = (signBox.SelectedItem as CertItem)?.Thumbprint;
            onUnlock(selectedEnc, selectedSign);
        };
        buttonRow.Controls.Add(refreshButton);
        buttonRow.Controls.Add(unlockButton);
        layout.Controls.Add(buttonRow, 0, 3);
        if (controller.RequiresHardwareEnrollment)
        {
            certGrid.Visible = false;
            refreshButton.Visible = false;
        }

        var noticeFont = new Font(Font.FontFamily, 8.25f);
        Disposed += (_, _) => noticeFont.Dispose();
        var notice = new Label
        {
            Name = "LicenseNotice",
            Text = CopyrightText + "\n" + LicenseText,
            Font = noticeFont,
            AutoSize = true,
            TextAlign = ContentAlignment.MiddleCenter,
            Anchor = AnchorStyles.Bottom,
            MaximumSize = new Size(390, 0),
            Margin = new Padding(0, 6, 0, 0),
            ForeColor = SystemInformation.HighContrast ? SystemColors.ControlText : FormAppearance.Muted
        };
        layout.Controls.Add(notice, 0, 4);

        var repoLink = new LinkLabel
        {
            Name = "RepositoryLink",
            Text = RepositoryDisplay,
            Font = noticeFont,
            AutoSize = true,
            Anchor = AnchorStyles.None,
            Margin = new Padding(0, 4, 0, 0)
        };
        if (!SystemInformation.HighContrast)
        {
            var linkColor = Color.FromArgb(116, 174, 255);
            repoLink.LinkColor = linkColor;
            repoLink.VisitedLinkColor = linkColor;
            repoLink.ActiveLinkColor = FormAppearance.Ink;
        }
        repoLink.LinkClicked += (_, _) => AboutForm.OpenUrl(this, RepositoryUrl);
        layout.Controls.Add(repoLink, 0, 5);

        Controls.Add(layout);
        AcceptButton = unlockButton;
        RefreshCertificates();

        Resize += (_, _) =>
        {
            if (WindowState == FormWindowState.Minimized)
                HideToTray();
        };
        FormClosing += (_, e) =>
        {
            if (!allowClose && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                HideToTray();
            }
        };
    }

    internal void RefreshCertificates()
    {
        if (controller.RequiresHardwareEnrollment)
        {
            try
            {
                prompt.Text = controller.ReadHardwareBinding()?.Mode switch
                {
                    Vaultee.Core.Storage.VaultHardwareBinding.Tpm => "Choose Unlock vault to enter your six-digit TPM vault PIN.",
                    Vaultee.Core.Storage.VaultHardwareBinding.Card => "Insert the enrolled PKI card in the USB reader, then choose Unlock vault.",
                    _ => "A hardware enrollment is required."
                };
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or
                System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException)
            {
                prompt.Text = "The local vault is unreadable or has no supported hardware enrollment.";
            }
            return;
        }
        string? currentEnc = (encBox.SelectedItem as CertItem)?.Thumbprint ?? controller.Settings.EncThumbprint;
        string? currentSign = (signBox.SelectedItem as CertItem)?.Thumbprint ?? controller.Settings.SignThumbprint;
        var certificates = controller.AvailableCertificates();
        try
        {
            Populate(encBox, certificates, currentEnc, CertificateSelector.IsEncryptionCandidate);
            Populate(signBox, certificates, currentSign, CertificateSelector.IsSigningCandidate);
        }
        finally
        {
            foreach (var cert in certificates)
                cert.Dispose();
        }
    }

    internal void ShowPrompt()
    {
        if (IsDisposed || Disposing) return;
        RefreshCertificates();
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    internal void HideToTray()
    {
        if (IsDisposed || Disposing) return;
        Hide();
        ShowInTaskbar = false;
    }

    internal void ForceClose()
    {
        allowClose = true;
        if (!IsDisposed && !Disposing)
            Close();
    }

    private static ComboBox CreateCertCombo(string accessibleName, string name) => new()
    {
        Name = name,
        AccessibleName = accessibleName,
        Dock = DockStyle.Fill,
        DropDownStyle = ComboBoxStyle.DropDownList,
        DisplayMember = "Text",
        ValueMember = "Thumbprint"
    };

    private static void Populate(
        ComboBox box,
        X509Certificate2Collection certificates,
        string? preferredThumbprint,
        Func<X509Certificate2, bool> filter)
    {
        box.BeginUpdate();
        try
        {
            box.Items.Clear();
            box.Items.Add(new CertItem("None", null));
            foreach (var cert in certificates)
            {
                if (filter(cert))
                    box.Items.Add(new CertItem(CertificateSelector.DisplayName(cert), cert.Thumbprint));
            }
            box.SelectedIndex = 0;
            for (int i = 0; i < box.Items.Count; i++)
            {
                if (((CertItem)box.Items[i]!).Thumbprint == preferredThumbprint)
                {
                    box.SelectedIndex = i;
                    break;
                }
            }
        }
        finally
        {
            box.EndUpdate();
        }
    }

    private sealed record CertItem(string Text, string? Thumbprint)
    {
        public override string ToString() => Text;
    }
}
