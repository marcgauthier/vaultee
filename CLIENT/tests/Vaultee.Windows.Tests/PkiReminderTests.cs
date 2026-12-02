using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Vaultee.Core.Storage;
using Vaultee.Core.Tests;
using Vaultee.Forms;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class PkiReminderTests
{
    private static readonly DateTimeOffset Expiry = new(2030, 6, 1, 12, 0, 0, TimeSpan.Zero);

    internal static void Register()
    {
        TestRunner.Add("pki-reminders/milestones-and-restart", Milestones);
        TestRunner.Add("pki-reminders/roles-and-exact-thumbprints", CertificateRoles);
        TestRunner.Add("pki-reminders/optional-storage-recovery", StorageRecovery);
        TestRunner.Add("pki-reminders/expired-unlock-uses-enrolled-role", ExpiredUnlock);
        TestRunner.Add("ui/pki-reminder-at-startup-while-locked", LockedStartup);
        TestRunner.Add("ui/pki-reminder-expired-login-warning", ExpiredLoginWarning);
    }

    private static void Milestones()
    {
        InTempDirectory(directory =>
        {
            using var key = RSA.Create(2048);
            using var cert = Issue(key, Expiry);
            var binding = Card(cert, cert);
            var reminders = new PkiCertificateReminders(directory);
            reminders.Observe(binding, new(cert));
            Assert.Equal(0, Check(reminders, binding, Expiry.AddDays(-30).AddSeconds(-1)).Count);
            foreach (int days in new[] { 30, 14, 7, 6, 5, 4, 3, 2, 1 })
            {
                var now = Expiry.AddDays(-days);
                Assert.Equal(days, Check(reminders, binding, now).Single().DaysRemaining);
                reminders = new(directory);
                reminders.Observe(binding, new X509Certificate2Collection());
                Assert.Equal(0, Check(reminders, binding, now.AddHours(3)).Count);
            }
            Assert.Equal(0, Check(reminders, binding, Expiry).Count);
            Assert.Equal(0, reminders.Expired(binding, Expiry).Count);
            Assert.Equal("Encryption and signing", reminders.Expired(binding, Expiry.AddSeconds(1)).Single().Role);
        });
    }

    private static void CertificateRoles()
    {
        InTempDirectory(directory =>
        {
            using var key = RSA.Create(2048);
            using var encryption = Issue(key, Expiry);
            using var signing = Issue(key, Expiry.AddDays(2));
            var binding = Card(encryption, signing);
            var reminders = new PkiCertificateReminders(directory);
            var now = Expiry.AddDays(-5);
            reminders.Observe(binding, new(signing));
            Assert.Equal("Signing", Check(reminders, binding, now).Single().Role);
            Assert.Equal(0, Check(reminders, binding, now).Count);

            reminders.Observe(binding, new(encryption));
            Assert.Equal("Encryption", Check(reminders, binding, now).Single().Role);
            Assert.Equal(0, Check(reminders, binding with { Mode = VaultHardwareBinding.Tpm }, now).Count);
            var nextDay = Check(reminders, binding, now.AddDays(1));
            Assert.Equal(2, nextDay.Count);
            Assert.Equal(4, nextDay[0].DaysRemaining);
            Assert.Equal(6, nextDay[1].DaysRemaining);

            using var reissued = Issue(key, Expiry.AddDays(60));
            reminders.Observe(binding, new(reissued));
            Assert.Equal("Encryption", reminders.Expired(binding, Expiry.AddSeconds(1)).Single().Role);
            Assert.Equal(0, Check(reminders, Card(reissued, reissued), now.AddDays(2)).Count);
        });
    }

    private static void StorageRecovery()
    {
        InTempDirectory(directory =>
        {
            string path = Path.Combine(directory, "pki-certificate-reminders.json");
            File.WriteAllText(path, "{malformed");
            var reminders = new PkiCertificateReminders(directory);
            File.Delete(path);
            Directory.CreateDirectory(path);
            using var key = RSA.Create(2048);
            using var cert = Issue(key, Expiry);
            var binding = Card(cert, cert);
            reminders.Observe(binding, new(cert));
            var now = Expiry.AddDays(-12);
            Assert.Equal(12, Check(reminders, binding, now).Single().DaysRemaining);
            Assert.Equal(0, Check(reminders, binding, now).Count);
            Directory.Delete(path);
            Assert.Equal(0, Check(reminders, binding, now).Count);
            Assert.Equal(0, Check(new(directory), binding, now).Count);
            Assert.Equal(7, Check(new(directory), binding, Expiry.AddDays(-7)).Single().DaysRemaining);
        });
    }

    private static void ExpiredUnlock()
    {
        using var fixture = new WorkflowTests.Fixture();
        using var key = RSA.Create(2048);
        using var expired = Issue(key, DateTimeOffset.UtcNow.AddDays(-1));
        fixture.Certificates.Add(new(expired));
        Enroll(fixture, Card(expired, fixture.Sign));
        fixture.Controller.ReloadCertificates();
        var warning = Assert.Throws<PkiCertificateExpiredException>(() => fixture.Controller.VerifyUnlock());
        Assert.Contains(warning.Message, "Encryption certificate expired on");
        Assert.Contains(warning.Message, "existing encrypted export");
        fixture.Controller.CheckPkiCertificateReminders(DateTimeOffset.UtcNow, _ => { });
        fixture.Certificates[^1].Dispose();
        fixture.Certificates.RemoveAt(fixture.Certificates.Count - 1);
        using var restarted = fixture.NewController();
        restarted.ReloadCertificates();
        Assert.Throws<PkiCertificateExpiredException>(() => restarted.VerifyUnlock());
    }

    private static void LockedStartup()
    {
        UiWorkflowTests.Interactive();
        using var fixture = new WorkflowTests.Fixture();
        using var key = RSA.Create(2048);
        using var cert = Issue(key, DateTimeOffset.UtcNow.AddDays(4).AddHours(-1));
        fixture.Certificates.Add(new(cert));
        Enroll(fixture, Card(cert, cert));
        SessionSecurity.Lock();
        IReadOnlyList<PkiCertificateNotice>? shown = null;
        using var form = new MainForm(fixture.Controller) { PkiReminderPresenter = notices => shown = notices };
        form.Show();
        Application.DoEvents();
        Assert.True(SessionSecurity.IsLocked, "The reminder opened a locked vault.");
        Assert.Equal(4, shown?.Single().DaysRemaining);
        Assert.Equal("Encryption and signing", shown?.Single().Role);
        shown = null;
        form.RestoreFromTray();
        Assert.Null(shown, "Restoring from the tray repeated the same milestone.");
    }

    private static void ExpiredLoginWarning()
    {
        UiWorkflowTests.Interactive();
        try
        {
            using var fixture = new WorkflowTests.Fixture();
            using var key = RSA.Create(2048);
            using var expired = Issue(key, DateTimeOffset.UtcNow.AddDays(-1));
            fixture.Certificates.Add(new(expired));
            Enroll(fixture, Card(fixture.Enc, expired));
            using var controller = new AppController(fixture.DirectoryPath, fixture.Protector,
                () => new X509Certificate2Collection(fixture.Certificates.Select(c => new X509Certificate2(c)).ToArray()),
                requireHardware: true);
            SessionSecurity.Lock();
            string message = "";
            using var form = new MainForm(controller) { PkiExpiryWarningHandler = (_, text, _) => message = text };
            form.Show();
            Application.DoEvents();
            form.RestoreFromTray();
            ((Button)form.UnlockWindow.AcceptButton!).PerformClick();
            Assert.True(SessionSecurity.IsLocked, "An expired signing certificate opened the vault.");
            Assert.Contains(message, "Signing certificate expired on");
            Assert.Contains(message, "restore an existing encrypted export");
        }
        finally
        {
            SessionSecurity.Unlock(() => { });
        }
    }

    private static void Enroll(WorkflowTests.Fixture fixture, VaultHardwareBinding binding) =>
        fixture.Controller.Store.Update(snapshot =>
        {
            snapshot.Version = 2;
            snapshot.Hardware = binding;
        });

    private static VaultHardwareBinding Card(X509Certificate2 encryption, X509Certificate2 signing) =>
        new(VaultHardwareBinding.Card, encryption.Thumbprint, signing.Thumbprint, null, null);

    private static X509Certificate2 Issue(RSA key, DateTimeOffset expiry) =>
        new CertificateRequest("CN=synthetic-pki", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(expiry.AddDays(-90), expiry);

    private static IReadOnlyList<PkiCertificateNotice> Check(PkiCertificateReminders reminders, VaultHardwareBinding binding, DateTimeOffset now)
    {
        IReadOnlyList<PkiCertificateNotice> notices = [];
        reminders.Check(binding, now, due => notices = due);
        return notices;
    }

    private static void InTempDirectory(Action<string> test)
    {
        string directory = Directory.CreateTempSubdirectory("vaultee-pki-reminders-").FullName;
        try { test(directory); }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
