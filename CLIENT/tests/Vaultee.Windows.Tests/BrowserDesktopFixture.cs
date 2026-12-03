using System.Security.Cryptography;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Certificates;
using Vaultee.Core.Storage;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

// Test-executable entry point only. It creates a disposable signed vault and
// autoapproves a synthetic pairing. No test bypass enters the product assembly.
internal static class BrowserDesktopFixture
{
    internal static async Task<int> RunAsync(string extensionId, string origin)
    {
        if (!WindowsStatusPipe.IsUnelevatedInteractive() || extensionId.Length != 32 ||
            extensionId.Any(ch => ch is < 'a' or > 'p') || BrowserOrigin.FromUrl(origin) != origin ||
            !Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Host != "127.0.0.1")
            return 2;

        CertificateSelector.AllowNonHardwareKeysForTests = true;
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        for (int i = 0; i < 2; i++)
        {
            var input = WorkflowTests.Fixture.Input(Guid.NewGuid().ToString("N"), $"Demo {i + 1}");
            input.Url = origin;
            input.Username = $"synthetic-user-{i + 1}";
            fixture.Controller.StageSave(input);
        }
        fixture.Controller.PinPrompt = _ => throw new InvalidOperationException("Metadata requested a record PIN.");
        using var operation = SessionSecurity.BeginOperation();
        using var identity = BrowserDesktopIdentity.CreateSoftware(
            Path.Combine(fixture.DirectoryPath, "browser-integration"), softwarePermitted: true);
        string vault = fixture.Controller.Store.Load().Identity.VaultId;
        using var trust = identity.OpenTrust(vault);
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var allowed = new HashSet<string>(StringComparer.Ordinal) { extensionId };
        byte[] initial = fixture.Disk();
        try
        {
            await BrowserPairingSession.RunAsync(identity, trust, allowed, development: true, code =>
            {
                Console.WriteLine("Synthetic pairing code:");
                Console.WriteLine(code);
                Console.WriteLine(Convert.ToHexString(SHA256.HashData(identity.ExportPublicPoint())));
            }, (_, _) => ValueTask.FromResult<string?>("Synthetic browser"), deadline.Token).ConfigureAwait(false);
            Console.WriteLine("Synthetic trust committed.");

            await BrowserPairingSession.ServeStatusAsync(identity, trust, allowed, development: true,
                deadline.Token).ConfigureAwait(false);
            Console.WriteLine("DESKTOP_STATUS_COMPLETE");
            for (int i = 0; i < 3; i++)
            {
                Task lookup = BrowserPairingSession.ServeStatusAsync(identity, trust, allowed,
                    development: true, deadline.Token, controller: fixture.Controller, pairedVaultId: vault);
                Console.WriteLine("DESKTOP_LOOKUP_READY");
                bool canceled = false;
                try { await lookup.ConfigureAwait(false); }
                catch (Exception error) when (i > 0 && error is IOException or InvalidDataException)
                {
                    canceled = true;
                }
                if ((i > 0) != canceled) throw new InvalidOperationException("Unexpected selection outcome.");
                fixture.Unchanged(initial);
                Console.WriteLine(canceled ? "DESKTOP_LOOKUP_CANCELED" : "DESKTOP_SELECTION_COMPLETE");
            }
            Console.WriteLine("DESKTOP_FIXTURE_COMPLETE");
            return 0;
        }
        finally { CryptographicOperations.ZeroMemory(initial); }
    }
}
