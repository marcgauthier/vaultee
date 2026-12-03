using System.ComponentModel;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Vaultee.BrowserProtocol;

[SupportedOSPlatform("windows")]
internal static class StatusLabListener
{
    internal static async Task<int> PairAsync(string extensionId)
    {
        byte[] secret = RandomNumberGenerator.GetBytes(16);
        try
        {
            using var pipe = WindowsStatusPipe.CreateForCurrentSession(development: true);
            using var identity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            byte[] point = StatusChannel.EncodePoint(identity.ExportParameters(false));
            BrowserHello? committed = null;
            Console.WriteLine("Synthetic pairing code:");
            Console.WriteLine(PairingCode.Format(secret));
            Console.WriteLine(Convert.ToHexString(SHA256.HashData(point)));
            await pipe.WaitForConnectionAsync(deadline.Token);
            WindowsStatusPipe.RequireClientSession(pipe);
            await StatusChannel.RespondAsync(pipe, point, Sign, hello => hello is { IsPairing: true } && hello.ExtensionId == extensionId
                ? new BrowserAdmission(null, secret, (_, _) => ValueTask.FromResult(true), (peer, _) => committed = peer)
                : null, deadline.Token);
            if (committed is null) return 1;
            if (await BrowserFrame.ReadAsync(pipe, deadline.Token) is not null) return 1;
            pipe.Disconnect();
            Console.WriteLine("Synthetic trust committed.");
            await pipe.WaitForConnectionAsync(deadline.Token);
            WindowsStatusPipe.RequireClientSession(pipe);
            await StatusChannel.RespondAsync(pipe, point, Sign, hello => !hello.IsPairing &&
                hello.ExtensionId == extensionId && hello.ProfileId.AsSpan().SequenceEqual(committed.ProfileId)
                ? new BrowserAdmission(committed.PublicPoint, null)
                : null, deadline.Token);
            return 0;

            byte[] Sign(byte[] hash) => identity.SignData([.. "Vaultee Browser v1/identity proof\0"u8, 2, .. hash],
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    internal static async Task<int> RunAsync(string extensionId, string profile, string pin)
    {
        try
        {
            var peer = new StatusPeer(extensionId, StatusChannel.Decode(profile, 16), StatusChannel.Decode(pin, 65));
            using var pipe = WindowsStatusPipe.CreateForCurrentSession(development: true);
            using var identity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            Console.WriteLine("Synthetic desktop public pin:");
            Console.WriteLine(StatusChannel.Encode(StatusChannel.EncodePoint(identity.ExportParameters(false))));
            await pipe.WaitForConnectionAsync(deadline.Token);
            WindowsStatusPipe.RequireClientSession(pipe);
            await StatusChannel.RunAsync(pipe, pipe, server: true, identity, peer, deadline.Token);
            Console.WriteLine("Authenticated synthetic status request completed.");
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                                      CryptographicException or OperationCanceledException or Win32Exception or
                                      ArgumentException or FormatException)
        {
            Console.Error.WriteLine("Synthetic status listener rejected the request or was unavailable.");
            return 1;
        }
    }
}
