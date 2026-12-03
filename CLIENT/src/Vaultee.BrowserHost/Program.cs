using System.IO.Pipes;
using System.Reflection;
using System.Security.Principal;
using Vaultee.BrowserProtocol;

namespace Vaultee.BrowserHost;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        try
        {
            var metadata = typeof(Program).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>();
            if (args.Length == 0 || !metadata.Any(entry =>
                entry.Key is "ChromeExtensionId" or "EdgeExtensionId" && IsAllowedOrigin(args[0], entry.Value)))
            {
                return 1;
            }

            if (!WindowsStatusPipe.IsUnelevatedInteractive())
                return 1;

            bool development = metadata.Any(entry => entry.Key == "DevelopmentHost" && entry.Value == "true");
            string name = WindowsStatusPipe.CurrentName(development);

            using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(5000).ConfigureAwait(false);

            // Redirected standard handles can block in synchronous Windows I/O. Once either
            // direction stops, returning from Main lets Windows close the remaining handles.
            using Stream input = Console.OpenStandardInput();
            using Stream output = Console.OpenStandardOutput();
            using var lifetime = new CancellationTokenSource(TimeSpan.FromMinutes(17));
            Task toDesktop = Task.Run(() => RelayAsync(input, pipe, lifetime.Token));
            Task toBrowser = Task.Run(() => RelayAsync(pipe, output, lifetime.Token));
            Task deadline = Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token);
            Task completed = await Task.WhenAny(toDesktop, toBrowser, deadline).ConfigureAwait(false);
            await completed.ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or
                                   TimeoutException or OperationCanceledException or InvalidOperationException)
        {
            return 1;
        }
    }

    private static bool IsAllowedOrigin(string caller, string? id) =>
        id is { Length: 32 } && id.All(ch => ch is >= 'a' and <= 'p') &&
        string.Equals(caller, $"chrome-extension://{id}/", StringComparison.Ordinal);

    private static async Task RelayAsync(Stream source, Stream destination, CancellationToken cancellationToken)
    {
        while (await BrowserFrame.ReadAsync(source, cancellationToken).ConfigureAwait(false) is { } frame)
            await BrowserFrame.WriteAsync(destination, frame, cancellationToken).ConfigureAwait(false);
    }

}
