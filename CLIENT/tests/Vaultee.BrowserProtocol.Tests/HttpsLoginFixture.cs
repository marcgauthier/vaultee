using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

internal static class HttpsLoginFixture
{
    internal static async Task<int> RunAsync()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Vaultee loopback fixture", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(15));
        using var windowsCertificate = OperatingSystem.IsWindows() ? ImportForSchannel(generated) : null;
        var cert = windowsCertificate ?? generated;
        using var lifetime = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(8);
        Console.WriteLine(((IPEndPoint)listener.LocalEndpoint).Port);
        Console.WriteLine(Convert.ToBase64String(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())));
        var stop = Task.Run(async () =>
        {
            await Console.In.ReadLineAsync(lifetime.Token);
            await lifetime.CancelAsync();
        }, lifetime.Token);
        var active = new List<Task>(8);
        try
        {
            while (!lifetime.IsCancellationRequested)
            {
                active.RemoveAll(task => task.IsCompletedSuccessfully);
                if (active.Count >= 8) await await Task.WhenAny(active);
                else
                {
                    var client = await listener.AcceptTcpClientAsync(lifetime.Token);
                    active.Add(ServeAsync(client, cert, lifetime.Token));
                }
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally
        {
            await lifetime.CancelAsync();
            await Task.WhenAll(active);
            try { await stop.WaitAsync(lifetime.Token); }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        }
        return 0;
    }

    private static X509Certificate2 ImportForSchannel(X509Certificate2 generated)
    {
        // Schannel needs a temporary Windows key container. The imported
        // certificate owns its lifetime. Only a disposable fixture key is used.
        byte[] pfx = generated.Export(X509ContentType.Pkcs12);
        try
        {
#if NET9_0_OR_GREATER
            return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet);
#else
            return new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.UserKeySet);
#endif
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private static async Task ServeAsync(TcpClient client, X509Certificate2 cert, CancellationToken token)
    {
        using (client)
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
        using (var tls = new SslStream(client.GetStream()))
        {
            try
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(3));
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, deadline.Token);
                byte[] headers = new byte[8192];
                int read = 0;
                while (read < headers.Length)
                {
                    int size = await tls.ReadAsync(headers.AsMemory(read), deadline.Token);
                    if (size == 0) return;
                    read += size;
                    if (headers.AsSpan(0, read).IndexOf("\r\n\r\n"u8) < 0) continue;

                    bool register = headers.AsSpan(0, read).StartsWith("GET /vaultee-register-fixture HTTP/"u8);
                    bool fixture = register || headers.AsSpan(0, read).StartsWith("GET /vaultee-login-fixture HTTP/"u8) ||
                        headers.AsSpan(0, read).StartsWith("GET /vaultee-account-fixture HTTP/"u8);
                    byte[] body = !fixture ? [] : register ? RegisterPage : Page;
                    string status = fixture ? "200 OK" : "404 Not Found";
                    await tls.WriteAsync(Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n"),
                        deadline.Token);
                    await tls.WriteAsync(body, deadline.Token);
                    return;
                }
            }
            catch (AuthenticationException error) { Console.Error.WriteLine($"Fixture TLS handshake failed ({error.HResult:X8})."); }
            catch (Exception error) when (error is IOException or OperationCanceledException or SocketException) { }
        }
    }

    private static readonly byte[] Page = """
        <!doctype html>
        <html lang="en">
        <meta charset="utf-8">
        <title>Vaultee HTTPS login fixture</title>
        <form method="post" action="/submit">
          <label>Username <input id="user" autocomplete="username"></label>
          <label>Password <input id="pass" type="password" autocomplete="current-password"></label>
          <button>Submit</button>
        </form>
        <script>
          globalThis.fixtureEvents = { input: 0, change: 0, submit: 0 };
          for (const type of Object.keys(fixtureEvents)) {
            document.addEventListener(type, event => {
              fixtureEvents[type]++;
              if (type === 'submit') event.preventDefault();
            });
          }
        </script>
        </html>
        """u8.ToArray();

    private static readonly byte[] RegisterPage = """
        <!doctype html>
        <html lang="en">
        <meta charset="utf-8">
        <title>Vaultee HTTPS register fixture</title>
        <form method="post" action="/register">
          <label>Username <input id="user" autocomplete="username"></label>
          <label>New password <input id="newpass" type="password" autocomplete="new-password"></label>
          <label>Confirm <input id="confirm" type="password" autocomplete="new-password"></label>
          <button>Register</button>
        </form>
        <script>
          globalThis.fixtureEvents = { input: 0, change: 0, submit: 0 };
          for (const type of Object.keys(fixtureEvents)) {
            document.addEventListener(type, event => {
              fixtureEvents[type]++;
              if (type === 'submit') event.preventDefault();
            });
          }
        </script>
        </html>
        """u8.ToArray();
}
