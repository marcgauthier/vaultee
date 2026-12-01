using System.Diagnostics;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Win32;
using Vaultee.Core.Crypto;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

internal static class DeploymentReport
{
    internal sealed record Probe(string Status, string? ErrorType = null, int? NativeErrorCode = null);
    internal sealed record Binary(string Name, string? Version, string? Sha256, string Status);
    internal sealed record CertificateInfo(string Role, string Status, int? RsaBits,
        string? SignatureAlgorithm, DateTime? NotBeforeUtc, DateTime? NotAfterUtc, bool? PrivateKeyPresent);
    internal sealed record Report(int Version, DateTimeOffset CreatedUtc, string WindowsVersion,
        string Runtime, string ProcessArchitecture, string AppVersion, string Build,
        string DiagnosticsEnvironment, string FipsPolicy, Probe Dpapi, Probe LockedMemory,
        Binary[] Binaries, CertificateInfo[] Certificates, string[] Limitations);

    internal static Report Collect(IEnumerable<(string Role, X509Certificate2? Certificate)> certificates,
        Func<Probe>? dpapi = null, Func<Probe>? memory = null)
    {
        var assembly = typeof(DeploymentReport).Assembly;
        var paths = new[] { Environment.ProcessPath ?? string.Empty,
            Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "System.Private.CoreLib.dll"),
            Path.Combine(Environment.SystemDirectory, "crypt32.dll"),
            Path.Combine(Environment.SystemDirectory, "bcrypt.dll"),
            Path.Combine(Environment.SystemDirectory, "ncrypt.dll") };
        return new(1, DateTimeOffset.UtcNow, RuntimeInformation.OSDescription,
            RuntimeInformation.FrameworkDescription, RuntimeInformation.ProcessArchitecture.ToString(),
            assembly.GetName().Version?.ToString() ?? "Unknown",
#if DEBUG
            "Debug",
#else
            "Release",
#endif
            Environment.GetEnvironmentVariable("DOTNET_EnableDiagnostics") == "0" ? "Disabled by environment" : "Not disabled by environment",
            FipsPolicy(), Safe(dpapi ?? DpapiProbe), Safe(memory ?? MemoryProbe),
            paths.Select(DescribeBinary).ToArray(),
            certificates.Select(c => DescribeCertificate(c.Role, c.Certificate)).ToArray(),
            new[] { "Inventory and functional probes only; no FIPS/CMVP compliance or validation claim.",
                "FIPS policy is a configuration observation, not module validation.",
                "Card/provider identity, hardware key storage, non-exportability and activation require external verification.",
                "Certificate chains, CA revocation, code-signing trust, clipboard/capture policy and physical durability are not evaluated.",
                "Diagnostics environment is not proof against native inspection or process dumps.",
                "No vault, account names, certificate subjects, thumbprints, PINs or private keys are included." });
    }
    private static Probe Safe(Func<Probe> probe)
    {
        try { return probe(); }
        catch (Exception ex) { return new("Failed", ex.GetType().Name,
            (ex.InnerException as Win32Exception)?.NativeErrorCode ?? (ex as Win32Exception)?.NativeErrorCode); }
    }
    private static Probe DpapiProbe()
    {
        byte[] plain = RandomNumberGenerator.GetBytes(32);
        byte[]? blob = null, restored = null;
        try
        {
            var protector = new WindowsDpapiProtector();
            blob = protector.Protect(plain);
            restored = protector.Unprotect(blob);
            return new(CryptographicOperations.FixedTimeEquals(plain, restored) ? "Passed" : "Failed");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            if (blob is not null) CryptographicOperations.ZeroMemory(blob);
            if (restored is not null) CryptographicOperations.ZeroMemory(restored);
        }
    }
    private static Probe MemoryProbe()
    {
        using var memory = new SecretBuffer(32);
        RandomNumberGenerator.Fill(memory.Span);
        return new("Passed");
    }
    private static string FipsPolicy()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy");
            return key?.GetValue("Enabled") is int value ? value == 0 ? "Disabled" : "Enabled" : "Unknown";
        }
        catch { return "Unknown"; }
    }
    private static Binary DescribeBinary(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return new(Path.GetFileName(path), FileVersionInfo.GetVersionInfo(path).FileVersion,
                Convert.ToHexString(SHA256.HashData(stream)), "Observed");
        }
        catch { return new(Path.GetFileName(path), null, null, "Unavailable"); }
    }
    private static CertificateInfo DescribeCertificate(string role, X509Certificate2? cert)
    {
        if (cert is null) return new(role, "Not selected", null, null, null, null, null);
        try
        {
            using var rsa = cert.GetRSAPublicKey();
            return new(role, "Observed; trust not evaluated", rsa?.KeySize, cert.SignatureAlgorithm.Value,
                cert.NotBefore.ToUniversalTime(), cert.NotAfter.ToUniversalTime(), cert.HasPrivateKey);
        }
        catch { return new(role, "Unavailable", null, null, null, null, null); }
    }
    internal static void Save(string path, Report report)
        => LocalVaultStore.Publish(path, JsonSerializer.SerializeToUtf8Bytes(report, new JsonSerializerOptions { WriteIndented = true }));
}
