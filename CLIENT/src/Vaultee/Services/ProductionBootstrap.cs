using System.Diagnostics;
namespace Vaultee.Services;

internal static class ProductionBootstrap
{
    public static bool Start()
    {
#if !DEBUG
        const bool enforce = true;
#else
        const bool enforce = false;
#endif
        return Start(
            Environment.GetEnvironmentVariable,
            Environment.ProcessPath,
            Environment.GetCommandLineArgs(),
            static info =>
            {
                using var child = Process.Start(info) ?? throw new InvalidOperationException("Cannot start protected application.");
            },
            enforce);
    }

    internal static bool Start(
        Func<string, string?> getEnv,
        string? processPath,
        string[] commandLineArgs,
        Action<ProcessStartInfo> launch,
        bool enforce)
    {
        if (!enforce)
            return true;

        bool diagnosticsEnabled = getEnv("DOTNET_EnableDiagnostics") != "0";
        bool diagnosticPortsSet = !string.IsNullOrEmpty(getEnv("DOTNET_DiagnosticPorts"));
        if (diagnosticsEnabled || diagnosticPortsSet)
        {
            if (getEnv("VAULTEE_DIAGNOSTICS_CHILD") == "1")
                return false;
            string exe = processPath ?? throw new InvalidOperationException("Missing application executable.");
            var start = new ProcessStartInfo(exe) { UseShellExecute = false };
            if (Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            {
                string entry = commandLineArgs.FirstOrDefault()
                    ?? throw new InvalidOperationException("Missing application entry assembly.");
                if (string.IsNullOrWhiteSpace(entry))
                    throw new InvalidOperationException("Missing application entry assembly.");
                start.ArgumentList.Add(entry);
            }
            foreach (string arg in commandLineArgs.Skip(1))
                start.ArgumentList.Add(arg);
            start.Environment["DOTNET_EnableDiagnostics"] = "0";
            start.Environment["VAULTEE_DIAGNOSTICS_CHILD"] = "1";
            start.Environment.Remove("DOTNET_DiagnosticPorts");
            launch(start);
            return false;
        }
        return true;
    }
}
