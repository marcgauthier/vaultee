using System.Diagnostics;
namespace Vaultee.Services;

internal static class ProductionBootstrap
{
    public static bool Start()
    {
#if !DEBUG
        if(Environment.GetEnvironmentVariable("DOTNET_EnableDiagnostics") != "0")
        {
            if(Environment.GetEnvironmentVariable("VAULTEE_DIAGNOSTICS_CHILD")=="1") return false;
            string exe=Environment.ProcessPath ?? throw new InvalidOperationException("Missing application executable.");
            var start=new ProcessStartInfo(exe) { UseShellExecute=false };
            if(Path.GetFileNameWithoutExtension(exe).Equals("dotnet",StringComparison.OrdinalIgnoreCase))
            {
                string entry = Environment.GetCommandLineArgs().FirstOrDefault()
                    ?? throw new InvalidOperationException("Missing application entry assembly.");
                if (string.IsNullOrWhiteSpace(entry))
                    throw new InvalidOperationException("Missing application entry assembly.");
                start.ArgumentList.Add(entry);
            }
            foreach(string arg in Environment.GetCommandLineArgs().Skip(1)) start.ArgumentList.Add(arg);
            start.Environment["DOTNET_EnableDiagnostics"]="0";
            start.Environment["VAULTEE_DIAGNOSTICS_CHILD"]="1";
            start.Environment.Remove("DOTNET_DiagnosticPorts");
            using var child=Process.Start(start) ?? throw new InvalidOperationException("Cannot start protected application.");
            return false;
        }
#endif
        return true;
    }
}
