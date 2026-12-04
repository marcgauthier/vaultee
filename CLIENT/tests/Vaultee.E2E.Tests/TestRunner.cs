using System.Diagnostics;
using System.Text.Json;
using Vaultee.E2E.Tests.Harness;

namespace Vaultee.E2E.Tests;

// E2E-specific runner leaves the shared Core/Windows runner untouched.
internal static class TestRunner
{
    private static readonly List<(string Name, Action Test)> Tests = [];
    public static void Add(string name, Action test) => Tests.Add((name, test));

    public static Task<int> RunAsync()
    {
        string[] terms = (Environment.GetEnvironmentVariable("VAULTEE_TEST_FILTER") ?? "")
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        bool Selected(string name) => terms.Length == 0 || terms.Any(t => name.Contains(t, StringComparison.OrdinalIgnoreCase));
        int last = Tests.FindLastIndex(t => Selected(t.Name));
        if (last < 0) { Console.WriteLine("No tests match VAULTEE_TEST_FILTER."); return Task.FromResult(1); }
        Console.WriteLine($"Synthetic data seed={ScenarioData.Seed}");
        // Legacy journeys share state. A filtered run explicitly reconstructs that state,
        // rather than silently starting a transfer test without its enrollment/archive.
        var results = new List<object>();
        int failures = 0, skipped = 0;
        for (int i = 0; i <= last; i++)
        {
            var (name, test) = Tests[i];
            string role = Selected(name) ? "test" : "setup";
            var timer = Stopwatch.StartNew();
            string outcome = "passed", category = "";
            try { test(); }
            catch (TestSkippedException) { outcome = "skipped"; skipped++; }
            catch (Exception ex) { outcome = "failed"; category = ex.GetType().Name; failures++; }
            results.Add(new { name, role, outcome, category, durationMs = timer.ElapsedMilliseconds });
            Console.WriteLine($"{outcome.ToUpperInvariant()} {name} ({role}) {category}");
            // A damaged shared fixture must never produce a cascade of misleading results.
            if (failures != 0) break;
        }
        string report = Path.Combine(Path.GetTempPath(), "vaultee-e2e-result-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(report, JsonSerializer.Serialize(new
        {
            seed = ScenarioData.Seed, runtime = Environment.Version.ToString(),
            selected = Tests.Count(t => Selected(t.Name)), failures, skipped, results,
            complete = failures == 0 && skipped == 0,
        }, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"Sanitized report: {report}");
        return Task.FromResult(failures == 0 ? 0 : 1);
    }
}
