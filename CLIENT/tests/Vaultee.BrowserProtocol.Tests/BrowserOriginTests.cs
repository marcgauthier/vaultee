using System.Text.Json;
using Vaultee.BrowserProtocol;

internal static class BrowserOriginTests
{
    internal static Task RunAsync()
    {
        using var resource = typeof(BrowserOriginTests).Assembly.GetManifestResourceStream("origin-vectors.json")
            ?? throw new InvalidOperationException("Missing browser origin vectors.");
        using var vectors = JsonDocument.Parse(resource);
        int index = 0;
        foreach (var vector in vectors.RootElement.EnumerateArray())
        {
            string? expected = vector[1].GetString();
            string? actual = BrowserOrigin.FromUrl(vector[0].GetString());
            if (actual != expected)
                throw new InvalidOperationException($"Origin vector {index} expected {expected ?? "(rejected)"} but got {actual ?? "(rejected)"}.");
            if (actual is not null && BrowserOrigin.FromUrl(actual) != actual)
                throw new InvalidOperationException($"Origin vector {index} does not round-trip.");
            index++;
        }
        if (BrowserOrigin.FromUrl("https://example.test/" + new string('a', 2048)) is not null)
            throw new InvalidOperationException("An oversized origin input was accepted.");
        return Task.CompletedTask;
    }
}
