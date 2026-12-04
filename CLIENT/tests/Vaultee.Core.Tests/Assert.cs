namespace Vaultee.Core.Tests;

public sealed class TestFailureException : Exception
{
    public TestFailureException(string message)
        : base(message)
    {
    }
}

// Thrown when a test's environment precondition is unmet (live server
// mode, missing optional fixture). Reported as SKIP, not failure.
public sealed class TestSkippedException : Exception
{
    public TestSkippedException(string message)
        : base(message)
    {
    }
}

public static class Assert
{
    public static void True(bool condition, string message)
    {
        if (!condition)
        {
            throw new TestFailureException(message);
        }
    }

    public static void False(bool condition, string message)
    {
        if (condition)
        {
            throw new TestFailureException(message);
        }
    }

    public static void Equal<T>(T expected, T actual, string? message = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new TestFailureException(message ?? $"Expected <{expected}> but was <{actual}>.");
        }
    }

    public static void NotEqual<T>(T unexpected, T actual, string? message = null)
    {
        if (EqualityComparer<T>.Default.Equals(unexpected, actual))
        {
            throw new TestFailureException(message ?? $"Did not expect <{actual}>.");
        }
    }

    public static void Null(object? value, string? message = null)
    {
        if (value is not null)
        {
            throw new TestFailureException(message ?? "Expected null.");
        }
    }

    public static void NotNull(object? value, string? message = null)
    {
        if (value is null)
        {
            throw new TestFailureException(message ?? "Expected non-null.");
        }
    }

    public static void Contains(string haystack, string needle, string? message = null)
    {
        if (!haystack.Contains(needle, StringComparison.Ordinal))
        {
            throw new TestFailureException(message ?? $"Expected <{haystack}> to contain <{needle}>.");
        }
    }

    public static T Throws<T>(Action action, string? message = null)
        where T : Exception
    {
        try
        {
            action();
        }
        catch (T ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new TestFailureException(message ?? $"Expected {typeof(T).Name} but got {ex.GetType().Name}.");
        }
        throw new TestFailureException(message ?? $"Expected {typeof(T).Name} but nothing was thrown.");
    }

    public static async Task<T> ThrowsAsync<T>(Func<Task> action, string? message = null)
        where T : Exception
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (T ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new TestFailureException(message ?? $"Expected {typeof(T).Name} but got {ex.GetType().Name}.");
        }
        throw new TestFailureException(message ?? $"Expected {typeof(T).Name} but nothing was thrown.");
    }
}

public static class TestRunner
{
    private static readonly List<(string Name, Func<Task> Test)> Tests = new();

    public static void Add(string name, Action test)
    {
        Tests.Add((name, () => { test(); return Task.CompletedTask; }
        ));
    }

    public static void Add(string name, Func<Task> test)
    {
        Tests.Add((name, test));
    }

    public static async Task<int> RunAsync()
    {
        int passed = 0;
        int skipped = 0;
        string? filter = Environment.GetEnvironmentVariable("VAULTEE_TEST_FILTER");
        string[] terms = (filter ?? "").Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var selected = Tests.Where(t => terms.Length == 0 || terms.Any(term => t.Name.Contains(term, StringComparison.OrdinalIgnoreCase))).ToList();
        if (selected.Count == 0)
        {
            Console.WriteLine("No tests match VAULTEE_TEST_FILTER.");
            return 1;
        }
        var failures = new List<string>();
        foreach (var (name, test) in selected)
        {
            try
            {
                await test().ConfigureAwait(false);
                Console.WriteLine($"PASS {name}");
                passed++;
            }
            catch (TestSkippedException ex)
            {
                Console.WriteLine($"SKIP {name}: {ex.Message}");
                skipped++;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"FAIL {name}: {ex}");
                failures.Add(name);
            }
        }
        Console.WriteLine($"{passed} passed, {skipped} skipped, {failures.Count} failed ({selected.Count} selected).");
        return failures.Count == 0 ? 0 : 1;
    }
}
