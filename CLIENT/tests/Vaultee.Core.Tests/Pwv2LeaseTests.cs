// One active secret operation: counters never exceed one record,
// including concurrent UI, clipboard, background tasks and
// cancellation. Cleanup runs on every failure path.
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Tests;

public static class Pwv2LeaseTests
{
    public static void Register()
    {
        TestRunner.Add("pwv2-lease/exclusive", Exclusive);
        TestRunner.Add("pwv2-lease/try-acquire", TryAcquire);
        TestRunner.Add("pwv2-lease/concurrent-cap-one", ConcurrentCapOne);
        TestRunner.Add("pwv2-lease/cancel-releases", CancelReleases);
        TestRunner.Add("pwv2-lease/dispose-idempotent", DisposeIdempotent);
        TestRunner.Add("pwv2-lease/process-singleton", ProcessSingleton);
    }

    private static void Exclusive()
    {
        var lease = new SecretOperationLease();
        Assert.Equal(0, lease.ActiveCount, "Initial count.");
        using (lease.Acquire())
        {
            Assert.Equal(1, lease.ActiveCount, "Held count.");
        }
        Assert.Equal(0, lease.ActiveCount, "Released count.");
    }

    private static void TryAcquire()
    {
        var lease = new SecretOperationLease();
        using (lease.Acquire())
        {
            Assert.False(lease.TryAcquire(out _), "Second acquire succeeded.");
            Assert.Equal(1, lease.ActiveCount, "Count exceeded one.");
        }
        Assert.True(lease.TryAcquire(out var second), "Re-acquire failed.");
        second!.Dispose();
        Assert.Equal(0, lease.ActiveCount, "Released count.");
    }

    private static async Task ConcurrentCapOne()
    {
        var lease = new SecretOperationLease();
        int maxObserved = 0;
        int inSection = 0;
        var tasks = new List<Task>();
        for (int i = 0; i < 16; i++)
        {
            tasks.Add(Task.Run(async () =>
            {
                using (await lease.AcquireAsync())
                {
                    int current = Interlocked.Increment(ref inSection);
                    try
                    {
                        int observed = lease.ActiveCount;
                        int prev = Volatile.Read(ref maxObserved);
                        while (observed > prev &&
                            Interlocked.CompareExchange(ref maxObserved, observed, prev) != prev)
                        {
                            prev = Volatile.Read(ref maxObserved);
                        }
                        if (current > 1)
                        {
                            throw new TestFailureException("Two secret operations overlapped.");
                        }
                        await Task.Delay(5);
                    }
                    finally
                    {
                        Interlocked.Decrement(ref inSection);
                    }
                }
            }));
        }
        await Task.WhenAll(tasks);
        Assert.Equal(1, maxObserved, "Max observed count.");
        Assert.Equal(0, lease.ActiveCount, "Released count.");
    }

    private static async Task CancelReleases()
    {
        var lease = new SecretOperationLease();
        using (lease.Acquire())
        {
            using var cts = new CancellationTokenSource(50);
            await Assert.ThrowsAsync<OperationCanceledException>(() => lease.AcquireAsync(cts.Token));
            Assert.Equal(1, lease.ActiveCount, "Cancelled waiter changed the count.");
        }
        Assert.Equal(0, lease.ActiveCount, "Released count.");
    }

    private static void DisposeIdempotent()
    {
        var lease = new SecretOperationLease();
        var held = lease.Acquire();
        held.Dispose();
        held.Dispose();
        Assert.Equal(0, lease.ActiveCount, "Double dispose corrupted the count.");
        using (lease.Acquire())
        {
            Assert.Equal(1, lease.ActiveCount, "Re-acquire after dispose failed.");
        }
    }

    private static void ProcessSingleton()
    {
        Assert.Equal(0, SecretOperationLease.Process.ActiveCount, "Process lease held before test.");
        using (SecretOperationLease.Process.Acquire())
        {
            Assert.Equal(1, SecretOperationLease.Process.ActiveCount, "Process lease count.");
            Assert.False(SecretOperationLease.Process.TryAcquire(out _), "Process lease double-held.");
        }
        Assert.Equal(0, SecretOperationLease.Process.ActiveCount, "Process lease released.");
    }
}
