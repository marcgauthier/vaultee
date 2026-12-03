using System.Diagnostics;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserUiDispatcherTests
{
    internal static void Register()
    {
        TestRunner.Add("browser-ui/canceled-queued-action-never-starts", QueuedCancel);
        TestRunner.Add("browser-ui/running-action-cleans-before-completion", RunningCancel);
        TestRunner.Add("browser-ui/owner-disposal-cancels-pending-action", OwnerClose);
        TestRunner.Add("browser-ui/reentrant-owner-close-disposes-dispatcher", ReentrantClose);
    }

    private static void Interactive()
    {
        if (Environment.GetEnvironmentVariable("VAULTEE_TEST_WINDOWS_INTERACTIVE") != "1")
            throw new TestSkippedException("Browser UI dispatch requires an interactive Windows desktop.");
        SessionSecurity.Unlock(() => { });
    }

    private static Task<T> Queue<T>(BrowserUiDispatcher ui, Func<CancellationToken, T> action, CancellationToken token)
    {
        Task<T>? pending = null;
        // Do not pump the owner thread yet: BeginInvoke has queued the action.
        Task.Run(() => { pending = ui.InvokeAsync(action, token); }).GetAwaiter().GetResult();
        return pending!;
    }

    private static void Pump(Task task)
    {
        var elapsed = Stopwatch.StartNew();
        while (!task.IsCompleted && elapsed.Elapsed < TimeSpan.FromSeconds(5)) { Application.DoEvents(); Thread.Sleep(1); }
        Assert.True(task.IsCompleted, "The UI request did not finish within its deadline.");
    }

    private static void QueuedCancel()
    {
        Interactive();
        using var owner = new Form();
        owner.Show();
        using var ui = new BrowserUiDispatcher(owner);
        using var operation = new CancellationTokenSource();
        int calls = 0;
        var pending = Queue(ui, _ => { calls++; return true; }, operation.Token);
        operation.Cancel();
        Assert.Throws<OperationCanceledException>(() => pending.GetAwaiter().GetResult());
        Application.DoEvents();
        Assert.Equal(0, calls);
    }

    private static void RunningCancel()
    {
        Interactive();
        using var owner = new Form();
        owner.Show();
        using var ui = new BrowserUiDispatcher(owner);
        using var operation = new CancellationTokenSource();
        using var releaseCleanup = new ManualResetEventSlim();
        var cleanupStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var resource = new Probe(() =>
        {
            cleanupStarted.TrySetResult(true);
            if (!releaseCleanup.Wait(TimeSpan.FromSeconds(3))) throw new TestFailureException("UI cleanup barrier timed out.");
        });
        var pending = Queue(ui, _ => { operation.Cancel(); return resource; }, operation.Token);
        var observer = Task.Run(async () =>
        {
            await cleanupStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));
            try { return await Task.WhenAny(pending, Task.Delay(100)) == pending; }
            finally { releaseCleanup.Set(); }
        });
        Pump(pending);
        Assert.Throws<OperationCanceledException>(() => pending.GetAwaiter().GetResult());
        Assert.False(observer.GetAwaiter().GetResult(), "The caller completed while UI cleanup still owned a result.");
        Assert.True(resource.Disposed, "A canceled UI result was not disposed.");
    }

    private static void OwnerClose()
    {
        Interactive();
        using var owner = new Form();
        owner.Show();
        using var ui = new BrowserUiDispatcher(owner);
        int calls = 0;
        var pending = Queue(ui, _ => { calls++; return true; }, default);
        owner.Dispose();
        Pump(pending);
        Assert.Throws<OperationCanceledException>(() => pending.GetAwaiter().GetResult());
        Assert.Equal(0, calls);
    }

    private sealed class Probe(Action cleanup) : IDisposable
    {
        internal bool Disposed;
        public void Dispose() { cleanup(); Disposed = true; }
    }

    private static void ReentrantClose()
    {
        Interactive();
        using var owner = new Form();
        owner.Show();
        BrowserUiDispatcher? dispatcher = null;
        owner.FormClosed += (_, _) => dispatcher!.Dispose();
        using var ui = dispatcher = new BrowserUiDispatcher(owner);
        int calls = 0;
        var pending = Queue(ui, _ => { calls++; return true; }, default);
        owner.Close();
        Pump(pending);
        Assert.Throws<OperationCanceledException>(() => pending.GetAwaiter().GetResult());
        Assert.Equal(0, calls);
    }
}
