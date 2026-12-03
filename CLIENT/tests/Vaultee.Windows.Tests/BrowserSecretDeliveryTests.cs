using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vaultee.BrowserProtocol;
using Vaultee.Core.Tests;
using Vaultee.Services;

namespace Vaultee.Windows.Tests;

internal static class BrowserSecretDeliveryTests
{
    internal static void Register()
    {
        TestRunner.Add("browser-delivery/require-live-cancelable-context", () => Run(RequireTokens));
        TestRunner.Add("browser-delivery/one-slot-and-one-writer", () => Run(OneShot));
        TestRunner.Add("browser-delivery/lock-before-admission-and-reunlock", () => Run(LockBeforeAdmission));
        TestRunner.Add("browser-delivery/lock-discards-admitted-unclaimed-frame", () => Run(LockBeforeClaim));
        TestRunner.Add("browser-delivery/cancel-connection-before-validation", () => Run(ConnectionCancel));
        TestRunner.Add("browser-delivery/parent-cancel-before-linked-callback", () => Run(ParentCancel));
        TestRunner.Add("browser-delivery/reject-context-check-failure", () => Run(ValidationFailure));
        TestRunner.Add("browser-delivery/lock-during-context-validation", () => Run(LockDuringValidation));
        TestRunner.Add("browser-delivery/cancel-inflight-without-blocking-lock", () => Run(() => Inflight(afterPrefix: false)));
        TestRunner.Add("browser-delivery/partial-prefix-cannot-be-recalled", () => Run(() => Inflight(afterPrefix: true)));
        TestRunner.Add("browser-delivery/write-failure-prevents-retry", () => Run(WriteFailure));
        TestRunner.Add("browser-delivery/reject-finished-frame-before-application-release", () => Run(FinishedFrame));
        TestRunner.Add("browser-delivery/ten-second-write-deadline", () => Run(WriteTimeout));
        TestRunner.Add("browser-delivery/fresh-verified-snapshot-rejects-changed-seal", () => Run(ChangedSeal));
    }

    private static void Run(Func<Task> test) => Task.Run(test).GetAwaiter().GetResult();
    private static void RequireCleared(byte[] bytes) => Assert.True(bytes.All(value => value == 0), "Owned ciphertext was not cleared.");

    private static Task RequireTokens()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        Assert.Throws<ArgumentException>(() => new BrowserSecretDelivery(default, connection.Token));
        Assert.Throws<ArgumentException>(() => new BrowserSecretDelivery(SessionSecurity.OperationToken, default));
        connection.Cancel();
        Assert.Throws<OperationCanceledException>(() => new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token));
        return Task.CompletedTask;
    }

    private static BrowserEncryptedFrame Frame(out byte[] encoded, bool finished = false)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] plain = Encoding.UTF8.GetBytes("synthetic-delivery-fixture");
        byte[] cipher = new byte[plain.Length];
        byte[] tag = new byte[16];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plain, cipher, tag, "delivery-fixture-only"u8);
            encoded = JsonSerializer.SerializeToUtf8Bytes(new
            {
                v = 1, kind = finished ? "finished" : "data", sid = StatusChannel.Encode(new byte[16]), seq = "1",
                ct = StatusChannel.Encode(cipher), tag = StatusChannel.Encode(tag),
            });
            return BrowserEncryptedFrame.TakeEncoded(encoded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static async Task OneShot()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        Assert.True(delivery.TryAdmit(Frame(out var first), () => { }), "The first frame was rejected.");
        Assert.False(delivery.TryAdmit(Frame(out var second), () => throw new TestFailureException("Excess frame reached validation.")), "The handoff accepted two frames.");
        RequireCleared(second);
        using var output = new MemoryStream();
        await delivery.WriteOnceAsync(output);
        RequireCleared(first);
        Assert.True(output.Length > 4, "The admitted frame did not reach the writer.");
        long delivered = output.Length;
        try { await delivery.WriteOnceAsync(output); throw new TestFailureException("A second writer ran."); }
        catch (InvalidOperationException) { }
        SessionSecurity.Lock();
        try { Assert.Equal(delivered, output.Length, "Already delivered bytes were incorrectly claimed to be withdrawn."); }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static async Task LockBeforeAdmission()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        SessionSecurity.Lock();
        try
        {
            Assert.False(delivery.TryAdmit(Frame(out var first), () => throw new TestFailureException("Lock did not prevent validation.")), "A locked session admitted ciphertext.");
            RequireCleared(first);
            SessionSecurity.Unlock(() => { });
            Assert.False(delivery.TryAdmit(Frame(out var second), () => { }), "Unlock revived an old delivery session.");
            RequireCleared(second);
            using var output = new MemoryStream();
            await Canceled(delivery.WriteOnceAsync(output));
            Assert.Equal(0L, output.Length);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static async Task LockBeforeClaim()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        Assert.True(delivery.TryAdmit(Frame(out var bytes), () => { }), "Admission failed.");
        SessionSecurity.Lock();
        try
        {
            RequireCleared(bytes);
            using var output = new MemoryStream();
            await Canceled(delivery.WriteOnceAsync(output));
            Assert.Equal(0L, output.Length);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static async Task ConnectionCancel()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        connection.Cancel();
        Assert.False(delivery.TryAdmit(Frame(out var bytes), () => throw new TestFailureException("Disconnected context reached validation.")), "A disconnected session admitted ciphertext.");
        RequireCleared(bytes);
        using var output = new MemoryStream();
        await Canceled(delivery.WriteOnceAsync(output));
        Assert.Equal(0L, output.Length);
    }

    private static async Task ValidationFailure()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        var frame = Frame(out var bytes);
        Assert.Throws<InvalidDataException>(() => delivery.TryAdmit(frame, () => throw new InvalidDataException("Synthetic context changed.")));
        RequireCleared(bytes);
        using var output = new MemoryStream();
        await Canceled(delivery.WriteOnceAsync(output));
        Assert.False(delivery.TryAdmit(Frame(out var retry), () => { }), "Context failure allowed a retry.");
        RequireCleared(retry);
        Assert.Equal(0L, output.Length);
    }

    private static async Task ParentCancel()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        using var slowCallback = connection.Token.Register(() =>
        {
            entered.TrySetResult(true);
            if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TestFailureException("The cancellation barrier timed out.");
        });
        Task cancel = Task.Run(connection.Cancel);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(delivery.TryAdmit(Frame(out var bytes), () => throw new TestFailureException("Parent cancellation did not prevent validation.")),
                "A canceled parent admitted a frame while callback notification was delayed.");
            RequireCleared(bytes);
            using var output = new MemoryStream();
            await Canceled(delivery.WriteOnceAsync(output));
            Assert.Equal(0L, output.Length);
        }
        finally
        {
            release.Set();
            await cancel.WaitAsync(TimeSpan.FromSeconds(3));
        }
    }

    private static async Task LockDuringValidation()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        try
        {
            Assert.False(delivery.TryAdmit(Frame(out var bytes), SessionSecurity.Lock), "A frame was admitted after validation locked the session.");
            RequireCleared(bytes);
            using var output = new MemoryStream();
            await Canceled(delivery.WriteOnceAsync(output));
            Assert.Equal(0L, output.Length);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static async Task Inflight(bool afterPrefix)
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        Assert.True(delivery.TryAdmit(Frame(out var bytes), () => { }), "Admission failed.");
        using var output = new PausedStream(afterPrefix);
        Task write = delivery.WriteOnceAsync(output);
        await output.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        try
        {
            await Task.Run(SessionSecurity.Lock).WaitAsync(TimeSpan.FromSeconds(3));
            await Canceled(write.WaitAsync(TimeSpan.FromSeconds(3)));
            RequireCleared(bytes);
            Assert.Equal(afterPrefix ? 4L : 0L, output.Length);
        }
        finally { SessionSecurity.Unlock(() => { }); }
    }

    private static async Task WriteFailure()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        Assert.True(delivery.TryAdmit(Frame(out var bytes), () => { }), "Admission failed.");
        using var output = new FailedStream();
        try { await delivery.WriteOnceAsync(output); throw new TestFailureException("Injected write failure was ignored."); }
        catch (IOException) { }
        RequireCleared(bytes);
        Assert.False(delivery.TryAdmit(Frame(out var retry), () => { }), "A failed writer accepted a retry.");
        RequireCleared(retry);
    }

    private static async Task ChangedSeal()
    {
        SessionSecurity.Unlock(() => { });
        using var fixture = new WorkflowTests.Fixture();
        string id = fixture.Add("Account");
        var context = new BrowserLoginContext(7, 0, "document-1", "https://example.test");
        var selection = AppController.CreateBrowserSelection(fixture.Controller.Store.Load().Identity.VaultId, default);
        var choice = fixture.Controller.FindBrowserLogins(selection, context).Single();
        var binding = selection.Consume(choice.Handle, context);
        fixture.Controller.StageSave(WorkflowTests.Fixture.Input(id, "Changed"));
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        var frame = Frame(out var bytes);
        Assert.Throws<InvalidOperationException>(() => fixture.Controller.Store.WithVerifiedSnapshot(snapshot =>
            delivery.TryAdmit(frame, () => binding.RequireCurrent(snapshot))));
        RequireCleared(bytes);
        using var output = new MemoryStream();
        await Canceled(delivery.WriteOnceAsync(output));
        Assert.Equal(0L, output.Length);
    }

    private static async Task FinishedFrame()
    {
        SessionSecurity.Unlock(() => { });
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token);
        var frame = Frame(out var bytes, finished: true);
        Assert.Throws<InvalidDataException>(() => delivery.TryAdmit(frame,
            () => throw new TestFailureException("A Finished frame reached application context validation.")));
        RequireCleared(bytes);
        using var output = new MemoryStream();
        await Canceled(delivery.WriteOnceAsync(output));
        Assert.Equal(0L, output.Length);
    }

    private static async Task WriteTimeout()
    {
        SessionSecurity.Unlock(() => { });
        var clock = new ManualClock();
        using var connection = new CancellationTokenSource();
        using var delivery = new BrowserSecretDelivery(SessionSecurity.OperationToken, connection.Token, clock);
        Assert.True(delivery.TryAdmit(Frame(out var bytes), () => { }), "Admission failed.");
        using var output = new PausedStream(afterPrefix: false);
        Task write = delivery.WriteOnceAsync(output);
        await output.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        clock.Advance(TimeSpan.FromSeconds(9));
        Assert.False(write.IsCompleted, "The writer expired before its deadline.");
        clock.Advance(TimeSpan.FromSeconds(1));
        await Canceled(write.WaitAsync(TimeSpan.FromSeconds(3)));
        RequireCleared(bytes);
        Assert.Equal(0L, output.Length);
    }

    private static async Task Canceled(Task task)
    {
        try { await task; }
        catch (OperationCanceledException) { return; }
        throw new TestFailureException("Expected canceled browser delivery.");
    }

    private sealed class PausedStream(bool afterPrefix) : MemoryStream
    {
        internal readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int writes;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (afterPrefix && Interlocked.Increment(ref writes) == 1) return base.WriteAsync(buffer, cancellationToken);
            Started.TrySetResult(true);
            return new ValueTask(Task.Delay(Timeout.Infinite, cancellationToken));
        }
    }

    private sealed class FailedStream : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException(new IOException("Synthetic transport write failure."));
    }

    private sealed class ManualClock : TimeProvider
    {
        private ManualTimer? timer;
        private TimeSpan elapsed;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            timer = new ManualTimer(callback, state, () => elapsed, dueTime);
        internal void Advance(TimeSpan amount) { elapsed += amount; timer?.FireIfDue(elapsed); }

        private sealed class ManualTimer(TimerCallback callback, object? state, Func<TimeSpan> now, TimeSpan due) : ITimer
        {
            private TimeSpan? deadline = now() + due;
            public bool Change(TimeSpan dueTime, TimeSpan period) { deadline = dueTime == global::System.Threading.Timeout.InfiniteTimeSpan ? null : now() + dueTime; return true; }
            internal void FireIfDue(TimeSpan elapsed)
            {
                if (deadline is not { } target || elapsed < target) return;
                deadline = null;
                callback(state);
            }
            public void Dispose() => deadline = null;
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }
}
