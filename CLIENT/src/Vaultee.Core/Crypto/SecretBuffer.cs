using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: InternalsVisibleTo("Vaultee.Core.Tests")]
[assembly: InternalsVisibleTo("Vaultee.Windows.Tests")]
[assembly: InternalsVisibleTo("Vaultee.LiveTests")]
namespace Vaultee.Core.Crypto;

public sealed class SecretMemoryException(string message) : CryptographicException(message);

// Native, page-locked application-owned storage. Library/provider and UI
// copies are outside this allocation's protection. No unlocked Windows fallback.
public sealed unsafe class SecretBuffer : SafeHandleZeroOrMinusOneIsInvalid
{
    internal static bool FailAllocationForTests
    {
        get; set;
    }
    internal static bool UnlockedTestAllocator
    {
        get; set;
    }
    private readonly int _capacity;
    private readonly bool _windows;
    public int Length
    {
        get; private set;
    }
    public Span<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(IsClosed, this);
            return new Span<byte>((void*)handle, Length);
        }
    }
    public SecretBuffer(int length) : base(true)
    {
        if (length < 0 || length > 16 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(length));
        _capacity = Math.Max(1, length);
        if (length == 0)
            return;
        if (FailAllocationForTests)
            throw new CryptographicException("Injected secret allocation failure.");
        Length = length;
        _windows = OperatingSystem.IsWindows();
        if (!_windows && !UnlockedTestAllocator)
            throw new PlatformNotSupportedException("Locked secret memory requires Windows.");
        IntPtr p = _windows ? VirtualAlloc(IntPtr.Zero, (nuint)_capacity, 0x3000, 0x04) : (IntPtr)NativeMemory.AllocZeroed((nuint)_capacity);
        if (p == IntPtr.Zero)
            throw new OutOfMemoryException("Cannot allocate secret memory.");
        SetHandle(p);
        if (_windows)
            EnsureWorkingSet();
        if (_windows && !VirtualLock(p, (nuint)_capacity))
        {
            Dispose();
            throw new SecretMemoryException("Windows could not lock secret memory. Secret action blocked.");
        }
    }
    private static int _workingSetAttempted;
    private static void EnsureWorkingSet()
    {
        if (Interlocked.Exchange(ref _workingSetAttempted, 1) != 0)
            return;
        IntPtr process = new(-1);
        if (GetProcessWorkingSetSizeEx(process, out nuint min, out nuint max, out uint flags))
        {
            nuint reserve = 32 * 1024 * 1024;
            if (min < reserve)
                SetProcessWorkingSetSizeEx(process, reserve, Math.Max(max, reserve * 2), flags);
        }
        // No success is assumed: VirtualLock remains mandatory per allocation.
    }
    public Memory<byte> Memory => new NativeManager(this).Memory;
    private sealed class NativeManager(SecretBuffer owner) : MemoryManager<byte>
    {
        public override Span<byte> GetSpan() => owner.Span;
        public override MemoryHandle Pin(int index = 0)
        {
            if ((uint)index > (uint)owner.Length)
                throw new ArgumentOutOfRangeException(nameof(index));
            bool added = false;
            try
            {
                owner.DangerousAddRef(ref added);
                return new MemoryHandle((byte*)owner.handle + index, default, this);
            }
            catch { if (added) owner.DangerousRelease(); throw; }
        }
        public override void Unpin() => owner.DangerousRelease();
        protected override void Dispose(bool disposing)
        {
        }
    }
    public static SecretBuffer Copy(ReadOnlySpan<byte> value)
    {
        var b = new SecretBuffer(value.Length);
        value.CopyTo(b.Span);
        return b;
    }
    public static SecretBuffer FromText(string text)
    {
        var b = new SecretBuffer(Encoding.UTF8.GetByteCount(text));
        try
        {
            Encoding.UTF8.GetBytes(text.AsSpan(), b.Span);
            return b;
        }
        catch { b.Dispose(); throw; }
    }
    // Ownership transfer at existing byte-array API boundaries; clear source immediately.
    public static implicit operator SecretBuffer(byte[] value)
    {
        try
        {
            return Copy(value);
        }
        finally { CryptographicOperations.ZeroMemory(value); }
    }
    public SecretBuffer Clone() => Copy(Span);
    public void Resize(int length)
    {
        if (length < 0 || length > _capacity)
            throw new ArgumentOutOfRangeException(nameof(length));
        Length = length;
    }
    protected override bool ReleaseHandle()
    {
        CryptographicOperations.ZeroMemory(new Span<byte>((void*)handle, _capacity));
        if (_windows)
        {
            VirtualUnlock(handle, (nuint)_capacity);
            return VirtualFree(handle, 0, 0x8000);
        }
        NativeMemory.Free((void*)handle);
        return true;
    }
    [DllImport("kernel32.dll")] private static extern bool GetProcessWorkingSetSizeEx(IntPtr process, out nuint min, out nuint max, out uint flags);
    [DllImport("kernel32.dll")] private static extern bool SetProcessWorkingSetSizeEx(IntPtr process, nuint min, nuint max, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr VirtualAlloc(IntPtr address, nuint size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool VirtualLock(IntPtr address, nuint size);
    [DllImport("kernel32.dll")] private static extern bool VirtualUnlock(IntPtr address, nuint size);
    [DllImport("kernel32.dll")] private static extern bool VirtualFree(IntPtr address, nuint size, uint type);
}

// Fixed-capacity stream; no expandable managed plaintext backing array.
internal sealed class SecretStream : Stream, IBufferWriter<byte>
{
    public SecretBuffer Buffer
    {
        get;
    }
    private int _position, _length;
    public SecretStream(int capacity)
    {
        Buffer = new SecretBuffer(capacity);
    }
    public void Advance(int count)
    {
        if (count < 0 || count > Buffer.Length - _position)
            throw new VaultFormatException("Secret serialization limit exceeded.");
        _position += count;
        _length = Math.Max(_length, _position);
    }
    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        if (sizeHint < 0 || sizeHint > Buffer.Length - _position)
            throw new VaultFormatException("Secret serialization limit exceeded.");
        return Buffer.Memory[_position..];
    }
    public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => _length;
    public override long Position
    {
        get => _position; set => throw new NotSupportedException();
    }
    public override int Read(Span<byte> destination)
    {
        int n = Math.Min(destination.Length, _length - _position);
        Buffer.Span.Slice(_position, n).CopyTo(destination);
        _position += n;
        return n;
    }
    public override int Read(byte[] b, int o, int n) => Read(b.AsSpan(o, n));
    public override void Write(ReadOnlySpan<byte> source)
    {
        if (source.Length > Buffer.Length - _position)
            throw new VaultFormatException("Secret buffer limit exceeded.");
        source.CopyTo(Buffer.Span.Slice(_position));
        _position += source.Length;
        _length = Math.Max(_length, _position);
    }
    public override void Write(byte[] b, int o, int n) => Write(b.AsSpan(o, n));
    public SecretBuffer CopyWritten() => SecretBuffer.Copy(Buffer.Span[.._length]);
    public override void Flush()
    {
    }
    public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
    public override void SetLength(long n) => throw new NotSupportedException();
    protected override void Dispose(bool disposing)
    {
        if (disposing)
            Buffer.Dispose();
        base.Dispose(disposing);
    }
}
