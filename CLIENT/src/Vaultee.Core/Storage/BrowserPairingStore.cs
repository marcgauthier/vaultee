using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Vaultee.Core.Crypto;

namespace Vaultee.Core.Storage;

public enum BrowserPeerStatus : byte { Pending = 1, Authorized = 2, Revoked = 3 }

public sealed record BrowserPeer(string ProfileId, string ExtensionId, string PublicKey, string Label,
    BrowserPeerStatus Status, DateTimeOffset CreatedUtc);

// Desktop-only trust sidecar. Callers must perform the approved handshake and
// hold the live session publication context when persisting pairing approval.
[SupportedOSPlatform("windows")]
public sealed class BrowserPairingStore : IDisposable
{
    private static readonly byte[] Format = "VAULTEE-BROWSER-TRUST\u0001"u8.ToArray();
    private static readonly UTF8Encoding TextEncoding = new(false, true);
    private const int MaxPeers = 32;
    private const int MaxFileBytes = 32 * 1024;
    private const int MaxLabelBytes = 128;
    private static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(2);
    private readonly object gate = new();
    private readonly string path;
    private readonly string revocationPath;
    private readonly string vaultId;
    private readonly string installationFingerprint;
    private readonly SecurityIdentifier user;
    private readonly IDataProtector protector;
    private readonly TimeProvider clock;
    private readonly FileStream ownership;
    private readonly PairingFiles files;
    private readonly List<BrowserPeer> peers;
    private string? livePending;
    private CancellationToken pendingSession;
    private long pendingSince;
    private bool trustActive;
    private bool faulted;
    private bool disposed;

    public BrowserPairingStore(string directory, string vaultId, string installationFingerprint)
        : this(directory, vaultId, installationFingerprint, new WindowsDpapiProtector()) { }

    internal BrowserPairingStore(string directory, string vaultId, string installationFingerprint, IDataProtector protector,
        TimeProvider? clock = null) : this(directory, vaultId, installationFingerprint, protector, clock, reset: false) { }

    // The desktop caller must obtain explicit reset approval and stop existing browser sessions first.
    public static void Reset(string directory, string vaultId, string installationFingerprint)
    {
        SecretActionContext.RequireGuardedSession();
        using var store = new BrowserPairingStore(directory, vaultId, installationFingerprint, new WindowsDpapiProtector(),
            clock: null, reset: true);
    }

    private BrowserPairingStore(string directory, string vaultId, string installationFingerprint, IDataProtector protector,
        TimeProvider? clock, bool reset)
    {
        RequireHex(vaultId, 32);
        RequireHex(installationFingerprint, 64);
        this.vaultId = vaultId;
        this.installationFingerprint = installationFingerprint;
        this.protector = protector;
        this.clock = clock ?? TimeProvider.System;
        (string folder, user) = OpenPrivateDirectory(directory);
        path = Path.Combine(folder, "peers.dat");
        revocationPath = Path.Combine(folder, "revocation.incomplete");
        string lockPath = Path.Combine(folder, "owner.lock");
        files = new PairingFiles(user);
        if (Exists(lockPath)) RequirePrivateFile(lockPath, user);
        ownership = files.OpenOwned(lockPath, FileMode.OpenOrCreate);
        try
        {
            if (reset)
            {
                peers = [];
                if (Exists(revocationPath)) RequirePrivateFile(revocationPath, user);
                Publish([]);
                File.Delete(revocationPath);
                return;
            }
            if (Exists(revocationPath))
                throw new InvalidDataException("Browser revocation needs explicit trust-store repair.");
            peers = Exists(path) ? Read() : [];
            bool previousOwnerUnclean = ownership.Length != 0;
            if (previousOwnerUnclean && (ownership.Length != 1 || ownership.ReadByte() != 1)) throw InvalidStore();
            if (peers.Exists(peer => peer.Status == BrowserPeerStatus.Authorized))
            {
                if (previousOwnerUnclean) throw new InvalidDataException("Browser trust needs repair after an unclean close.");
                ArmTrust();
            }
        }
        catch { ownership.Dispose(); throw; }
    }

    public IReadOnlyList<BrowserPeer> GetPeers()
    {
        lock (gate) { RequireAvailable(); return peers.ToArray(); }
    }

    public BrowserPeer? FindAuthorized(string extensionId, string profileId)
    {
        lock (gate)
        {
            RequireAvailable();
            return peers.Find(peer => peer.Status == BrowserPeerStatus.Authorized &&
                peer.ExtensionId == extensionId && peer.ProfileId == profileId);
        }
    }

    public void BeginPairing(string extensionId, string profileId, string publicKey, string label)
    {
        lock (gate)
        {
            RequireAvailable();
            var session = SecretActionContext.RequireGuardedSession();
            if (HasLiveApproval())
                throw new InvalidOperationException("A browser approval is already pending.");
            var candidate = new BrowserPeer(profileId, extensionId, publicKey, label, BrowserPeerStatus.Pending, clock.GetUtcNow());
            ValidatePeer(candidate);
            // Abandoned pending entries from a previous process carry no approval.
            var next = peers.Where(peer => peer.Status != BrowserPeerStatus.Pending).ToList();
            if (next.Count >= MaxPeers || next.Any(peer => peer.ProfileId == profileId || peer.PublicKey == publicKey))
                throw new InvalidOperationException("Browser profile or public key is already registered, or the pairing limit was reached.");
            next.Add(candidate);
            Publish(next);
            livePending = profileId;
            pendingSession = session;
            pendingSince = clock.GetTimestamp();
        }
    }

    public void CommitPairing(string profileId)
    {
        lock (gate)
        {
            RequireAvailable();
            var session = SecretActionContext.RequireGuardedSession();
            if (!HasLiveApproval() || profileId != livePending || session != pendingSession)
                throw new InvalidOperationException("Browser approval is no longer pending.");
            ArmTrust();
            Publish(peers.Select(peer => peer.ProfileId == profileId && peer.Status == BrowserPeerStatus.Pending
                ? peer with { Status = BrowserPeerStatus.Authorized } : peer).ToList(), beforeCommit: () =>
                {
                    if (!HasLiveApproval()) throw new InvalidOperationException("Browser approval expired before publication.");
                });
            livePending = null;
        }
    }

    public void CancelPairing()
    {
        lock (gate)
        {
            RequireAvailable();
            // Invalidate the in-memory approval even if the cleanup write fails.
            livePending = null;
            if (peers.Exists(peer => peer.Status == BrowserPeerStatus.Pending))
                Publish(peers.Where(peer => peer.Status != BrowserPeerStatus.Pending).ToList(), sessionBound: false);
        }
    }

    public void Revoke(string profileId)
    {
        lock (gate)
        {
            RequireAvailable();
            int index = peers.FindIndex(peer => peer.ProfileId == profileId);
            if (index < 0 || peers[index].Status != BrowserPeerStatus.Authorized)
                throw new InvalidOperationException("Only an authorized browser profile can be revoked.");
            var next = peers.ToList();
            next[index] = next[index] with { Status = BrowserPeerStatus.Revoked };
            PublishRevocation(next);
        }
    }

    public void RevokeAll()
    {
        lock (gate)
        {
            RequireAvailable();
            livePending = null;
            if (peers.Exists(peer => peer.Status != BrowserPeerStatus.Revoked))
                PublishRevocation(peers.Where(peer => peer.Status != BrowserPeerStatus.Pending)
                    .Select(peer => peer with { Status = BrowserPeerStatus.Revoked }).ToList());
        }
    }

    private void PublishRevocation(List<BrowserPeer> next)
    {
        // Persist the intent first so reopening an interrupted store cannot
        // silently authorize its previous peer set. Revocation may run locked.
        changingAuthorization = true;
        try
        {
            InvalidateAuthorizations(next);
            LocalVaultStore.Publish(revocationPath, [1], files, sessionBound: false);
            Publish(next, sessionBound: false);
            File.Delete(revocationPath);
        }
        catch { faulted = true; InvalidateAuthorizations([]); throw; }
        finally { changingAuthorization = false; }
    }

    private bool HasLiveApproval() => livePending is not null && !pendingSession.IsCancellationRequested &&
        clock.GetElapsedTime(pendingSince) < PendingLifetime;

    private void ArmTrust()
    {
        if (trustActive) return;
        // Arm before serving authorized trust. This survives even a later
        // storage failure that prevents the revocation intent from being written.
        try
        {
            ownership.Position = 0;
            ownership.WriteByte(1);
            ownership.Flush(flushToDisk: true);
            trustActive = true;
        }
        catch { faulted = true; throw; }
    }

    private List<BrowserPeer> Read()
    {
        RequirePrivateFile(path, user);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > MaxFileBytes) throw InvalidStore();
        byte[] blob = new byte[(int)file.Length];
        file.ReadExactly(blob);
        if (file.ReadByte() != -1) throw InvalidStore();
        byte[] plain = protector.Unprotect(blob);
        try
        {
            using var buffer = new MemoryStream(plain, writable: false);
            using var reader = new BinaryReader(buffer, TextEncoding);
            if (plain.Length > MaxFileBytes || !ReadBytes(reader, Format.Length).AsSpan().SequenceEqual(Format) ||
                ReadText(reader, 32) != vaultId || ReadText(reader, 64) != installationFingerprint ||
                ReadText(reader, reader.ReadByte()) != user.Value)
                throw InvalidStore();
            int count = reader.ReadByte();
            if (count > MaxPeers) throw InvalidStore();
            var result = new List<BrowserPeer>(count);
            var profiles = new HashSet<string>(StringComparer.Ordinal);
            var keys = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < count; i++)
            {
                var status = (BrowserPeerStatus)reader.ReadByte();
                long ticks = reader.ReadInt64();
                if (ticks <= 0 || ticks > DateTime.MaxValue.Ticks) throw InvalidStore();
                var peer = new BrowserPeer(ReadText(reader, 32), ReadText(reader, 32), ReadText(reader, 130),
                    ReadText(reader, reader.ReadByte()), status, new DateTimeOffset(ticks, TimeSpan.Zero));
                ValidatePeer(peer);
                if (!profiles.Add(peer.ProfileId) || !keys.Add(peer.PublicKey)) throw InvalidStore();
                result.Add(peer);
            }
            if (buffer.Position != buffer.Length || result.Count(peer => peer.Status == BrowserPeerStatus.Pending) > 1)
                throw InvalidStore();
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private void Publish(List<BrowserPeer> next, bool sessionBound = true, Action? beforeCommit = null)
    {
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer, TextEncoding);
        writer.Write(Format);
        writer.Write(TextEncoding.GetBytes(vaultId));
        writer.Write(TextEncoding.GetBytes(installationFingerprint));
        WriteText(writer, user.Value);
        writer.Write((byte)next.Count);
        foreach (var peer in next)
        {
            writer.Write((byte)peer.Status);
            writer.Write(peer.CreatedUtc.UtcTicks);
            writer.Write(TextEncoding.GetBytes(peer.ProfileId));
            writer.Write(TextEncoding.GetBytes(peer.ExtensionId));
            writer.Write(TextEncoding.GetBytes(peer.PublicKey));
            WriteText(writer, peer.Label);
        }

        byte[] plain = buffer.ToArray();
        try
        {
            byte[] blob = protector.Protect(plain);
            if (blob.Length is <= 0 or > MaxFileBytes) throw InvalidStore();
            LocalVaultStore.Publish(path, blob, beforeCommit is null ? files : new PairingFiles(user, beforeCommit), sessionBound);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        }
        peers.Clear();
        peers.AddRange(next);
    }

    private static void ValidatePeer(BrowserPeer peer)
    {
        RequireHex(peer.ProfileId, 32);
        RequireHex(peer.PublicKey, 130);
        if (peer.ExtensionId is not { Length: 32 } || peer.ExtensionId.Any(ch => ch is < 'a' or > 'p') ||
            string.IsNullOrWhiteSpace(peer.Label) || TextEncoding.GetByteCount(peer.Label) > MaxLabelBytes ||
            peer.Label.EnumerateRunes().Any(rune => Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format) ||
            !Enum.IsDefined(peer.Status)) throw InvalidStore();

        byte[] point = Convert.FromHexString(peer.PublicKey);
        if (point[0] != 4) throw InvalidStore();
        try
        {
            using var key = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = point[1..33], Y = point[33..65] },
            });
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException) { throw InvalidStore(); }
    }

    internal static (string Directory, SecurityIdentifier User) OpenPrivateDirectory(string directory, bool create = true)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new InvalidOperationException("Windows user SID unavailable.");
        var folder = new DirectoryInfo(Path.GetFullPath(directory));
        string drive = folder.Root.FullName;
        if (drive.Length != 3 || drive[1] != ':' || new DriveInfo(drive).DriveType != DriveType.Fixed)
            throw InvalidStore();
        RequireSafeAncestors(folder.Parent ?? throw new ArgumentException("A dedicated browser directory is required.", nameof(directory)));
        if (create && !Exists(folder.FullName))
            folder.Create(DirectoryPermissions(user));
        RequireEntryType(folder.FullName, FileAttributes.Directory);
        RequirePrivate(folder.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access), user);
        return (folder.FullName, user);
    }

    internal static bool Exists(string target)
    {
        try { File.GetAttributes(target); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static void RequireSafeAncestors(DirectoryInfo folder)
    {
        for (DirectoryInfo? parent = folder; parent is not null; parent = parent.Parent)
            if ((File.GetAttributes(parent.FullName) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw InvalidStore();
    }

    internal static void RequirePrivateFile(string path, SecurityIdentifier user)
    {
        RequireEntryType(path, 0);
        var file = new FileInfo(path);
        RequirePrivate(file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access), user);
    }

    private static void RequireEntryType(string path, FileAttributes type)
    {
        if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != type)
            throw InvalidStore();
    }

    private static void RequirePrivate(FileSystemSecurity permissions, SecurityIdentifier user)
    {
        if (!user.Equals(permissions.GetOwner(typeof(SecurityIdentifier))) || !permissions.AreAccessRulesProtected)
            throw InvalidStore();
        var rules = permissions.GetAccessRules(true, true, typeof(SecurityIdentifier));
        if (rules.Count == 0 || rules.Cast<FileSystemAccessRule>()
            .Any(rule => !user.Equals(rule.IdentityReference) || rule.AccessControlType != AccessControlType.Allow))
            throw InvalidStore();
    }

    private static DirectorySecurity DirectoryPermissions(SecurityIdentifier user)
    {
        var security = new DirectorySecurity();
        security.SetOwner(user);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    internal sealed class PairingFiles(SecurityIdentifier user, Action? beforeCommit = null, bool replace = true) : LocalVaultStore.PublicationFiles
    {
        internal FileStream OpenOwned(string path, FileMode mode)
        {
            var security = new FileSecurity();
            security.SetOwner(user);
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
            return new FileInfo(path).Create(mode, FileSystemRights.Read | FileSystemRights.Write,
                FileShare.None, 4096, FileOptions.None, security);
        }

        internal override Stream Create(string path) => OpenOwned(path, FileMode.CreateNew);
        internal override void Commit(string temp, string target)
        {
            beforeCommit?.Invoke();
            if (!replace) File.Move(temp, target);
            else if (Exists(target))
            {
                RequirePrivateFile(target, user);
                File.Replace(temp, target, null, false);
            }
            else File.Move(temp, target);
        }
    }

    private static void RequireHex(string text, int length)
    {
        if (text is null || !StrictJson.IsLowerHex(text, length)) throw InvalidStore();
    }

    private static InvalidDataException InvalidStore() => new("Invalid browser pairing store or peer metadata.");
    private static byte[] ReadBytes(BinaryReader reader, int length)
    {
        byte[] value = reader.ReadBytes(length);
        return value.Length == length ? value : throw InvalidStore();
    }

    private static string ReadText(BinaryReader reader, int length) => TextEncoding.GetString(ReadBytes(reader, length));

    private static void WriteText(BinaryWriter writer, string value)
    {
        byte[] bytes = TextEncoding.GetBytes(value);
        writer.Write(checked((byte)bytes.Length));
        writer.Write(bytes);
    }

    private void RequireAvailable()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (faulted) throw new InvalidOperationException("Browser pairing store is disabled after an incomplete revocation.");
        if (changingAuthorization) throw new InvalidOperationException("Browser authorization is changing.");
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            if (changingAuthorization) throw new InvalidOperationException("Browser authorization is changing.");
            disposed = true;
            InvalidateAuthorizations([]);
            livePending = null;
            peers.Clear();
            try
            {
                if (!faulted && ownership.Length != 0)
                {
                    ownership.SetLength(0);
                    ownership.Flush(flushToDisk: true);
                }
            }
            finally { ownership.Dispose(); }
        }
    }

    private readonly List<BrowserPeerAuthorization> authorizations = [];
    private bool changingAuthorization;

    // An ephemeral authorization belongs to the original guarded desktop session.
    // Token callbacks must be bounded and must not acquire storage or UI locks.
    public BrowserPeerAuthorization AcquireAuthorization(string extensionId, string profileId, string publicKey)
    {
        lock (gate)
        {
            RequireAvailable();
            var session = SecretActionContext.RequireGuardedSession();
            var peer = peers.Find(peer => peer.Status == BrowserPeerStatus.Authorized && peer.ExtensionId == extensionId &&
                peer.ProfileId == profileId && peer.PublicKey == publicKey) ?? throw new InvalidOperationException("The browser is not authorized.");
            if (authorizations.Count >= 8) throw new InvalidOperationException("Too many authorized browser sessions.");
            var authorization = new BrowserPeerAuthorization(this, peer, session);
            authorizations.Add(authorization);
            return authorization;
        }
    }

    // Acquire trust, then vault storage, then the session publication gate.
    // The synchronous callback must not display UI or perform browser I/O.
    public bool WithAuthorization(BrowserPeerAuthorization authorization, Func<BrowserPeer, bool> use)
    {
        ArgumentNullException.ThrowIfNull(use);
        lock (gate)
        {
            RequireAvailable();
            if (authorization.Owner != this || authorization.IsDisposed || !authorizations.Contains(authorization))
                throw new InvalidOperationException("The browser authorization belongs to a different session.");
            authorization.RequireActive();
            var peer = peers.Find(peer => peer.Status == BrowserPeerStatus.Authorized &&
                peer.ProfileId == authorization.Peer.ProfileId && peer.ExtensionId == authorization.Peer.ExtensionId &&
                peer.PublicKey == authorization.Peer.PublicKey) ?? throw new InvalidOperationException("The browser authorization changed.");
            return use(peer);
        }
    }

    internal void ReleaseAuthorization(BrowserPeerAuthorization authorization)
    {
        lock (gate) authorizations.Remove(authorization);
    }

    private void InvalidateAuthorizations(IReadOnlyList<BrowserPeer> next)
    {
        foreach (var authorization in authorizations.ToArray())
            if (!next.Any(peer => peer.Status == BrowserPeerStatus.Authorized && peer.ProfileId == authorization.Peer.ProfileId &&
                peer.ExtensionId == authorization.Peer.ExtensionId && peer.PublicKey == authorization.Peer.PublicKey))
                authorization.Invalidate();
    }
}

[SupportedOSPlatform("windows")]
public sealed class BrowserPeerAuthorization : IDisposable
{
    internal BrowserPairingStore Owner { get; }
    public BrowserPeer Peer { get; }
    public CancellationToken Token { get; }
    private readonly CancellationTokenSource lifetime;
    private readonly CancellationToken session;
    private readonly CancellationTokenRegistration sessionCancellation;
    private int disposed;
    internal bool IsDisposed => Volatile.Read(ref disposed) != 0;

    internal BrowserPeerAuthorization(BrowserPairingStore owner, BrowserPeer peer, CancellationToken session)
    {
        Owner = owner;
        Peer = peer;
        this.session = session;
        lifetime = new CancellationTokenSource();
        Token = lifetime.Token;
        sessionCancellation = session.Register(Invalidate);
    }

    public void RequireActive()
    {
        session.ThrowIfCancellationRequested();
        Token.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(IsDisposed, this);
    }

    internal void Invalidate()
    {
        // A faulty callback cannot prevent durable revocation. The canceled flag
        // already denies further admissions even if a callback throws.
        try { lifetime.Cancel(); }
        catch (AggregateException) { }
        catch (ObjectDisposedException) { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        Invalidate();
        Owner.ReleaseAuthorization(this);
        sessionCancellation.Dispose();
        lifetime.Dispose();
    }
}
