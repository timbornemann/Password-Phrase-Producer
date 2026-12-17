using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace Password_Phrase_Producer.Services.DeviceSync;

public interface ISyncWorkspace
{
    Task<SyncIdentity> IdentityAsync(CancellationToken token);
    Task<DeviceSnapshot> ReadAsync(CancellationToken token);
    Task<SyncResume?> ResumeAsync(Guid partner, CancellationToken token);
    Task RememberAsync(Guid partner, SyncResume resume, CancellationToken token);
    Task ApplyAsync(DeviceSnapshot original, SyncResult result, CancellationToken token,
        Func<CancellationToken, Task>? createMissing = null);
    Task CompleteAsync(SyncResult result, CancellationToken token);
}

public sealed class SyncIdentity : IDisposable
{
    private readonly ECDsa _signer;
    public Guid Id { get; }
    public string Name { get; }
    public byte[] PublicKey { get; }
    public static Guid LocalId { get; internal set; } = Guid.NewGuid();

    private SyncIdentity(string name, ECDsa signer)
    {
        Name = name;
        _signer = signer;
        PublicKey = signer.ExportSubjectPublicKeyInfo();
        Id = Fingerprint(PublicKey);
    }

    private static Guid Fingerprint(byte[] key) => new(SHA256.HashData(key).AsSpan(0, 16));
    public static SyncIdentity Create(string name) => new(name, ECDsa.Create(ECCurve.NamedCurves.nistP256));
    internal byte[] Export() => _signer.ExportPkcs8PrivateKey();
    internal static SyncIdentity Import(string name, byte[] key)
    {
        var signer = ECDsa.Create();
        try
        {
            signer.ImportPkcs8PrivateKey(key, out var read);
            if (read != key.Length || signer.KeySize != 256) throw new InvalidDataException();
            return new(name, signer);
        }
        catch { signer.Dispose(); throw; }
    }

    public byte[] Sign(byte[] challenge) => _signer.SignData(challenge, HashAlgorithmName.SHA256);
    public static bool Verify(Guid id, byte[] publicKey, byte[] challenge, byte[] signature)
    {
        if (publicKey is not { Length: > 0 and < 256 } || signature is not { Length: 64 } ||
            Fingerprint(publicKey) != id) return false;
        try
        {
            using var signer = ECDsa.Create();
            signer.ImportSubjectPublicKeyInfo(publicKey, out var read);
            return read == publicKey.Length && signer.KeySize == 256 &&
                signer.VerifyData(challenge, signature, HashAlgorithmName.SHA256);
        }
        catch (CryptographicException) { return false; }
    }
    public void Dispose() => _signer.Dispose();
}

public sealed record SyncResume(Guid OperationId, DateTimeOffset Started,
    Dictionary<string, MergeChoice> Decisions, string? SavedFingerprint = null);

public sealed class SyncReport
{
    public Guid OperationId { get; set; }
    public DateTimeOffset Started { get; set; }
    public Guid HostDevice { get; set; }
    public Guid PeerDevice { get; set; }
    public string HostName { get; set; } = "";
    public string PeerName { get; set; } = "";
    public Dictionary<VaultKind, MergeCount> Host { get; set; } = [];
    public Dictionary<VaultKind, MergeCount> Peer { get; set; } = [];
    public bool Completed { get; set; }
    public string Fingerprint() => SnapshotJson.Hash(this);

    internal void Validate(Guid id)
    {
        if (id == default || OperationId != id || Started == default || HostDevice == default || PeerDevice == default ||
            HostDevice == PeerDevice || !ValidName(HostName) || !ValidName(PeerName) || !ValidCounts(Host) ||
            !ValidCounts(Peer)) throw new InvalidDataException("Ungültiger Synchronisierungsbericht.");
        static bool ValidName(string name) => name is { Length: > 0 and <= 128 } && !name.Any(char.IsControl);
        static bool ValidCounts(Dictionary<VaultKind, MergeCount> counts) => counts != null &&
            counts.All(p => Enum.IsDefined(p.Key) && p.Value is { Added: >= 0, Updated: >= 0, Deleted: >= 0, Trash: >= 0, Conflicts: >= 0 });
    }
}

public sealed class SyncHistory
{
    [JsonRequired] public Dictionary<Guid, SyncReport> Reports { get; set; } = [];
    [JsonRequired] public HashSet<Guid> Removed { get; set; } = [];
    public string Fingerprint() => SnapshotJson.Hash(new { Reports, Removed = Removed.Order() });

    public void Validate()
    {
        if (Reports == null || Removed == null || Removed.Contains(Guid.Empty)) throw new InvalidDataException();
        foreach (var (id, report) in Reports)
        {
            if (report == null || Removed.Contains(id)) throw new InvalidDataException();
            report.Validate(id);
        }
    }

    public static SyncHistory Merge(SyncHistory first, SyncHistory second)
    {
        first.Validate();
        second.Validate();
        var result = new SyncHistory { Removed = [.. first.Removed, .. second.Removed] };
        foreach (var (id, report) in first.Reports.Concat(second.Reports))
        {
            if (result.Removed.Contains(id)) continue;
            if (result.Reports.TryGetValue(id, out var current))
            {
                if (current.HostDevice != report.HostDevice || current.PeerDevice != report.PeerDevice ||
                    current.Started != report.Started) throw new InvalidDataException("Widersprüchliche Vorgangskennung.");
                if (current.Completed && !report.Completed) continue;
                if (current.Completed == report.Completed && current.Fingerprint() != report.Fingerprint())
                    throw new InvalidDataException("Widersprüchlicher Synchronisierungsbericht.");
            }
            result.Reports[id] = report;
        }
        return result;
    }
}

public sealed class DeviceSnapshot
{
    [JsonRequired] public List<VaultState> Vaults { get; set; } = [];
    [JsonRequired] public SyncHistory History { get; set; } = new();
    public void Validate()
    {
        if (History == null || Vaults == null || Vaults.Count > 3 || Vaults.Any(v => v == null) ||
            Vaults.Select(v => v.Kind).Distinct().Count() != Vaults.Count)
            throw new InvalidDataException("Ungültiger Gerätebestand.");
        History.Validate();
        foreach (var state in Vaults) state.Validate();
    }

    public string Fingerprint() => SnapshotJson.Hash(new
    {
        Vaults = Vaults.OrderBy(v => v.Kind).Select(v => v.Fingerprint()), History = History.Fingerprint()
    });
}

public sealed class SyncResult
{
    public MergePreview Preview { get; set; } = new();
    public DeviceSnapshot Target { get; set; } = new();
    public Guid OperationId { get; set; }
    public string Fingerprint() => Target.Fingerprint();
}

internal sealed record KnownRevision(Guid Revision, bool Deleted);
internal sealed record DirectSync(Guid OperationId, string Name, DateTimeOffset At,
    Dictionary<VaultKind, Dictionary<Guid, KnownRevision>> Vaults);
internal sealed class LocalSyncState
{
    public Dictionary<Guid, DirectSync> Confirmed { get; set; } = [];
    public Dictionary<Guid, SyncResume> Pending { get; set; } = [];
}
