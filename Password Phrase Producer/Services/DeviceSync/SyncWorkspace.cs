using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Maui.Storage;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Services.DeviceSync;

public sealed partial class SyncWorkspace : ISyncWorkspace
{
    private readonly ISecureFileService _files;
    private readonly IAppLockService _app;
    private readonly Dictionary<VaultKind, (ISyncVault Store, Func<bool> Open)> _stores;
    private readonly SemaphoreSlim _mutex = new(1, 1);
    private readonly string _directory;
    private const string IdentityFile = "device.identity.enc";
    private const string LocalFile = "sync.local.enc";
    private const string HistoryFile = "sync.history.enc";

    public SyncWorkspace(ISecureFileService files, IAppLockService app, PasswordVaultService password,
        DataVaultService data, TotpService totp) : this(files, app, FileSystem.AppDataDirectory, new()
        {
            [VaultKind.Password] = ((ISyncVault)password, () => password.IsUnlocked),
            [VaultKind.Data] = ((ISyncVault)data, () => data.IsUnlocked),
            [VaultKind.Authenticator] = ((ISyncVault)totp, () => totp.IsUnlocked)
        }) { }

    internal SyncWorkspace(ISecureFileService files, IAppLockService app, string directory,
        Dictionary<VaultKind, (ISyncVault Store, Func<bool> Open)> stores)
    {
        _files = files;
        _app = app;
        _stores = stores;
        _directory = directory;
    }

    private async Task<T> Locked<T>(Func<Task<T>> action, CancellationToken token)
    {
        await _mutex.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if (!_app.IsUnlocked) throw new InvalidOperationException("Bitte die App entsperren.");
            return await action().ConfigureAwait(false);
        }
        finally { _mutex.Release(); }
    }

    private string PathFor(string name) => Path.Combine(_directory, name);
    private async Task<T> LoadAsync<T>(string file, CancellationToken token) where T : new()
    {
        if (!await _files.ExistsAsync(PathFor(file)).ConfigureAwait(false)) return new();
        var bytes = await _files.ReadAllBytesAsync(PathFor(file), token).ConfigureAwait(false);
        try { return JsonSerializer.Deserialize<T>(bytes) ?? throw new InvalidDataException(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private async Task SaveAsync<T>(string file, T value, CancellationToken token)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        try { await _files.WriteAllBytesAsync(PathFor(file), bytes, token).ConfigureAwait(false); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal async Task InitializeAsync()
    {
        try
        {
            await SyncTransaction.RecoverAsync(_directory, _app).ConfigureAwait(false);
            using var identity = await IdentityAsync(default).ConfigureAwait(false);
        }
        catch { _app.Lock(); throw; }
    }

    public Task<SyncIdentity> IdentityAsync(CancellationToken token) => Locked(async () =>
    {
        var path = PathFor(IdentityFile);
        var name = OperatingSystem.IsAndroid() ? "Android" : "Windows";
        SyncIdentity identity;
        if (await _files.ExistsAsync(path).ConfigureAwait(false))
        {
            var bytes = await _files.ReadAllBytesAsync(path, token).ConfigureAwait(false);
            try { identity = SyncIdentity.Import(name, bytes); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        else
        {
            identity = SyncIdentity.Create(name);
            var bytes = identity.Export();
            try { await _files.WriteAllBytesAsync(path, bytes, token).ConfigureAwait(false); }
            catch { identity.Dispose(); throw; }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        SyncIdentity.LocalId = identity.Id;
        return identity;
    }, token);

    public Task<DeviceSnapshot> ReadAsync(CancellationToken token) => Locked(async () =>
    {
        var snapshot = new DeviceSnapshot { History = await LoadAsync<SyncHistory>(HistoryFile, token).ConfigureAwait(false) };
        foreach (var (kind, store) in _stores)
            if (store.Open()) snapshot.Vaults.Add(await ReadVaultAsync(kind, token).ConfigureAwait(false));
        snapshot.Validate();
        return snapshot;
    }, token);

    private async Task<VaultState> ReadVaultAsync(VaultKind kind, CancellationToken token)
    {
        var store = _stores[kind];
        if (!store.Open()) throw new InvalidOperationException("Bitte den Tresor erneut entsperren.");
        var state = await store.Store.GetStateAsync(token).ConfigureAwait(false);
        if (state.Kind != kind) throw new InvalidDataException();
        var now = DateTimeOffset.UtcNow;
        if (state.Trash.Values.Any(t => t.ExpiresAt <= now))
        {
            var original = state.Fingerprint();
            state.Prune(now);
            await store.Store.SaveStateAsync(state, original, token).ConfigureAwait(false);
        }
        return state;
    }

    public static SyncResult Compare(DeviceSnapshot host, DeviceSnapshot peer, Guid operationId, DateTimeOffset now,
        Guid hostDevice, Guid peerDevice, string hostName, string peerName, IReadOnlyDictionary<string, MergeChoice>? decisions = null)
    {
        host.Validate();
        peer.Validate();
        var kinds = host.Vaults.Concat(peer.Vaults).Select(v => v.Kind).Distinct().ToArray();
        VaultState[] Expand(DeviceSnapshot snapshot) => kinds.Select(kind =>
            snapshot.Vaults.SingleOrDefault(x => x.Kind == kind) ?? new VaultState { Kind = kind }).ToArray();
        var preview = MergeEngine.Compare(Expand(host), Expand(peer), operationId, now, hostDevice, decisions);
        var history = SyncHistory.Merge(host.History, peer.History);
        if (history.Reports.TryGetValue(operationId, out var previous))
        {
            if (!(previous.HostDevice == hostDevice && previous.PeerDevice == peerDevice ||
                previous.PeerDevice == hostDevice && previous.HostDevice == peerDevice))
                throw new InvalidDataException("Der Vorgang gehört zu einem anderen Gerätepaar.");
        }
        else if (!history.Removed.Contains(operationId))
        {
            var report = new SyncReport
            {
                OperationId = operationId, Started = now, HostDevice = hostDevice, PeerDevice = peerDevice,
                HostName = hostName, PeerName = peerName, Host = preview.Host, Peer = preview.Peer
            };
            report.Validate(operationId);
            history.Reports.Add(operationId, report);
        }
        return new SyncResult
        {
            OperationId = operationId, Preview = preview,
            Target = new DeviceSnapshot { Vaults = preview.Vaults, History = history }
        };
    }

    public Task<SyncResume?> ResumeAsync(Guid partner, CancellationToken token) => Locked(async () =>
        (await LoadAsync<LocalSyncState>(LocalFile, token).ConfigureAwait(false)).Pending.GetValueOrDefault(partner), token);

    public Task RememberAsync(Guid partner, SyncResume resume, CancellationToken token) => Locked(async () =>
    {
        if (partner == default || resume.OperationId == default || resume.Started == default ||
            resume.Decisions.Any(p => !Enum.IsDefined(p.Value) || p.Key.Length > 512)) throw new InvalidDataException();
        var local = await LoadAsync<LocalSyncState>(LocalFile, token).ConfigureAwait(false);
        local.Pending[partner] = resume;
        await SaveAsync(LocalFile, local, token).ConfigureAwait(false);
        return true;
    }, token);

    public Task ApplyAsync(DeviceSnapshot original, SyncResult result, CancellationToken token,
        Func<CancellationToken, Task>? createMissing = null) => Locked(async () =>
    {
        if (!result.Preview.Complete) throw new InvalidOperationException("Es gibt noch offene Konflikte.");
        original.Validate();
        result.Target.Validate();
        await SyncTransaction.RunAsync(_directory, _app, async () =>
        {
            var history = await LoadAsync<SyncHistory>(HistoryFile, token).ConfigureAwait(false);
            if (history.Fingerprint() != original.History.Fingerprint()) throw Changed();
            if (createMissing != null) await createMissing(token).ConfigureAwait(false);
            foreach (var target in result.Target.Vaults)
            {
                var store = _stores[target.Kind];
                if (!store.Open()) throw new InvalidOperationException("Ein benötigter Tresor ist gesperrt.");
                var before = original.Vaults.SingleOrDefault(x => x.Kind == target.Kind) ?? new VaultState { Kind = target.Kind };
                var expected = before.Fingerprint();
                var actual = await store.Store.GetStateAsync(token).ConfigureAwait(false);
                if (actual.Fingerprint() != expected || target.Trash.Values.Any(t => t.ExpiresAt <= DateTimeOffset.UtcNow))
                    throw Changed();
                if (original.Vaults.All(x => x.Kind != target.Kind) || expected != target.Fingerprint())
                    await store.Store.SaveStateAsync(target, expected, token).ConfigureAwait(false);
            }
            if (history.Fingerprint() != result.Target.History.Fingerprint())
                await SaveAsync(HistoryFile, result.Target.History, token).ConfigureAwait(false);
        }, token).ConfigureAwait(false);
        return true;
    }, token);

    private static InvalidOperationException Changed() => new("Der Bestand hat sich geändert. Bitte erneut vergleichen.");

    public Task CompleteAsync(SyncResult result, CancellationToken token) => Locked(async () =>
    {
        var key = await _files.ReadAllBytesAsync(PathFor(IdentityFile), token).ConfigureAwait(false);
        Guid device;
        try
        {
            using var identity = SyncIdentity.Import("Lokal", key);
            device = identity.Id;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        await SyncTransaction.RunAsync(_directory, _app, async () =>
        {
            var history = await LoadAsync<SyncHistory>(HistoryFile, token).ConfigureAwait(false);
            if (history.Fingerprint() != result.Target.History.Fingerprint()) throw Changed();
            var local = await LoadAsync<LocalSyncState>(LocalFile, token).ConfigureAwait(false);
            if (history.Reports.TryGetValue(result.OperationId, out var report))
            {
                var host = report.HostDevice == device;
                if (!host && report.PeerDevice != device) throw Changed();
                var other = host ? report.PeerDevice : report.HostDevice;
                report.Completed = true;
                local.Confirmed[other] = new(result.OperationId, host ? report.PeerName : report.HostName, report.Started,
                    result.Target.Vaults.ToDictionary(v => v.Kind, v => v.Items.ToDictionary(
                        p => p.Key, p => new KnownRevision(p.Value.Revision, p.Value.IsDeleted))));
                await SaveAsync(HistoryFile, history, token).ConfigureAwait(false);
            }
            foreach (var key in local.Pending.Where(p => p.Value.OperationId == result.OperationId).Select(p => p.Key).ToList())
                local.Pending.Remove(key);
            await SaveAsync(LocalFile, local, token).ConfigureAwait(false);
        }, token).ConfigureAwait(false);
        return true;
    }, token);

}
