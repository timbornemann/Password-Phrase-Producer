namespace Password_Phrase_Producer.Services.DeviceSync;

internal sealed record DeviceOverview(SyncHistory History, LocalSyncState Local,
    Dictionary<Guid, Dictionary<VaultKind, MergeCount>> Changes);

public sealed partial class SyncWorkspace
{
    internal Task<DeviceOverview> OverviewAsync(bool calculate, CancellationToken token) => Locked(async () =>
    {
        var history = await LoadAsync<SyncHistory>(HistoryFile, token).ConfigureAwait(false);
        history.Validate();
        var local = await LoadAsync<LocalSyncState>(LocalFile, token).ConfigureAwait(false);
        Dictionary<Guid, Dictionary<VaultKind, MergeCount>> changes = [];
        if (calculate)
        {
            foreach (var (kind, store) in _stores)
            {
                if (!store.Open()) continue;
                var state = await ReadVaultAsync(kind, token).ConfigureAwait(false);
                foreach (var (device, direct) in local.Confirmed)
                {
                    if (!changes.TryGetValue(device, out var counts)) changes[device] = counts = [];
                    counts[kind] = CountChanges(state, direct.Vaults.GetValueOrDefault(kind) ?? []);
                }
            }
        }
        return new DeviceOverview(history, local, changes);
    }, token);

    internal static MergeCount CountChanges(VaultState state, Dictionary<Guid, KnownRevision> before)
    {
        int added = 0, updated = 0, removed = 0;
        var mapped = before.Where(e => !e.Value.Deleted).ToLookup(e => state.Resolve(e.Key));
        foreach (var item in state.Items.Values)
        {
            var previous = mapped[item.Id];
            if (item.IsDeleted) removed += previous.Count();
            else if (!previous.Any()) added++;
            else
            {
                removed += previous.Count() - 1;
                if (!previous.Any(entry => entry.Value.Revision == item.Revision)) updated++;
            }
        }
        return new(added, updated, removed, 0, 0);
    }

    internal Task RemoveReportsAsync(IReadOnlyCollection<Guid> selected, CancellationToken token) => Locked(async () =>
    {
        var history = await LoadAsync<SyncHistory>(HistoryFile, token).ConfigureAwait(false);
        history.Validate();
        foreach (var id in selected)
            if (history.Reports.Remove(id)) history.Removed.Add(id);
        await SaveAsync(HistoryFile, history, token).ConfigureAwait(false);
        return true;
    }, token);

    // A reset forgets the direct per-entry baseline, without claiming that the other device
    // has deleted its entries. A new review is required for any in-progress operation.
    internal Task ResetCheckpointAsync(VaultKind kind, CancellationToken token = default) => Locked(async () =>
    {
        var local = await LoadAsync<LocalSyncState>(LocalFile, token).ConfigureAwait(false);
        foreach (var pair in local.Confirmed.Values) pair.Vaults.Remove(kind);
        local.Pending.Clear();
        await SaveAsync(LocalFile, local, token).ConfigureAwait(false);
        return true;
    }, token);
}
