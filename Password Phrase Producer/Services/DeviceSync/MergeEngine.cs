using System.Security.Cryptography;
using System.Text;

namespace Password_Phrase_Producer.Services.DeviceSync;

/// <summary>
/// A comparison never changes an input vault. Both participants replay it with the same
/// operation, roles, time and decisions before persisting a completed preview.
/// </summary>
public static class MergeEngine
{
    public static MergePreview Compare(IReadOnlyCollection<VaultState> host, IReadOnlyCollection<VaultState> peer,
        Guid operationId, DateTimeOffset now, Guid hostDevice, IReadOnlyDictionary<string, MergeChoice>? decisions = null)
    {
        if (operationId == Guid.Empty || hostDevice == Guid.Empty || now == default ||
            now > DateTimeOffset.MaxValue.AddDays(-7) || host.Count == 0 || host.Count != peer.Count ||
            host.Select(v => v.Kind).Distinct().Count() != host.Count ||
            !host.Select(v => v.Kind).Order().SequenceEqual(peer.Select(v => v.Kind).Order()))
            throw new InvalidDataException("Der Abgleich ist unvollständig oder ungültig.");

        foreach (var input in host.Concat(peer)) input.Validate();
        var result = new MergePreview();
        VaultState? authenticator = null;
        foreach (var local in host.OrderByDescending(v => v.Kind))
        {
            var remote = peer.Single(v => v.Kind == local.Kind);
            var session = new MergeSession(local, remote, operationId, now, hostDevice, decisions, authenticator);
            var merged = session.Run();
            if (local.Kind == VaultKind.Authenticator) authenticator = merged;
            result.Vaults.Add(merged);
            result.Conflicts.AddRange(session.Conflicts);
            result.Host[local.Kind] = session.Count(local);
            result.Peer[local.Kind] = session.Count(remote);
        }
        return result;
    }
}

internal sealed partial class MergeSession(VaultState host, VaultState peer, Guid operationId, DateTimeOffset now,
    Guid hostDevice, IReadOnlyDictionary<string, MergeChoice>? decisions, VaultState? authenticator)
{
    private readonly VaultState _result = new() { Kind = host.Kind };
    internal List<MergeConflict> Conflicts { get; } = [];

    internal VaultState Run()
    {
        MergeHistory();
        var left = host.Items.Values.ToLookup(x => _result.Resolve(x.Id));
        var right = peer.Items.Values.ToLookup(x => _result.Resolve(x.Id));
        var hostOnly = new List<Guid>();
        var peerOnly = new List<Guid>();
        var superseded = new HashSet<Guid>();

        foreach (var id in left.Select(g => g.Key).Union(right.Select(g => g.Key)).Order())
        {
            // A third device can still have multiple old IDs for a previously coalesced entry.
            // Compare against the canonical copy first, then consider independent old-ID edits.
            var a = left[id].OrderBy(x => x.Id != id).ThenBy(x => x.Id).ToArray();
            var b = right[id].OrderBy(x => x.Id != id).ThenBy(x => x.Id).ToArray();
            var inputs = a.Concat(b).ToArray();
            foreach (var old in inputs)
            {
                if (inputs.Any(x => x.Ancestors.Contains(old.Revision))) superseded.Add(old.Revision);
                else if (_result.Purged.Contains(old.Revision)) throw Invalid();
            }

            var item = a.Length == 0 ? b[0] : b.Length == 0 ? a[0] : Reconcile(id, a[0], b[0]);
            foreach (var extra in a.Skip(1)) item = Reconcile(id, extra, item);
            foreach (var extra in b.Skip(1)) item = Reconcile(id, item, extra);

            var projected = Project(item);
            if (!ReferenceEquals(projected, item) || item.Id != id)
            {
                if (ReferenceEquals(projected, item)) projected = item.Clone();
                Stamp(projected, id, item, null, "project", MergeFields.Changed(item, projected).ToHashSet());
            }
            else if (inputs.Contains(item))
                projected = item.Clone();

            _result.Items.Add(id, projected);
            if (item.IsDeleted) continue;
            if (a.Length == 0) peerOnly.Add(id);
            if (b.Length == 0) hostOnly.Add(id);
        }

        FindDuplicates(hostOnly, peerOnly);
        FlattenAliases();
        foreach (var source in host.Items.Values.Concat(peer.Items.Values))
        {
            var final = _result.Items[_result.Resolve(source.Id)];
            if (source.DraftId is { } draft && final.DraftId != draft)
                _result.DiscardedDrafts.Add(draft);

            // Ancestors were already processed by the device that superseded them. In particular,
            // pre-coalescence copies must not recreate a purged or expired canonical version.
            if (!source.IsDeleted && !superseded.Contains(source.Revision) &&
                !MergeFields.Equivalent(source, final, ignoreDraft: true) && !AlreadyArchived(source))
                _result.Archive(source, ArchiveReason.Merged, now, hostDevice);
        }
        _result.Validate();
        return _result;
    }

    private bool AlreadyArchived(SyncItem source)
    {
        if (_result.Trash.ContainsKey(source.Revision) || _result.Purged.Contains(source.Revision)) return true;
        // Confirming X on one device and discarding it on the other has just one former
        // active version. A draft-only edit must not duplicate it or restart its lifetime.
        if (source.Fields.GetValueOrDefault(MergeFields.Draft) != source.Revision) return false;
        var active = source.Fields.Where(pair => pair.Key != MergeFields.Draft).ToArray();
        if (active.Any(pair => pair.Value == source.Revision)) return false;
        return source.Ancestors.Any(id => _result.Trash.TryGetValue(id, out var entry) &&
            active.All(pair => entry.Item.Fields.GetValueOrDefault(pair.Key) == pair.Value)) ||
            active.All(pair => _result.Purged.Contains(pair.Value));
    }

    private void MergeHistory()
    {
        _result.Purged.UnionWith(host.Purged);
        _result.Purged.UnionWith(peer.Purged);
        _result.DiscardedDrafts.UnionWith(host.DiscardedDrafts);
        _result.DiscardedDrafts.UnionWith(peer.DiscardedDrafts);

        MergeAliases();

        foreach (var entry in host.Trash.Values.Concat(peer.Trash.Values))
        {
            if (_result.Purged.Contains(entry.Id)) continue;
            if (_result.Trash.TryGetValue(entry.Id, out var previous))
            {
                if (previous.Item.Fingerprint() != entry.Item.Fingerprint()) throw Invalid();
                if (previous.ExpiresAt < entry.ExpiresAt ||
                    previous.ExpiresAt == entry.ExpiresAt && previous.Origin.CompareTo(entry.Origin) <= 0) continue;
            }
            _result.Trash[entry.Id] = SnapshotJson.Copy(entry);
        }
        _result.Prune(now);
    }

    private void MergeAliases()
    {
        // Two offline pairs may both have merged A, once into B and once into C.
        // Treat B and C as versions of the same identity and reconcile their content.
        // Visit all edges before flattening so that even a cycle on an alternative path fails.
        var edges = host.Aliases.Concat(peer.Aliases).Distinct().ToLookup(edge => edge.Key, edge => edge.Value);
        var incoming = edges.SelectMany(group => group).GroupBy(id => id).ToDictionary(g => g.Key, g => g.Count());
        var pending = new Queue<Guid>(edges.Select(g => g.Key).Where(id => !incoming.ContainsKey(id)));
        var order = new Stack<Guid>();
        while (pending.TryDequeue(out var source))
        {
            order.Push(source);
            foreach (var target in edges[source])
                if (--incoming[target] == 0 && edges.Contains(target)) pending.Enqueue(target);
        }
        if (order.Count != edges.Count) throw Invalid();
        foreach (var id in order)
        {
            var targets = edges[id].Select(_result.Resolve).Distinct().Order().ToArray();
            _result.Aliases[id] = targets[0];
            foreach (var other in targets.Skip(1)) _result.Aliases[other] = targets[0];
        }
        FlattenAliases();
    }

    private void FlattenAliases()
    {
        foreach (var source in _result.Aliases.Keys.ToArray())
            _result.Aliases[source] = _result.Resolve(source);
    }

    // Only affirmative evidence retires an existing draft or link. A missing vault or account
    // may simply be offline. Never consult a deletion index before resolving the surviving ID.
    private SyncItem Project(SyncItem input)
    {
        if (input.Password is not { } password) return input;
        var link = password.AuthenticatorEntryId;
        if (link.HasValue && authenticator is not null)
        {
            link = authenticator.Resolve(link.Value);
            if (authenticator.Items.TryGetValue(link.Value, out var otp) && otp.IsDeleted) link = null;
        }
        bool discard = input.DraftId is { } draft && _result.DiscardedDrafts.Contains(draft);
        if (!discard && password.AuthenticatorEntryId == link) return input;
        var copy = input.Clone();
        copy.Password!.AuthenticatorEntryId = link;
        if (discard)
        {
            copy.DraftId = null;
            copy.Password.PendingPassword = "";
        }
        return copy;
    }

    private SyncItem Reconcile(Guid id, SyncItem left, SyncItem right)
    {
        if (left.Revision == right.Revision)
        {
            if (left.Fingerprint() == right.Fingerprint()) return left;
        }
        else
        {
            if (left.ContainsRevision(right.Revision) && right.ContainsRevision(left.Revision)) throw Invalid();
            if (left.ContainsRevision(right.Revision)) return left;
            if (right.ContainsRevision(left.Revision)) return right;
        }
        return Combine(id, Project(left), Project(right), duplicate: false);
    }

    // Build deterministic, value-independent revision IDs. An opaque ID can safely outlive the
    // seven-day archive. It must not be a persistent hash of credentials or any removed field.
    private void Stamp(SyncItem item, Guid id, SyncItem a, SyncItem? b, string choice, HashSet<string> changed)
    {
        var stamp = now;
        if (stamp <= a.ModifiedAt) stamp = Next(a.ModifiedAt);
        if (b is not null && stamp <= b.ModifiedAt) stamp = Next(b.ModifiedAt);
        var name = $"merge-1/{operationId:N}/{_result.Kind}/{id:N}/{a.Revision:N}/{b?.Revision:N}/{choice}" +
                   $"/{item.DraftId:N}/{item.Password?.AuthenticatorEntryId:N}";
        item.Revision = new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(name)).AsSpan(0, 16));
        item.Id = id;
        item.Origin = hostDevice;
        item.ModifiedAt = stamp;
        item.Ancestors.Add(a.Revision);
        item.Ancestors.UnionWith(a.Ancestors);
        if (b is not null)
        {
            item.Ancestors.Add(b.Revision);
            item.Ancestors.UnionWith(b.Ancestors);
        }
        if (item.IsDeleted) item.Fields.Clear();
        else foreach (var field in MergeFields.Changed(null, item))
            if (changed.Contains(field) || !item.Fields.ContainsKey(field)) item.Fields[field] = item.Revision;

        if (item.Password is { } p)
        {
            p.Id = id;
            p.ModifiedAt = stamp;
            if (p.Password.Length != 0)
                p.PasswordChangedAt = new[] { a, b }.Where(x => x?.Password?.Password == p.Password)
                    .Min(x => x!.Password!.PasswordChangedAt ?? x.ModifiedAt);
        }
        if (item.Totp is { } otp)
        {
            otp.Id = id;
            otp.ModifiedAt = stamp;
        }

        static DateTimeOffset Next(DateTimeOffset value) =>
            value == DateTimeOffset.MaxValue ? throw Invalid() : value.ToUniversalTime().AddTicks(1);
    }

    internal MergeCount Count(VaultState original)
    {
        int added = 0, updated = 0, removed = 0;
        var mapped = original.Items.Values.Where(x => !x.IsDeleted).ToLookup(x => _result.Resolve(x.Id));
        foreach (var final in _result.Items.Values)
        {
            var before = mapped[final.Id];
            if (final.IsDeleted) removed += before.Count();
            else if (!before.Any()) added++;
            else
            {
                removed += before.Count() - 1;
                if (!before.Any(old => MergeFields.Equivalent(old, final))) updated++;
            }
        }
        int trash = _result.Trash.Values.Count(x => !original.Trash.TryGetValue(x.Id, out var old) ||
                    x.ExpiresAt != old.ExpiresAt) + _result.Purged.Except(original.Purged).Count();
        return new(added, updated, removed, trash, Conflicts.Count);
    }

    private static InvalidDataException Invalid() =>
        new("Die Versionsgeschichte des Tresors ist widersprüchlich. Der Abgleich wurde abgebrochen.");
}
