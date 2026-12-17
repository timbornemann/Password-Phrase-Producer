using System.Security.Cryptography;
using System.Text;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;

namespace Password_Phrase_Producer.Services.DeviceSync;

public sealed partial class VaultState
{
    // A legacy version has no causal proof. Use a fresh revision per migration. Derive only
    // the one-time migration markers from non-secret metadata so a reimport cannot renew them.
    private static Guid LegacyMarker(string purpose, Guid id, DateTimeOffset time) =>
        new(SHA256.HashData(Encoding.UTF8.GetBytes($"legacy/{purpose}/{id:N}/{time.UtcTicks}")).AsSpan(0, 16));

    private static DateTimeOffset KnownTime(DateTimeOffset value) =>
        value == default ? DateTimeOffset.UnixEpoch : value;

    public static VaultState FromPasswords(VaultKind kind, IEnumerable<PasswordVaultEntryDto> entries)
    {
        if (kind == VaultKind.Authenticator) throw Invalid();
        var state = new VaultState { Kind = kind };
        state.ApplyPasswords(entries, true);
        return state;
    }

    public static VaultState FromTotp(IEnumerable<TotpEntryDto> entries)
    {
        var state = new VaultState { Kind = VaultKind.Authenticator };
        state.ApplyTotp(entries, true);
        return state;
    }

    public List<PasswordVaultEntryDto> Passwords() => Items.Values.Select(x => x.Password is { } p
        ? SnapshotJson.Copy(p) : new PasswordVaultEntryDto { Id = x.Id, IsDeleted = true, ModifiedAt = x.ModifiedAt }).ToList();

    public List<TotpEntryDto> Totps() => Items.Values.Select(x => x.Totp is { } t
        ? SnapshotJson.Copy(t) : new TotpEntryDto { Id = x.Id, IsDeleted = true, ModifiedAt = x.ModifiedAt }).ToList();

    public void UpdatePasswords(IEnumerable<PasswordVaultEntryDto> entries) => ApplyPasswords(entries, false);
    public void UpdateTotp(IEnumerable<TotpEntryDto> entries) => ApplyTotp(entries, false);

    private void ApplyPasswords(IEnumerable<PasswordVaultEntryDto> entries, bool migrate)
    {
        if (Kind == VaultKind.Authenticator) throw Invalid();
        var seen = new HashSet<Guid>();
        var now = DateTimeOffset.UtcNow;
        foreach (var source in entries)
        {
            var p = SnapshotJson.Copy(source);
            if (p.Id == Guid.Empty && migrate) p.Id = Guid.NewGuid();
            if (p.Id == Guid.Empty || !seen.Add(p.Id)) throw Invalid();
            p.ModifiedAt = KnownTime(p.ModifiedAt);
            if (migrate && !p.IsDeleted && !string.IsNullOrEmpty(p.PreviousPassword))
            {
                var old = new PasswordVaultEntryDto { Id = p.Id, ModifiedAt = DateTimeOffset.UnixEpoch, Password = p.PreviousPassword };
                Archive(new SyncItem
                {
                    Id = p.Id, Revision = LegacyMarker("previous", p.Id, p.ModifiedAt),
                    ModifiedAt = old.ModifiedAt, Password = old
                }, ArchiveReason.LegacyPassword, now, SyncIdentity.LocalId);
            }
            p.PreviousPassword = "";
            if (p.IsDeleted && migrate && p.ModifiedAt > now.AddDays(-7) && p.ModifiedAt <= now &&
                (!string.IsNullOrEmpty(p.Password) || !string.IsNullOrEmpty(p.FreeText)))
            {
                p.IsDeleted = false;
                p.PendingPassword = "";
                Archive(new SyncItem { Id = p.Id, Revision = LegacyMarker("deleted", p.Id, p.ModifiedAt),
                    ModifiedAt = p.ModifiedAt, Password = p }, ArchiveReason.Deleted, p.ModifiedAt, SyncIdentity.LocalId);
                p.IsDeleted = true;
            }
            var item = new SyncItem { Id = p.Id, ModifiedAt = p.ModifiedAt, IsDeleted = p.IsDeleted };
            if (!p.IsDeleted)
            {
                item.Password = PasswordVaultEntryDto.FromModel(p.ToModel());
                if (item.Password.PendingPassword.Length != 0)
                    item.DraftId = Items.TryGetValue(p.Id, out var previous) &&
                        previous.Password?.PendingPassword == item.Password.PendingPassword
                        ? previous.DraftId : migrate ? LegacyMarker("pending", p.Id, p.ModifiedAt) : Guid.NewGuid();
            }
            Record(item, now);
        }
        MarkMissing(seen, now);
    }

    private void ApplyTotp(IEnumerable<TotpEntryDto> entries, bool migrate)
    {
        if (Kind != VaultKind.Authenticator) throw Invalid();
        var seen = new HashSet<Guid>();
        var now = DateTimeOffset.UtcNow;
        foreach (var source in entries)
        {
            var t = SnapshotJson.Copy(source);
            if (t.Id == Guid.Empty && migrate) t.Id = Guid.NewGuid();
            if (t.Id == Guid.Empty || !seen.Add(t.Id)) throw Invalid();
            t.ModifiedAt = KnownTime(t.ModifiedAt);
            if (t.IsDeleted && migrate && t.ModifiedAt > now.AddDays(-7) && t.ModifiedAt <= now && t.Secret is { Length: > 0 })
            {
                t.IsDeleted = false;
                Archive(new SyncItem { Id = t.Id, Revision = LegacyMarker("deleted", t.Id, t.ModifiedAt),
                    ModifiedAt = t.ModifiedAt, Totp = t }, ArchiveReason.Deleted, t.ModifiedAt, SyncIdentity.LocalId);
                t.IsDeleted = true;
            }
            Record(new SyncItem { Id = t.Id, ModifiedAt = t.ModifiedAt, IsDeleted = t.IsDeleted, Totp = t.IsDeleted ? null : t }, now);
        }
        MarkMissing(seen, now);
    }

    private void MarkMissing(HashSet<Guid> seen, DateTimeOffset now)
    {
        foreach (var id in Items.Keys.Except(seen).ToArray())
            if (!Items[id].IsDeleted) Record(new SyncItem { Id = id, IsDeleted = true, ModifiedAt = now }, now);
        Prune(now);
    }

    private void Record(SyncItem item, DateTimeOffset now, ArchiveReason reason = ArchiveReason.Edited)
    {
        Items.TryGetValue(item.Id, out var previous);
        var changes = MergeFields.Changed(previous, item).ToArray();
        item.Revision = Guid.NewGuid();
        item.Origin = SyncIdentity.LocalId;
        if (previous != null)
        {
            var ageChanged = previous.Password?.PasswordChangedAt != item.Password?.PasswordChangedAt;
            var usageChanged = previous.Password?.BackupCodesModifiedAt != item.Password?.BackupCodesModifiedAt ||
                previous.Password?.BackupCodeUsageBaseModifiedAt != item.Password?.BackupCodeUsageBaseModifiedAt;
            if (previous.IsDeleted == item.IsDeleted && changes.Length == 0 && !ageChanged && !usageChanged) return;
            if (previous.DraftId is Guid draft && draft != item.DraftId) DiscardedDrafts.Add(draft);
            if (item.IsDeleted || changes.Any(group => group != MergeFields.Draft))
                Archive(previous, item.IsDeleted ? ArchiveReason.Deleted : reason, now, item.Origin);
            item.Ancestors = [.. previous.Ancestors, previous.Revision];
            if (!item.IsDeleted) item.Fields = new(previous.Fields);
            if (!item.IsDeleted && ageChanged) item.Fields[MergeFields.Login] = item.Revision;
            if (!item.IsDeleted && usageChanged) item.Fields[MergeFields.Usage] = item.Revision;
        }
        foreach (var group in changes) item.Fields[group] = item.Revision;
        Items[item.Id] = item;
    }
}
