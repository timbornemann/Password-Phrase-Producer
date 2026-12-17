using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Autofill;
using Password_Phrase_Producer.Services.Vault;
using static Password_Phrase_Producer.Services.DeviceSync.MergeFields;

namespace Password_Phrase_Producer.Services.DeviceSync;

internal sealed partial class MergeSession
{
    // A group is newer only if the other revision did not yet include its last edit.
    // The device clock never selects an entire entry or decides a login conflict.
    private static SyncItem? NewerField(SyncItem a, SyncItem b, string field)
    {
        if (!a.Fields.TryGetValue(field, out var x) || !b.Fields.TryGetValue(field, out var y)) return null;
        bool seenX = b.ContainsRevision(x), seenY = a.ContainsRevision(y);
        if (seenX == seenY) return null;
        return seenX ? b : a;
    }

    private SyncItem Combine(Guid id, SyncItem a, SyncItem b, bool duplicate, MergeChoice? duplicateChoice = null)
    {
        // Equal revisions with different payloads have already failed the exact fingerprint
        // comparison. Never silently choose between them, even on a metadata-only discrepancy.
        bool equivalent = a.Revision != b.Revision && Equivalent(a, b);
        bool common = a.Revision != b.Revision && a.Ancestors.Overlaps(b.Ancestors);
        if (equivalent || duplicate || !common || a.IsDeleted || b.IsDeleted)
        {
            var choice = duplicateChoice;
            if (!equivalent && !duplicate)
                choice = Decide(a, b, a.IsDeleted || b.IsDeleted ? MergeIssue.DeleteEdit : MergeIssue.FirstSync);
            var winner = choice switch
            {
                MergeChoice.Peer => b,
                MergeChoice.Host => a,
                _ => a.Revision.CompareTo(b.Revision) <= 0 ? a : b
            };
            var selected = winner.Clone();
            if (equivalent && selected.Password != null) MergeTargets(selected, a.Password!, b.Password!);
            var renewed = Changed(null, selected).Where(key =>
                a.Fields.GetValueOrDefault(key) != b.Fields.GetValueOrDefault(key) || !equivalent).ToHashSet();
            Stamp(selected, id, a, b, choice?.ToString() ?? "equal", renewed);
            return selected;
        }

        var groups = Changed(a, b).ToHashSet();
        var sources = groups.ToDictionary(field => field, field => NewerField(a, b, field));
        var contested = sources.Where(pair => pair.Value is null).Select(pair => pair.Key).ToHashSet();
        bool mergeUses = false, mergeTargets = false;
        if (a.Password is { } p && b.Password is { } q)
        {
            // Discarding X must not also discard an independent draft Y.
            if (contested.Contains(Draft) && (a.DraftId == null || b.DraftId == null || p.PendingPassword == q.PendingPassword))
            {
                sources[Draft] = a.DraftId == null ? b : b.DraftId == null ? a :
                    a.DraftId.Value.CompareTo(b.DraftId.Value) <= 0 ? a : b;
                contested.Remove(Draft);
            }

            // Do not silently bind a different password to a parallel change of login targets.
            if (groups.Contains(Login) && groups.Contains(Targets) &&
                (sources[Login] == null || sources[Login] != sources[Targets]))
                contested.UnionWith([Login, Targets]);
            else if (contested.Contains(Targets) && !IncompatibleSigners(p, q))
            {
                mergeTargets = true;
                contested.Remove(Targets);
            }

            if (contested.Contains(Codes) || p.BackupCodesReplacedAt != q.BackupCodesReplacedAt &&
                groups.Contains(Usage) && sources[Codes] != sources[Usage])
            {
                // A new list is a new generation even if the provider recycled a code value.
                contested.UnionWith([Codes, Usage]);
            }
            else if (p.BackupCodesReplacedAt == q.BackupCodesReplacedAt &&
                     (contested.Contains(Usage) || groups.Contains(Codes) && (p.BackupCodeUses.Length > 0 || q.BackupCodeUses.Length > 0)))
            {
                mergeUses = true;
                contested.Remove(Usage);
            }
        }

        MergeChoice? decision = contested.Count == 0 ? null : Decide(a, b, MergeIssue.ConcurrentEdit, contested);
        foreach (var group in contested) sources[group] = decision == MergeChoice.Peer ? b : a;
        var merged = a.Clone();
        var renewedFields = new HashSet<string>();
        foreach (var field in Changed(null, merged))
        {
            // Even when the values agree, absorb independent revisions. A later offline
            // edit can then be related to either branch without retaining the old value.
            var source = sources.TryGetValue(field, out var selected) ? selected : NewerField(a, b, field);
            if (source == b) CopyField(merged, b, field);
            if (contested.Contains(field) || source == null && a.Fields.GetValueOrDefault(field) != b.Fields.GetValueOrDefault(field))
                renewedFields.Add(field);
            else if (source != null && source.Fields.TryGetValue(field, out var version))
                merged.Fields[field] = version;
        }
        if (mergeUses)
        {
            var list = sources.GetValueOrDefault(Codes) ?? a;
            merged.Password!.BackupCodeUses = [.. list.Password!.BackupCodeUses];
            MergeUsage(merged.Password, (list == a ? b : a).Password!);
            renewedFields.Add(Usage);
        }
        if (mergeTargets)
        {
            MergeTargets(merged, a.Password!, b.Password!);
            renewedFields.Add(Targets);
        }
        if (merged.Password is { } login && merged.DraftId.HasValue && login.PendingPassword == login.Password)
        {
            merged.DraftId = null;
            login.PendingPassword = "";
            renewedFields.Add(Draft);
        }
        Stamp(merged, id, a, b, decision?.ToString() ?? "fields", renewedFields);
        return merged;
    }

    private static void CopyField(SyncItem target, SyncItem source, string field)
    {
        if (source.Totp is { } otp)
        {
            if (field == Category) target.Totp!.Category = otp.Category;
            else if (field == Otp)
            {
                var category = target.Totp!.Category;
                target.Totp = SnapshotJson.Copy(otp);
                target.Totp.Category = category;
            }
            return;
        }

        var p = target.Password!;
        var q = source.Password!;
        switch (field)
        {
            case Login:
                p.Username = q.Username;
                p.Password = q.Password;
                p.PasswordChangedAt = q.PasswordChangedAt;
                p.Url = q.Url;
                p.AuthenticatorEntryId = q.AuthenticatorEntryId;
                break;
            case MergeFields.Label: p.Label = q.Label; break;
            case Category: p.Category = q.Category; break;
            case Notes: p.Notes = q.Notes; break;
            case Text: p.FreeText = q.FreeText; break;
            case Draft:
                target.DraftId = source.DraftId;
                p.PendingPassword = q.PendingPassword;
                break;
            case Codes:
                p.BackupCodes = [.. q.BackupCodes];
                p.BackupCodesReplacedAt = q.BackupCodesReplacedAt;
                p.BackupCodesModifiedAt = q.BackupCodesModifiedAt;
                break;
            case Usage:
                p.BackupCodeUses = [.. q.BackupCodeUses];
                break;
            case Targets:
                p.AdditionalWebsites = q.AdditionalWebsites?.ToArray();
                p.AndroidApps = q.AndroidApps?.Select(AndroidAppBinding.Copy).ToArray();
                p.AutofillChanges = q.AutofillChanges == null ? null : new(q.AutofillChanges);
                break;
        }
    }

    private static void MergeUsage(PasswordVaultEntryDto target, PasswordVaultEntryDto other)
    {
        // Reuse the per-code revision/undo rules on just these lists. The selected list owns
        // membership and order. The other input may only supply newer usage for matching codes.
        PasswordVaultEntry Uses(PasswordVaultEntryDto entry) => new()
        {
            Id = target.Id, ModifiedAt = DateTimeOffset.UnixEpoch,
            BackupCodes = entry.BackupCodes, BackupCodeUses = entry.BackupCodeUses
        };
        var merged = new VaultMergeService().MergeEntries<PasswordVaultEntry>([Uses(target)], [Uses(other)]);
        target.BackupCodeUses = [.. merged.MergedEntries.Single().BackupCodeUses];
    }

    private static bool IncompatibleSigners(PasswordVaultEntryDto a, PasswordVaultEntryDto b) =>
        (a.AndroidApps ?? []).Join(b.AndroidApps ?? [], x => x.PackageName, y => y.PackageName,
            (x, y) => !AutofillTargets.SameApp(x, y)).Any(mismatch => mismatch);

    private static void MergeTargets(SyncItem target, PasswordVaultEntryDto a, PasswordVaultEntryDto b)
    {
        var left = a.ToModel();
        var assignments = AutofillAssignments.Merge(left, b.ToModel()) ?? AutofillAssignments.Read(left);
        var p = target.Password!;
        p.AndroidApps = assignments.Apps.Length == 0 ? null : assignments.Apps;
        p.AdditionalWebsites = assignments.Websites.Length == 0 ? null : assignments.Websites;
        p.AutofillChanges = assignments.Changes.Count == 0 ? null : assignments.Changes;
    }
}
