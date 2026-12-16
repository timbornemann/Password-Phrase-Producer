using System;
using System.Collections.Generic;
using System.Linq;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Vault;

/// <summary>
/// Interface for entities that can be identified by a unique ID.
/// </summary>
public interface IIdentifiable
{
    Guid Id { get; }
}

/// <summary>
/// Interface for entities that have a modification timestamp.
/// </summary>
public interface ITimestamped
{
    DateTimeOffset ModifiedAt { get; }
}

/// <summary>
/// Result of a merge operation.
/// </summary>
public class MergeResult<T>
{
    public List<T> MergedEntries { get; set; } = new();
    public int AddedCount { get; set; }
    public int UpdatedCount { get; set; }
    public int UnchangedCount { get; set; }
}

/// <summary>
/// Service for merging vault entries with intelligent conflict resolution.
/// </summary>
public class VaultMergeService
{
    // Synced revisions may originate on a device whose clock is ahead of this one.
    internal static DateTimeOffset NextRevision(DateTimeOffset previous)
    {
        var now = DateTimeOffset.UtcNow;
        if (now > previous) return now;
        if (previous == DateTimeOffset.MaxValue)
            throw new InvalidDataException("Der Änderungszeitpunkt des Eintrags ist ungültig.");
        return previous.ToUniversalTime().AddTicks(1);
    }

    // A replay of the same revision must not resurrect a deleted entry.
    private static bool PreferIncoming<T>(T current, T incoming, Func<T, DateTimeOffset> timestamp)
    {
        var comparison = timestamp(incoming).CompareTo(timestamp(current));
        return comparison > 0 || comparison == 0 &&
            current is IDeletable { IsDeleted: false } && incoming is IDeletable { IsDeleted: true };
    }

    private static T MergeRevisions<T>(T current, T incoming, Func<T, DateTimeOffset> timestamp)
    {
        if (current is not PasswordVaultEntry local || incoming is not PasswordVaultEntry remote)
            return PreferIncoming(current, incoming, timestamp) ? incoming : current;

        // A usage-only revision may be newer than an independent password edit or deletion.
        var localContent = local.BackupCodeUsageBaseModifiedAt ?? timestamp(current);
        var remoteContent = remote.BackupCodeUsageBaseModifiedAt ?? timestamp(incoming);
        bool takeRemote = remoteContent != localContent ? remoteContent > localContent
            : local.IsDeleted != remote.IsDeleted ? remote.IsDeleted : timestamp(incoming) > timestamp(current);
        var winner = takeRemote ? remote : local;
        var other = takeRemote ? local : remote;
        if (winner.IsDeleted || other.IsDeleted) return takeRemote ? incoming : current;

        var merged = MergeIndependentChanges(winner, other);
        return (T)(object)merged;
    }

    private static PasswordVaultEntry MergeIndependentChanges(PasswordVaultEntry winner, PasswordVaultEntry other)
    {
        // A replacement retires the whole old list, even if a provider reuses a value.
        var differentLists = winner.BackupCodesReplacedAt != other.BackupCodesReplacedAt;
        var useOtherList = differentLists
            ? Nullable.Compare(other.BackupCodesReplacedAt, winner.BackupCodesReplacedAt) > 0
            : Nullable.Compare(other.BackupCodesModifiedAt, winner.BackupCodesModifiedAt) > 0;
        var list = useOtherList ? other : winner;
        var source = useOtherList ? winner : other;
        PasswordVaultEntry? merged = null;
        if (useOtherList)
        {
            merged = winner.Clone();
            merged.CopyBackupCodesFrom(list);
        }

        if (!differentLists && source.BackupCodeUses.Length > 0)
        {
            // Codes can move after a removal. Match opaque values only inside this entry.
            for (int i = 0; i < list.BackupCodes.Length; i++)
            {
                var index = Array.IndexOf(source.BackupCodes, list.BackupCodes[i]);
                if (index < 0 || source.BackupCodeUses[index] is not { } candidate) continue;
                var current = list.BackupCodeUses.Length == 0 ? null : list.BackupCodeUses[i];
                if (current is not null && (candidate.ChangedAt < current.ChangedAt ||
                    candidate.ChangedAt == current.ChangedAt && (current.UsedAt.HasValue || !candidate.UsedAt.HasValue)))
                    continue;

                merged ??= winner.Clone();
                if (merged.BackupCodeUses.Length == 0) merged.BackupCodeUses = new BackupCodeUse?[list.BackupCodes.Length];
                merged.BackupCodeUses[i] = candidate;
            }
        }

        if (AutofillAssignments.Merge(winner, other) is { } assignments)
        {
            merged ??= winner.Clone();
            assignments.CopyTo(merged);
        }
        if (merged is null) return winner;
        // Make a distinct, deterministic revision for a combined result. Replaying
        // either input then leaves this revision untouched.
        var latest = winner.ModifiedAt > other.ModifiedAt ? winner.ModifiedAt : other.ModifiedAt;
        if (latest == DateTimeOffset.MaxValue)
            throw new InvalidDataException("Der Änderungszeitpunkt des Eintrags ist ungültig.");
        merged.BackupCodeUsageBaseModifiedAt ??= winner.ModifiedAt;
        if (!string.IsNullOrEmpty(winner.Password))
            merged.PasswordChangedAt = PasswordAgePolicy.LastKnownChange(winner);
        merged.ModifiedAt = latest.ToUniversalTime().AddTicks(1);
        return merged;
    }

    /// <summary>
    /// Merges incoming entries with existing entries based on ID and modification timestamp.
    /// </summary>
    /// <typeparam name="T">Type that implements both IIdentifiable and ITimestamped</typeparam>
    /// <param name="existing">Current entries in the vault</param>
    /// <param name="incoming">Entries to merge from import</param>
    /// <returns>Merge result containing the merged list and statistics</returns>
    public MergeResult<T> MergeEntries<T>(IList<T> existing, IList<T> incoming)
        where T : IIdentifiable, ITimestamped
        => MergeEntries(existing, incoming, entry => entry.Id, entry => entry.ModifiedAt);

    /// <summary>
    /// Simple merge for entities without the full interface - uses Func delegates for property access.
    /// </summary>
    public MergeResult<T> MergeEntries<T>(
        IList<T> existing,
        IList<T> incoming,
        Func<T, Guid> idSelector,
        Func<T, DateTimeOffset> timestampSelector)
    {
        var result = new MergeResult<T>();
        existing = (existing ?? Array.Empty<T>()).GroupBy(idSelector)
            .Select(group => group.Aggregate((best, next) => MergeRevisions(best, next, timestampSelector))).ToList();
        incoming = (incoming ?? Array.Empty<T>()).GroupBy(idSelector)
            .Select(group => group.Aggregate((best, next) => MergeRevisions(best, next, timestampSelector))).ToList();
        
        // Handle null or empty inputs defensively
        if (existing is null || existing.Count == 0)
        {
            // No existing entries - just add all incoming entries
            result.MergedEntries.AddRange(incoming ?? new List<T>());
            result.AddedCount = incoming?.Count ?? 0;
            return result;
        }
        
        if (incoming is null || incoming.Count == 0)
        {
            // No incoming entries - keep all existing entries
            result.MergedEntries.AddRange(existing);
            result.UnchangedCount = existing.Count;
            return result;
        }
        
        // Build dictionary of existing entries, handling potential duplicates by keeping the first occurrence
        var existingDict = new Dictionary<Guid, T>();
        foreach (var entry in existing)
        {
            var id = idSelector(entry);
            if (!existingDict.ContainsKey(id))
            {
                existingDict[id] = entry;
            }
        }
        
        var processedIds = new HashSet<Guid>();

        foreach (var incomingEntry in incoming)
        {
            var id = idSelector(incomingEntry);
            processedIds.Add(id);

            if (existingDict.TryGetValue(id, out var existingEntry))
            {
                var merged = MergeRevisions(existingEntry, incomingEntry, timestampSelector);
                result.MergedEntries.Add(merged);
                if (EqualityComparer<T>.Default.Equals(merged, existingEntry)) result.UnchangedCount++;
                else result.UpdatedCount++;
            }
            else
            {
                result.MergedEntries.Add(incomingEntry);
                result.AddedCount++;
            }
        }

        foreach (var existingEntry in existing)
        {
            if (!processedIds.Contains(idSelector(existingEntry)))
            {
                result.MergedEntries.Add(existingEntry);
                result.UnchangedCount++;
            }
        }

        return result;
    }
}

