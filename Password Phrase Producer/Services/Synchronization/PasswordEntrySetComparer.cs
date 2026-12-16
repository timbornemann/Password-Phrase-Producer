using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Synchronization;

internal static class PasswordEntrySetComparer
{
    internal static bool AreEquivalent(IList<PasswordVaultEntry> first, IList<PasswordVaultEntry> second)
    {
        if (first.Count != second.Count) return false;

        var byId = new Dictionary<Guid, PasswordVaultEntry>(first.Count);
        foreach (var entry in first)
        {
            if (!byId.TryAdd(entry.Id, entry)) return false;
        }

        var seen = new HashSet<Guid>();
        foreach (var entry in second)
        {
            if (!seen.Add(entry.Id) ||
                !byId.TryGetValue(entry.Id, out var other) ||
                entry.ModifiedAt != other.ModifiedAt ||
                entry.IsDeleted != other.IsDeleted ||
                !SameEditableContent(entry, other) ||
                entry.BackupCodeUsageBaseModifiedAt != other.BackupCodeUsageBaseModifiedAt ||
                !AutofillAssignments.Equivalent(entry, other) ||
                entry.PasswordChangedAt != other.PasswordChangedAt)
            {
                return false;
            }
        }

        return true;
    }

    internal static bool SameEditableContent(PasswordVaultEntry entry, PasswordVaultEntry other) =>
        entry.Label == other.Label && entry.Username == other.Username &&
        entry.Password == other.Password && entry.PendingPassword == other.PendingPassword &&
        entry.PreviousPassword == other.PreviousPassword &&
        entry.BackupCodes.SequenceEqual(other.BackupCodes, StringComparer.Ordinal) &&
        entry.BackupCodeUses.SequenceEqual(other.BackupCodeUses) &&
        entry.BackupCodesReplacedAt == other.BackupCodesReplacedAt &&
        entry.BackupCodesModifiedAt == other.BackupCodesModifiedAt &&
        entry.AuthenticatorEntryId == other.AuthenticatorEntryId && entry.Category == other.Category &&
        entry.Url == other.Url && entry.Notes == other.Notes && entry.FreeText == other.FreeText;
}
