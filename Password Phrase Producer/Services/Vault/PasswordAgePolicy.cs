using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Vault;

public static class PasswordAgePolicy
{
    public const int ReminderAfterDays = 180;

    public static DateTimeOffset? LastKnownChange(PasswordVaultEntry entry)
    {
        // Older snapshots only record the last edit. This is a conservative lower
        // bound for password age; never pretend to know an earlier change date.
        if (entry.PasswordChangedAt is { } changed && changed != default) return changed;
        return entry.ModifiedAt != default ? entry.ModifiedAt : null;
    }

    public static bool IsReminderDue(PasswordVaultEntry entry, DateTimeOffset now)
        => !entry.IsDeleted && !string.IsNullOrEmpty(entry.Password) &&
           LastKnownChange(entry) is { } changed && now - changed >= TimeSpan.FromDays(ReminderAfterDays);
}
