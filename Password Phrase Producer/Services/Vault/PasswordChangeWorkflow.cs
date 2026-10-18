using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Vault;

public enum PasswordChangeAction { Confirm, Discard, ClearPrevious }

/// <summary>Pure password transitions; persistence and revision checks belong to the vault service.</summary>
public static class PasswordChangeWorkflow
{
    public static PasswordVaultEntry WithCandidate(PasswordVaultEntry entry, string candidate, bool replacePending = false)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentException.ThrowIfNullOrEmpty(candidate);
        var result = entry.Clone();
        if (string.IsNullOrEmpty(entry.Password))
        {
            result.Password = candidate;
            result.PendingPassword = string.Empty;
        }
        else if (!string.Equals(candidate, entry.Password, StringComparison.Ordinal))
        {
            if (RequiresReplacementConfirmation(entry, candidate) && !replacePending)
                throw new InvalidOperationException("Es ist bereits ein anderes neues Passwort vorgemerkt.");
            result.PendingPassword = candidate;
        }
        return result;
    }

    public static bool RequiresReplacementConfirmation(PasswordVaultEntry entry, string candidate)
        => !string.IsNullOrEmpty(entry.PendingPassword) &&
           !string.Equals(candidate, entry.PendingPassword, StringComparison.Ordinal) &&
           !string.Equals(candidate, entry.Password, StringComparison.Ordinal);

    public static PasswordVaultEntry Apply(PasswordVaultEntry entry, PasswordChangeAction action)
    {
        var result = entry.Clone();
        switch (action)
        {
            case PasswordChangeAction.Confirm:
                if (string.IsNullOrEmpty(entry.PendingPassword))
                    throw new InvalidOperationException("Es ist kein Passwortwechsel vorgemerkt.");
                result.PreviousPassword = entry.Password;
                result.Password = entry.PendingPassword;
                result.PendingPassword = string.Empty;
                break;
            case PasswordChangeAction.Discard:
                result.PendingPassword = string.Empty;
                break;
            case PasswordChangeAction.ClearPrevious:
                result.PreviousPassword = string.Empty;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(action));
        }
        return result;
    }

    public static void RequireRevision(PasswordVaultEntry? current, DateTimeOffset? expected)
    {
        if (expected is null ? current is not null : current is null || current.IsDeleted || current.ModifiedAt != expected)
            throw new VaultEntryConflictException();
    }
}

public sealed class VaultEntryConflictException : InvalidOperationException
{
    public VaultEntryConflictException() : base("Der Eintrag wurde inzwischen geändert oder gelöscht. Bitte öffne ihn erneut, bevor du Änderungen speicherst.") { }
}
