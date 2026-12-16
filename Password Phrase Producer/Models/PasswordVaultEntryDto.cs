using System.Text.Json.Serialization;

namespace Password_Phrase_Producer.Models;

public class PasswordVaultEntryDto
{
    public Guid Id { get; set; }

    public string Label { get; set; } = string.Empty;

    public string Username { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;

    public string PendingPassword { get; set; } = string.Empty;

    public string PreviousPassword { get; set; } = string.Empty;

    public string[] BackupCodes { get; set; } = [];

    public BackupCodeUse?[] BackupCodeUses { get; set; } = [];

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? BackupCodesReplacedAt { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? BackupCodesModifiedAt { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? BackupCodeUsageBaseModifiedAt { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? AuthenticatorEntryId { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string[]? AdditionalWebsites { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AndroidAppBinding[]? AndroidApps { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, DateTimeOffset>? AutofillChanges { get; set; }

    public string Category { get; set; } = string.Empty;

    public string Url { get; set; } = string.Empty;

    public string Notes { get; set; } = string.Empty;

    public string FreeText { get; set; } = string.Empty;

    public DateTimeOffset ModifiedAt { get; set; }
    public DateTimeOffset? PasswordChangedAt { get; set; }
    public bool IsDeleted { get; set; }

    public static PasswordVaultEntryDto FromModel(PasswordVaultEntry entry)
    {
        var targets = entry.IsDeleted ? null : AutofillAssignments.Read(entry);
        var backup = PrepareBackupCodes(entry.IsDeleted, entry.BackupCodes, entry.BackupCodeUses);
        return new PasswordVaultEntryDto
        {
            Id = entry.Id,
            Label = entry.Label,
            Username = entry.Username,
            Password = entry.Password,
            PendingPassword = entry.PendingPassword,
            PreviousPassword = entry.PreviousPassword,
            BackupCodes = backup.Codes,
            BackupCodeUses = backup.Uses,
            BackupCodesReplacedAt = entry.IsDeleted ? null : ValidateListRevision(entry.BackupCodesReplacedAt),
            BackupCodesModifiedAt = entry.IsDeleted ? null : ValidateListRevision(entry.BackupCodesModifiedAt),
            BackupCodeUsageBaseModifiedAt = entry.IsDeleted ? null
                : ValidateUsageBase(entry.BackupCodeUsageBaseModifiedAt, entry.ModifiedAt),
            AuthenticatorEntryId = entry.IsDeleted ? null : entry.AuthenticatorEntryId,
            AdditionalWebsites = targets?.Websites is { Length: > 0 } sites ? sites : null,
            AndroidApps = targets?.Apps is { Length: > 0 } apps ? apps : null,
            AutofillChanges = targets?.Changes is { Count: > 0 } changes ? changes : null,
            Category = entry.Category,
            Url = entry.Url,
            Notes = entry.Notes,
            FreeText = entry.FreeText,
            ModifiedAt = entry.ModifiedAt,
            PasswordChangedAt = entry.PasswordChangedAt,
            IsDeleted = entry.IsDeleted
        };
    }

    public PasswordVaultEntry ToModel()
    {
        var backup = PrepareBackupCodes(IsDeleted, BackupCodes, BackupCodeUses);
        var entry = new PasswordVaultEntry
        {
            Id = Id == Guid.Empty ? Guid.NewGuid() : Id,
            Label = Label,
            Username = Username,
            Password = Password ?? string.Empty,
            PendingPassword = PendingPassword ?? string.Empty,
            PreviousPassword = PreviousPassword ?? string.Empty,
            BackupCodes = backup.Codes,
            BackupCodeUses = backup.Uses,
            BackupCodesReplacedAt = IsDeleted ? null : ValidateListRevision(BackupCodesReplacedAt),
            BackupCodesModifiedAt = IsDeleted ? null : ValidateListRevision(BackupCodesModifiedAt),
            BackupCodeUsageBaseModifiedAt = IsDeleted ? null : ValidateUsageBase(BackupCodeUsageBaseModifiedAt, ModifiedAt),
            AuthenticatorEntryId = IsDeleted ? null : AuthenticatorEntryId,
            Category = Category,
            Url = Url,
            Notes = Notes,
            FreeText = FreeText,
            ModifiedAt = ModifiedAt == default ? DateTimeOffset.UtcNow : ModifiedAt,
            PasswordChangedAt = PasswordChangedAt,
            IsDeleted = IsDeleted
        };
        if (!IsDeleted)
            AutofillAssignments.Read(AdditionalWebsites, AndroidApps, AutofillChanges, ModifiedAt).CopyTo(entry);
        return entry;
    }

    private static (string[] Codes, BackupCodeUse?[] Uses) PrepareBackupCodes(
        bool deleted, string[]? source, BackupCodeUse?[]? uses)
    {
        if (deleted) return ([], []);
        var codes = BackupCodeList.Normalize(source);
        // A dropped blank or duplicate could shift a status onto the wrong code.
        if (uses is { Length: > 0 } && codes.Length != source?.Length)
            throw new InvalidDataException("Die Verwendung der Backup-Codes ist nicht eindeutig zugeordnet.");
        return (codes, BackupCodeList.ValidateUsage(codes, uses));
    }

    private static DateTimeOffset? ValidateListRevision(DateTimeOffset? revision)
    {
        if (revision == DateTimeOffset.MinValue)
            throw new InvalidDataException("Der Änderungszeitpunkt der Backup-Codes ist ungültig.");
        return revision;
    }

    private static DateTimeOffset? ValidateUsageBase(DateTimeOffset? revision, DateTimeOffset modifiedAt)
    {
        if (revision == DateTimeOffset.MinValue || revision > modifiedAt)
            throw new InvalidDataException("Der ursprüngliche Änderungszeitpunkt des Passwort-Eintrags ist ungültig.");
        return revision;
    }
}
