using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Models;

public class PasswordVaultEntry : INotifyPropertyChanged, IIdentifiable, ITimestamped, IDeletable
{
    private Guid _id = Guid.NewGuid();
    private string _label = string.Empty;
    private string _username = string.Empty;
    private string _password = string.Empty;
    private string _pendingPassword = string.Empty;
    private string _previousPassword = string.Empty;
    private string[] _backupCodes = [];
    private BackupCodeUse?[] _backupCodeUses = [];
    private DateTimeOffset? _backupCodesReplacedAt;
    private DateTimeOffset? _backupCodesModifiedAt;
    private DateTimeOffset? _backupCodeUsageBaseModifiedAt;
    private Guid? _authenticatorEntryId;
    private string[] _additionalWebsites = [];
    private AndroidAppBinding[] _androidApps = [];
    private string _category = string.Empty;
    private string _url = string.Empty;
    private string _notes = string.Empty;
    private string _freeText = string.Empty;
    private DateTimeOffset _modifiedAt = DateTimeOffset.UtcNow;
    private DateTimeOffset? _passwordChangedAt;
    private bool _isDeleted;
    private bool _isPasswordVisible;

    public event PropertyChangedEventHandler? PropertyChanged;

    public Guid Id
    {
        get => _id;
        set => SetProperty(ref _id, value);
    }

    public string Label
    {
        get => _label;
        set => SetProperty(ref _label, value);
    }

    public string Username
    {
        get => _username;
        set => SetProperty(ref _username, value);
    }

    public string Password
    {
        get => _password;
        set => SetProperty(ref _password, value);
    }

    public string PendingPassword
    {
        get => _pendingPassword;
        set => SetProperty(ref _pendingPassword, value ?? string.Empty);
    }

    public string PreviousPassword
    {
        get => _previousPassword;
        set => SetProperty(ref _previousPassword, value ?? string.Empty);
    }

    public string[] BackupCodes
    {
        get => _backupCodes;
        set
        {
            value ??= [];
            if (_backupCodeUses.Length > 0 && !_backupCodes.SequenceEqual(value, StringComparer.Ordinal))
            {
                var previous = BackupCodeList.ValidateUsage(_backupCodes, _backupCodeUses);
                var remapped = new BackupCodeUse?[value.Length];
                for (int i = 0; i < value.Length; i++)
                {
                    int oldIndex = Array.IndexOf(_backupCodes, value[i]);
                    if (oldIndex >= 0 && previous.Length > 0) remapped[i] = previous[oldIndex];
                }
                BackupCodeUses = BackupCodeList.ValidateUsage(value, remapped);
            }
            SetProperty(ref _backupCodes, value);
        }
    }

    public BackupCodeUse?[] BackupCodeUses
    {
        get => _backupCodeUses;
        set => SetProperty(ref _backupCodeUses, value ?? []);
    }

    public DateTimeOffset? BackupCodesReplacedAt
    {
        get => _backupCodesReplacedAt;
        set => SetProperty(ref _backupCodesReplacedAt, value);
    }

    public DateTimeOffset? BackupCodesModifiedAt
    {
        get => _backupCodesModifiedAt;
        set => SetProperty(ref _backupCodesModifiedAt, value);
    }

    // Keep the content revision separate for code usage and autofill edits.
    // The persisted field name is retained for compatibility with schema 5.
    public DateTimeOffset? BackupCodeUsageBaseModifiedAt
    {
        get => _backupCodeUsageBaseModifiedAt;
        set => SetProperty(ref _backupCodeUsageBaseModifiedAt, value);
    }

    [JsonIgnore]
    public int AvailableBackupCodeCount => BackupCodes.Length - BackupCodeUses.Count(use => use?.UsedAt != null);

    [JsonIgnore]
    public bool HasLowBackupCodes => BackupCodes.Length > 0 && AvailableBackupCodeCount < 3;

    public DateTimeOffset? GetBackupCodeUsedAt(int index)
        => (uint)index < (uint)BackupCodeUses.Length ? BackupCodeUses[index]?.UsedAt : null;

    internal void CopyBackupCodesFrom(PasswordVaultEntry source)
    {
        if (ReferenceEquals(this, source)) return;
        BackupCodeUses = [];
        BackupCodes = [.. source.BackupCodes];
        BackupCodeUses = [.. source.BackupCodeUses];
        BackupCodesReplacedAt = source.BackupCodesReplacedAt;
        BackupCodesModifiedAt = source.BackupCodesModifiedAt;
    }

    public void SetBackupCodes(string[] codes, bool replaceAll)
    {
        var normalized = BackupCodeList.Normalize(codes);
        if (replaceAll)
        {
            if (normalized.Length == 0)
                throw new InvalidDataException("Gib mindestens einen neuen Backup-Code ein.");
            BackupCodesReplacedAt = VaultMergeService.NextRevision(BackupCodesModifiedAt ?? BackupCodesReplacedAt ?? default);
            BackupCodesModifiedAt = null;
            BackupCodeUses = [];
        }
        else if ((BackupCodesReplacedAt.HasValue || BackupCodesModifiedAt.HasValue || BackupCodeUses.Length > 0) &&
                 !BackupCodes.SequenceEqual(normalized, StringComparer.Ordinal))
        {
            // A newer edit to unrelated fields may still refer to the previous list.
            BackupCodesModifiedAt = VaultMergeService.NextRevision(BackupCodesModifiedAt ?? BackupCodesReplacedAt ?? default);
        }
        BackupCodes = normalized;
    }

    internal void SetBackupCodeUsed(int index, bool used)
    {
        if ((uint)index >= (uint)BackupCodes.Length || (GetBackupCodeUsedAt(index) is not null) == used)
            throw new VaultEntryConflictException();

        var usage = BackupCodeList.ValidateUsage(BackupCodes, BackupCodeUses);
        if (usage.Length == 0) usage = new BackupCodeUse?[BackupCodes.Length];
        var now = DateTimeOffset.Now;
        var revision = usage[index] is { } previous && previous.ChangedAt >= now
            ? VaultMergeService.NextRevision(previous.ChangedAt) : now.ToUniversalTime();
        usage[index] = new BackupCodeUse(revision, used ? now : null);
        BackupCodeUses = usage;
        BackupCodeUsageBaseModifiedAt ??= ModifiedAt;
    }

    public Guid? AuthenticatorEntryId
    {
        get => _authenticatorEntryId;
        set => SetProperty(ref _authenticatorEntryId, value == Guid.Empty ? null : value);
    }

    public string[] AdditionalWebsites
    {
        get => _additionalWebsites;
        set => SetProperty(ref _additionalWebsites, value ?? []);
    }

    public AndroidAppBinding[] AndroidApps
    {
        get => _androidApps;
        set => SetProperty(ref _androidApps, value ?? []);
    }

    // Keep an explicit removal distinguishable from a pre-autofill copy of this entry.
    internal Dictionary<string, DateTimeOffset> AutofillChanges { get; set; } = new(StringComparer.Ordinal);

    public string Category
    {
        get => _category;
        set => SetProperty(ref _category, value ?? string.Empty);
    }

    public string Url
    {
        get => _url;
        set => SetProperty(ref _url, value);
    }

    public string Notes
    {
        get => _notes;
        set => SetProperty(ref _notes, value);
    }

    public string FreeText
    {
        get => _freeText;
        set => SetProperty(ref _freeText, value);
    }

    public DateTimeOffset ModifiedAt
    {
        get => _modifiedAt;
        set => SetProperty(ref _modifiedAt, value);
    }

    public DateTimeOffset? PasswordChangedAt
    {
        get => _passwordChangedAt;
        set => SetProperty(ref _passwordChangedAt, value);
    }

    public bool IsDeleted
    {
        get => _isDeleted;
        set => SetProperty(ref _isDeleted, value);
    }

    [JsonIgnore]
    public bool IsPasswordChangeDue => PasswordAgePolicy.IsReminderDue(this, DateTimeOffset.UtcNow);

    [JsonIgnore]
    public string PasswordAgeHint => $"Passwort seit mindestens {PasswordAgePolicy.ReminderAfterDays} Tagen unverändert.";

    public void RefreshPasswordAge() => OnPropertyChanged(nameof(IsPasswordChangeDue));

    [JsonIgnore]
    public string DisplayCategory => string.IsNullOrWhiteSpace(Category) ? "Allgemein" : Category?.Trim() ?? "Allgemein";

    [JsonIgnore]
    public DateTimeOffset LocalModifiedAt => ModifiedAt.ToLocalTime();

    [JsonIgnore]
    public bool IsPasswordVisible
    {
        get => _isPasswordVisible;
        set => SetProperty(ref _isPasswordVisible, value);
    }

    public PasswordVaultEntry Clone()
    {
        return new PasswordVaultEntry
        {
            Id = Id,
            Label = Label,
            Username = Username,
            Password = Password,
            PendingPassword = PendingPassword,
            PreviousPassword = PreviousPassword,
            BackupCodes = IsDeleted ? [] : [.. BackupCodes],
            BackupCodeUses = IsDeleted ? [] : [.. BackupCodeUses],
            BackupCodesReplacedAt = IsDeleted ? null : BackupCodesReplacedAt,
            BackupCodesModifiedAt = IsDeleted ? null : BackupCodesModifiedAt,
            BackupCodeUsageBaseModifiedAt = IsDeleted ? null : BackupCodeUsageBaseModifiedAt,
            AuthenticatorEntryId = IsDeleted ? null : AuthenticatorEntryId,
            AdditionalWebsites = IsDeleted ? [] : [.. AdditionalWebsites],
            AndroidApps = IsDeleted ? [] : AndroidApps.Select(AndroidAppBinding.Copy).ToArray(),
            AutofillChanges = IsDeleted ? new() : new(AutofillChanges, StringComparer.Ordinal),
            Category = Category,
            Url = Url,
            Notes = Notes,
            FreeText = FreeText,
            ModifiedAt = ModifiedAt,
            PasswordChangedAt = PasswordChangedAt,
            IsDeleted = IsDeleted
        };
    }

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);

        if (propertyName == nameof(Category))
        {
            OnPropertyChanged(nameof(DisplayCategory));
        }
        else if (propertyName == nameof(ModifiedAt))
        {
            OnPropertyChanged(nameof(LocalModifiedAt));
        }
        else if (propertyName is nameof(BackupCodes) or nameof(BackupCodeUses))
        {
            OnPropertyChanged(nameof(AvailableBackupCodeCount));
            OnPropertyChanged(nameof(HasLowBackupCodes));
        }

        if (propertyName is nameof(ModifiedAt) or nameof(PasswordChangedAt) or nameof(Password) or nameof(IsDeleted))
            RefreshPasswordAge();

        return true;
    }

    private void OnPropertyChanged(string? propertyName)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
