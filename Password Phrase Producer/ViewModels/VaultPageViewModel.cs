using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.ViewModels;

public class VaultPageViewModel : INotifyPropertyChanged
{
    private const string AllCategoriesFilter = "Alle Kategorien";

    private readonly PasswordVaultService _vaultService;
    private readonly IBiometricAuthenticationService _biometricAuthenticationService;
    private readonly IUnlockAttemptGate _attemptGate;
    private bool _isBusy;
    private long? _pendingRefreshGeneration;
    private bool _isListening;
    private long _lifecycleGeneration;
    private bool _isUnlocked;
    private bool _isNewVault;
    private bool _canUseBiometric;
    private bool _isBiometricConfigured;
    private bool _needsBiometricRepair;
    private bool _enableBiometric;
    private string _password = string.Empty;
    private string _confirmPassword = string.Empty;
    private string? _unlockError;
    private bool _hasAttemptedAutoBiometric;
    private string _searchQuery = string.Empty;
    private string _selectedCategory = AllCategoriesFilter;
    private readonly List<PasswordVaultEntry> _allEntries = new();
    private readonly List<string> _availableCategories = new();
    private DateTimeOffset _nextPasswordAgeRefresh;

    public VaultPageViewModel(PasswordVaultService vaultService, IBiometricAuthenticationService biometricAuthenticationService,
        IUnlockAttemptGate attemptGate)
    {
        _vaultService = vaultService;
        _biometricAuthenticationService = biometricAuthenticationService;
        _attemptGate = attemptGate;
        _entryGroups = new ObservableCollection<VaultEntryGroup>();
        CategoryFilterOptions = new ObservableCollection<string> { AllCategoriesFilter };

        UnlockCommand = new Command(async () => await UnlockAsync(), () => !IsBusy);
        UnlockWithBiometricCommand = new Command(async () => await UnlockWithBiometricAsync(), () => !IsBusy && CanUseBiometric && IsBiometricConfigured);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private ObservableCollection<VaultEntryGroup> _entryGroups;
    public ObservableCollection<VaultEntryGroup> EntryGroups
    {
        get => _entryGroups;
        private set
        {
            if (_entryGroups != value)
            {
                _entryGroups = value;
                OnPropertyChanged();
            }
        }
    }

    public ObservableCollection<string> CategoryFilterOptions { get; }

    public IReadOnlyList<string> AvailableCategories => _availableCategories;

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value))
            {
                ApplyFilters();
            }
        }
    }

    public string SelectedCategory
    {
        get => _selectedCategory;
        set
        {
            if (SetProperty(ref _selectedCategory, value))
            {
                ApplyFilters();
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                UpdateCommandStates();
                if (!value && _pendingRefreshGeneration is { } generation)
                {
                    _pendingRefreshGeneration = null;
                    RefreshAfterChange(generation);
                }
            }
        }
    }

    public bool IsUnlocked
    {
        get => _isUnlocked;
        private set
        {
            if (SetProperty(ref _isUnlocked, value))
            {
                OnPropertyChanged(nameof(IsLocked));
            }
        }
    }

    public bool IsLocked => !IsUnlocked;
    internal bool HasActiveSession => _isListening && IsUnlocked && _vaultService.IsUnlocked;

    public bool IsNewVault
    {
        get => _isNewVault;
        private set => SetProperty(ref _isNewVault, value);
    }

    public bool CanUseBiometric
    {
        get => _canUseBiometric;
        private set
        {
            if (SetProperty(ref _canUseBiometric, value))
            {
                UpdateCommandStates();
            }
        }
    }

    public bool IsBiometricConfigured
    {
        get => _isBiometricConfigured;
        private set
        {
            if (SetProperty(ref _isBiometricConfigured, value))
            {
                if (!value && EnableBiometric)
                {
                    EnableBiometric = false;
                }

                UpdateCommandStates();
            }
        }
    }

    public bool EnableBiometric
    {
        get => _enableBiometric;
        set => SetProperty(ref _enableBiometric, value);
    }

    public bool NeedsBiometricRepair
    {
        get => _needsBiometricRepair;
        private set => SetProperty(ref _needsBiometricRepair, value);
    }

    private bool IsCurrent(long generation) =>
        _isListening && generation == Interlocked.Read(ref _lifecycleGeneration);

    public string Password
    {
        get => _password;
        set
        {
            if (SetProperty(ref _password, value) && !string.IsNullOrEmpty(_unlockError))
            {
                UnlockError = null;
            }
        }
    }

    public string ConfirmPassword
    {
        get => _confirmPassword;
        set
        {
            if (SetProperty(ref _confirmPassword, value) && !string.IsNullOrEmpty(_unlockError))
            {
                UnlockError = null;
            }
        }
    }

    public string? UnlockError
    {
        get => _unlockError;
        private set => SetProperty(ref _unlockError, value);
    }

    public ICommand UnlockCommand { get; }

    public ICommand UnlockWithBiometricCommand { get; }

    public void Activate()
    {
        if (_isListening)
        {
            return;
        }

        MessagingCenter.Subscribe<PasswordVaultService>(this, VaultMessages.EntriesChanged, OnVaultEntriesChanged);
        _vaultService.Locked += OnVaultLocked;
        _isListening = true;
    }

    public void Deactivate()
    {
        if (_isListening)
        {
            MessagingCenter.Unsubscribe<PasswordVaultService>(this, VaultMessages.EntriesChanged);
            _vaultService.Locked -= OnVaultLocked;
            _isListening = false;
        }

        Interlocked.Increment(ref _lifecycleGeneration);
        _vaultService.Lock();
        ClearSensitiveState();
    }

    private void OnVaultLocked(object? sender, EventArgs e)
    {
        var generation = Interlocked.Increment(ref _lifecycleGeneration);
        void ClearIfStillLocked()
        {
            if (generation == Interlocked.Read(ref _lifecycleGeneration) && !_vaultService.IsUnlocked)
            {
                ClearSensitiveState();
                _hasAttemptedAutoBiometric = true;
            }
        }
        if (MainThread.IsMainThread) ClearIfStillLocked();
        else MainThread.BeginInvokeOnMainThread(ClearIfStillLocked);
    }

    private void ClearSensitiveState()
    {
        var generation = Interlocked.Read(ref _lifecycleGeneration);
        _pendingRefreshGeneration = null;
        IsUnlocked = false;
        _hasAttemptedAutoBiometric = false;
        EnableBiometric = IsBiometricConfigured;
        if (!_isListening) NeedsBiometricRepair = false;
        Password = string.Empty;
        ConfirmPassword = string.Empty;
        _searchQuery = string.Empty;
        OnPropertyChanged(nameof(SearchQuery));
        _allEntries.Clear();
        _availableCategories.Clear();
        void ClearUi()
        {
            if (generation != Interlocked.Read(ref _lifecycleGeneration) ||
                (_isListening && _vaultService.IsUnlocked)) return;
            var previousGroups = EntryGroups;
            EntryGroups = new ObservableCollection<VaultEntryGroup>();
            foreach (var group in previousGroups) group.Clear();
            previousGroups.Clear();
            CategoryFilterOptions.Clear();
            CategoryFilterOptions.Add(AllCategoriesFilter);
            _selectedCategory = AllCategoriesFilter;
            OnPropertyChanged(nameof(SelectedCategory));
        }
        if (MainThread.IsMainThread) ClearUi();
        else MainThread.BeginInvokeOnMainThread(ClearUi);
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        var generation = Interlocked.Read(ref _lifecycleGeneration);
        try
        {
            await EnsureAccessStateAsync(cancellationToken);
            if (_isListening && generation == Interlocked.Read(ref _lifecycleGeneration) && IsUnlocked)
                await ReloadAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            LockAfterReadFailure(generation, ex);
        }
    }

    public async Task ReloadAsync(CancellationToken cancellationToken = default, bool allowWhileBusy = false)
    {
        if (!HasActiveSession) return;
        var generation = Interlocked.Read(ref _lifecycleGeneration);
        var wasBusy = IsBusy;
        if (wasBusy && !allowWhileBusy)
        {
            _pendingRefreshGeneration = generation;
            return;
        }

        try
        {
            IsBusy = true;
            // This read includes all changes reported before it started.
            _pendingRefreshGeneration = null;
            var entries = await _vaultService.GetEntriesAsync(cancellationToken);
            if (_isListening && _vaultService.IsUnlocked && generation == Interlocked.Read(ref _lifecycleGeneration))
                UpdateEntries(entries, generation);
        }
        catch (Exception ex)
        {
            LockAfterReadFailure(generation, ex);
        }
        finally
        {
            IsBusy = wasBusy;
        }
    }

    private void LockAfterReadFailure(long generation, Exception ex)
    {
        if (!_isListening || generation != Interlocked.Read(ref _lifecycleGeneration)) return;
        Debug.WriteLine($"Tresor konnte nicht geladen werden: {ex.GetType().Name}");
        _vaultService.Lock();
        IsNewVault = false;
        UnlockError = "Der Tresor konnte nicht gelesen werden. Die Daten wurden nicht überschrieben.";
    }

    public PasswordVaultService VaultService => _vaultService;

    public Task<IReadOnlyList<PasswordVaultEntry>> GetEntriesForSelectionAsync()
        => _vaultService.GetEntriesAsync();

    public void RefreshPasswordAgeIndicators()
    {
        if (!_isListening || !_vaultService.IsUnlocked || !IsUnlocked || DateTimeOffset.UtcNow < _nextPasswordAgeRefresh) return;
        _nextPasswordAgeRefresh = DateTimeOffset.UtcNow.AddMinutes(1);
        foreach (var group in EntryGroups)
            foreach (var entry in group) entry.RefreshPasswordAge();
    }

    public async Task<PasswordVaultEntry> SaveEntryAsync(PasswordVaultEntry entry, DateTimeOffset? expectedModifiedAt,
        CancellationToken cancellationToken = default, bool confirmPasswordChange = false)
    {
        return await _vaultService.AddOrUpdateEntryAsync(entry, cancellationToken, expectedModifiedAt, confirmPasswordChange);
    }

    public async Task DeleteEntryAsync(PasswordVaultEntry entry, CancellationToken cancellationToken = default)
    {
        if (entry is null)
        {
            return;
        }

        await _vaultService.DeleteEntryAsync(entry.Id, cancellationToken);
    }

    public async Task<bool> ChangeMasterPasswordAsync(string currentPassword, string newPassword, bool enableBiometric, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(newPassword);

        await _vaultService.ChangeMasterPasswordAsync(currentPassword, newPassword, false, cancellationToken);
        var configured = false;
        if (enableBiometric && CanUseBiometric)
        {
            try
            {
                await _vaultService.SetBiometricUnlockAsync(true, cancellationToken);
                configured = true;
            }
            catch { /* Password rotation has already succeeded. */ }
        }
        EnableBiometric = configured;
        IsBiometricConfigured = configured;
        return !enableBiometric || configured;
    }

    public Task<byte[]> ExportWithFilePasswordAsync(string filePassword, CancellationToken cancellationToken = default)
        => _vaultService.ExportWithFilePasswordAsync(filePassword, cancellationToken);

    public Task ImportWithFilePasswordAsync(Stream stream, string filePassword, CancellationToken cancellationToken = default)
        => _vaultService.ImportWithFilePasswordAsync(stream, filePassword, cancellationToken);

    public async Task EnsureAccessStateAsync(CancellationToken cancellationToken = default)
    {
        var generation = Interlocked.Read(ref _lifecycleGeneration);
        if (!_isListening) return;
        var configured = await _vaultService.HasMasterPasswordAsync(cancellationToken);
        if (!_isListening || generation != Interlocked.Read(ref _lifecycleGeneration)) return;
        var available = false;
        var enrolled = false;
        try
        {
            available = await _biometricAuthenticationService.IsAvailableAsync(cancellationToken);
            enrolled = available && await _vaultService.HasBiometricKeyAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A device failure should leave the password route usable.
            available = false;
        }
        if (!_isListening || generation != Interlocked.Read(ref _lifecycleGeneration)) return;
        IsUnlocked = _vaultService.IsUnlocked;
        IsNewVault = !configured;
        CanUseBiometric = available;
        if (!enrolled || IsUnlocked) NeedsBiometricRepair = false;
        IsBiometricConfigured = enrolled && !NeedsBiometricRepair;
        if (!NeedsBiometricRepair) EnableBiometric = IsBiometricConfigured;
        UnlockError = null;

        if (!IsUnlocked)
        {
            _allEntries.Clear();
            _availableCategories.Clear();
            MainThread.BeginInvokeOnMainThread(() =>
            {
                if (generation != Interlocked.Read(ref _lifecycleGeneration) || _vaultService.IsUnlocked) return;
                EntryGroups = new ObservableCollection<VaultEntryGroup>();
                CategoryFilterOptions.Clear();
                CategoryFilterOptions.Add(AllCategoriesFilter);
                _selectedCategory = AllCategoriesFilter;
                OnPropertyChanged(nameof(SelectedCategory));
            });

            if (CanUseBiometric && IsBiometricConfigured && !_hasAttemptedAutoBiometric &&
                (await _attemptGate.GetStatusAsync(ProtectedAccess.PasswordVault)).CanUseBiometrics)
            {
                if (!IsCurrent(generation) || _hasAttemptedAutoBiometric || !string.IsNullOrEmpty(Password)) return;
                await UnlockWithBiometricAsync(cancellationToken);
            }
        }
    }

    private async Task UnlockAsync(CancellationToken cancellationToken = default)
    {
        if (IsBusy || !_isListening || IsUnlocked)
        {
            return;
        }

        var generation = Interlocked.Read(ref _lifecycleGeneration);
        var enableBiometric = EnableBiometric;
        var changeBiometrics = CanUseBiometric && (IsNewVault ? enableBiometric : enableBiometric != IsBiometricConfigured);
        try
        {
            IsBusy = true;
            UnlockError = null;
            var biometricFailure = false;

            if (string.IsNullOrWhiteSpace(Password))
            {
                UnlockError = "Bitte gib ein Passwort ein.";
                return;
            }

            _hasAttemptedAutoBiometric = true;
            if (IsNewVault)
            {
                if (!string.Equals(Password, ConfirmPassword, StringComparison.Ordinal))
                {
                    UnlockError = "Die Passwörter stimmen nicht überein.";
                    return;
                }

                await _vaultService.SetMasterPasswordAsync(Password, false, cancellationToken);
                if (!IsCurrent(generation)) return;
                IsBiometricConfigured = false;
            }
            else
            {
                var unlocked = await _vaultService.UnlockAsync(Password, cancellationToken);
                if (!IsCurrent(generation)) return;
                if (!unlocked)
                {
                    UnlockError = "Das eingegebene Passwort ist ungültig.";
                    return;
                }
            }

            Password = ConfirmPassword = string.Empty;
            if (changeBiometrics)
            {
                try
                {
                    await _vaultService.SetBiometricUnlockAsync(enableBiometric, cancellationToken);
                    if (!IsCurrent(generation)) return;
                    IsBiometricConfigured = EnableBiometric = enableBiometric;
                }
                catch
                {
                    if (!IsCurrent(generation)) return;
                    // The password already unlocked the vault. Do not retry it
                    // or require another storage read when enrollment is cancelled.
                    biometricFailure = true;
                    EnableBiometric = IsBiometricConfigured;
                }
            }
            await OnUnlockedAsync(cancellationToken);
            if (biometricFailure && IsCurrent(generation) && HasActiveSession)
                await ToastService.ShowAsync("Biometrie konnte nicht geändert werden. Verwende dein Passwort.");
        }
        catch (Exception ex)
        {
            if (!IsCurrent(generation)) return;
            if (_vaultService.IsUnlocked) _vaultService.Lock();
            Debug.WriteLine($"Entsperren fehlgeschlagen: {ex.GetType().Name}");
            UnlockError = "Der Tresor konnte nicht geöffnet werden. Bitte versuche es erneut.";
        }
        finally
        {
            IsBusy = false;
            UpdateCommandStates();
        }
    }

    private async Task UnlockWithBiometricAsync(CancellationToken cancellationToken = default)
    {
        if (IsBusy || !_isListening || IsUnlocked || !CanUseBiometric || !IsBiometricConfigured)
        {
            return;
        }

        var generation = Interlocked.Read(ref _lifecycleGeneration);
        _hasAttemptedAutoBiometric = true;
        try
        {
            IsBusy = true;
            UnlockError = null;

            var outcome = await _vaultService.TryUnlockWithStoredKeyDetailedAsync(cancellationToken);
            if (!IsCurrent(generation)) return;
            if (outcome == BiometricAuthOutcome.RequiresEnrollment)
            {
                // Treat the unusable key as unconfigured only in the UI. Leaving
                // the switch off must not write or delete an existing wrapper.
                NeedsBiometricRepair = true;
                IsBiometricConfigured = false;
                EnableBiometric = false;
                return;
            }
            if (outcome.HasValue)
            {
                UnlockError = BiometricUnlockFeedback.Message(outcome.Value);
                return;
            }

            EnableBiometric = true;
            IsBiometricConfigured = true;
            await OnUnlockedAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            if (IsCurrent(generation)) UnlockError = BiometricUnlockFeedback.Message(BiometricAuthOutcome.Cancelled);
        }
        catch (Exception ex)
        {
            if (!IsCurrent(generation)) return;
            if (_vaultService.IsUnlocked) _vaultService.Lock();
            Debug.WriteLine($"Biometrische Anmeldung fehlgeschlagen: {ex.GetType().Name}");
            UnlockError = BiometricUnlockFeedback.Message(BiometricAuthOutcome.Unavailable);
        }
        finally
        {
            IsBusy = false;
            UpdateCommandStates();
        }
    }

    private async Task OnUnlockedAsync(CancellationToken cancellationToken)
    {
        Password = string.Empty;
        ConfirmPassword = string.Empty;
        if (!_isListening || !_vaultService.IsUnlocked)
        {
            ClearSensitiveState();
            return;
        }
        UnlockError = null;
        NeedsBiometricRepair = false;
        IsUnlocked = true;
        IsNewVault = false;
        _hasAttemptedAutoBiometric = false;
        await ReloadAsync(cancellationToken, allowWhileBusy: true);
    }

    private void UpdateEntries(IEnumerable<PasswordVaultEntry> entries, long generation)
    {
        if (!_vaultService.IsUnlocked || generation != Interlocked.Read(ref _lifecycleGeneration)) return;
        var ordered = entries
            .OrderBy(e => e.DisplayCategory, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(e => e.Label, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

        foreach (var entry in ordered)
        {
            entry.IsPasswordVisible = false;
        }

        _allEntries.Clear();
        _allEntries.AddRange(ordered);

        MainThread.BeginInvokeOnMainThread(() =>
        {
            if (!_isListening || !_vaultService.IsUnlocked || generation != Interlocked.Read(ref _lifecycleGeneration)) return;
            UpdateCategoryFiltersOnMainThread();
            ApplyFiltersOnMainThread();
        });
    }

    private void OnVaultEntriesChanged(PasswordVaultService sender)
    {
        // Service notifications can arrive on a worker thread while the page is closing.
        var generation = Interlocked.Read(ref _lifecycleGeneration);
        MainThread.BeginInvokeOnMainThread(() => RefreshAfterChange(generation));
    }

    private void RefreshAfterChange(long generation)
    {
        if (!_isListening || generation != Interlocked.Read(ref _lifecycleGeneration)) return;
        if (IsBusy)
        {
            _pendingRefreshGeneration = generation;
            return;
        }
        _ = HasActiveSession ? ReloadAsync() : InitializeAsync();
    }

    private void UpdateCommandStates()
    {
        if (UnlockCommand is Command unlockCommand)
        {
            MainThread.BeginInvokeOnMainThread(unlockCommand.ChangeCanExecute);
        }

        if (UnlockWithBiometricCommand is Command biometricCommand)
        {
            MainThread.BeginInvokeOnMainThread(biometricCommand.ChangeCanExecute);
        }
    }

    private void ApplyFilters()
        => MainThread.BeginInvokeOnMainThread(ApplyFiltersOnMainThread);

    private void ApplyFiltersOnMainThread()
    {
        var query = SearchQuery?.Trim();
        var selectedCategory = SelectedCategory;

        IEnumerable<PasswordVaultEntry> filtered = _allEntries;

        if (!string.IsNullOrWhiteSpace(query))
        {
            filtered = filtered.Where(entry =>
                entry.Label.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                entry.Username.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                entry.Url.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                entry.Notes.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                entry.FreeText.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                entry.DisplayCategory.Contains(query, StringComparison.CurrentCultureIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(selectedCategory) &&
            !string.Equals(selectedCategory, AllCategoriesFilter, StringComparison.CurrentCultureIgnoreCase))
        {
            filtered = filtered.Where(entry => string.Equals(entry.DisplayCategory, selectedCategory, StringComparison.CurrentCultureIgnoreCase));
        }

        var grouped = filtered
            .GroupBy(entry => entry.DisplayCategory, StringComparer.CurrentCultureIgnoreCase)
            .OrderBy(group => group.Key, StringComparer.CurrentCultureIgnoreCase)
            .Select(group => new VaultEntryGroup(group.Key, group.OrderBy(entry => entry.Label, StringComparer.CurrentCultureIgnoreCase).ToList()))
            .ToList();

        // Replace entire collection instead of Clear/Add to avoid MAUI CollectionView grouping bug
        EntryGroups = new ObservableCollection<VaultEntryGroup>(grouped);
    }

    private void UpdateCategoryFiltersOnMainThread()
    {
        var categories = _allEntries
            .Select(entry => entry.DisplayCategory)
            .Distinct(StringComparer.CurrentCultureIgnoreCase)
            .OrderBy(category => category, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

        _availableCategories.Clear();
        _availableCategories.AddRange(categories);

        CategoryFilterOptions.Clear();
        CategoryFilterOptions.Add(AllCategoriesFilter);

        foreach (var category in categories)
        {
            CategoryFilterOptions.Add(category);
        }

        var hasSelectedCategory = categories.Any(category => string.Equals(category, SelectedCategory, StringComparison.CurrentCultureIgnoreCase));
        if (string.IsNullOrWhiteSpace(SelectedCategory) ||
            (!string.Equals(SelectedCategory, AllCategoriesFilter, StringComparison.CurrentCultureIgnoreCase) && !hasSelectedCategory))
        {
            _selectedCategory = AllCategoriesFilter;
            OnPropertyChanged(nameof(SelectedCategory));
        }
    }

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
