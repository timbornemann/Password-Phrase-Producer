using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Windows.Input;
using Microsoft.Maui.ApplicationModel;
using CommunityToolkit.Maui.Views;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Views;
using Password_Phrase_Producer.Views.Dialogs;

namespace Password_Phrase_Producer.ViewModels;

public class AuthenticatorViewModel : INotifyPropertyChanged
{
    private readonly TotpService _totpService;
    private readonly TotpEncryptionService _encryptionService;
    private readonly IDispatcher _dispatcher;
    private readonly SemaphoreSlim _loadLock = new(1, 1);
    private readonly SemaphoreSlim _syncRunLock = new(1, 1);
    private IDispatcherTimer? _timer;
    private bool _isBusy;
    private bool _isActive;
    private bool _hasSyncError;
    private bool _openingEditor;
    private string _searchQuery = string.Empty;
    private string _selectedCategory = string.Empty;
    private IReadOnlyList<TotpEntryGroup> _allGroups = [];
    private IReadOnlyList<TotpEntryGroup> _entryGroups = [];
    private int _pendingLoads;
    private long _loadGeneration;
    private long _activationGeneration;
    private long _syncRequestGeneration;

    public event PropertyChangedEventHandler? PropertyChanged;

    public IReadOnlyList<TotpEntryGroup> EntryGroups
    {
        get => _entryGroups;
        private set => SetProperty(ref _entryGroups, value);
    }

    public IReadOnlyList<string> AvailableCategories { get; private set; } = [];
    public bool HasEntries => _allGroups.Count > 0;

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value ?? string.Empty)) ApplyFilters();
        }
    }

    public string SelectedCategory
    {
        get => _selectedCategory;
        set
        {
            if (SetProperty(ref _selectedCategory, value)) ApplyFilters();
        }
    }

    public ICommand AddEntryCommand { get; }
    public ICommand EditEntryCommand { get; }
    public ICommand ResetFiltersCommand { get; }
    public ICommand DeleteEntryCommand { get; }
    public ICommand CopyCodeCommand { get; }
    public ICommand RefreshCommand { get; }

    public bool IsBusy
    {
        get => _isBusy;
        set => SetProperty(ref _isBusy, value);
    }

    public bool HasSyncError
    {
        get => _hasSyncError;
        private set => SetProperty(ref _hasSyncError, value);
    }

    public AuthenticatorViewModel(TotpService totpService, TotpEncryptionService encryptionService)
    {
        _totpService = totpService;
        _encryptionService = encryptionService;
        _dispatcher = Application.Current?.Dispatcher ?? Dispatcher.GetForCurrentThread()!;

        AddEntryCommand = new Command(() => OpenEntryPageAsync(null));
        EditEntryCommand = new Command<TotpViewModelItem>(item =>
        {
            if (item is not null) OpenEntryPageAsync(item);
        });
        ResetFiltersCommand = new Command(ResetFilters);
        DeleteEntryCommand = new Command<TotpViewModelItem>(DeleteEntryAsync);
        CopyCodeCommand = new Command<TotpViewModelItem>(CopyCodeAsync);
        RefreshCommand = new Command(async () => await RefreshAsync());
    }

    public void Activate()
    {
        if (_isActive) return;
        _isActive = true;
        var activation = Interlocked.Increment(ref _activationGeneration);
        HasSyncError = false;
        _totpService.EntriesChanged += OnEntriesChanged;
        // The lock handler remains active while the editor covers the list.
        _encryptionService.Locked -= OnLocked;
        _encryptionService.Locked += OnLocked;
        StartTimer();
        _ = ActivateAsync(activation);
    }

    private async Task ActivateAsync(long activation)
    {
        await LoadEntriesAsync();
        await RunSyncAsync(activation);
    }

    private async Task RefreshAsync()
    {
        await LoadEntriesAsync();
        await RunSyncAsync(Interlocked.Read(ref _activationGeneration));
    }

    private async Task RunSyncAsync(long activation)
    {
        var request = Interlocked.Increment(ref _syncRequestGeneration);
        await _syncRunLock.WaitAsync();

        try
        {
            if (!_isActive || !_totpService.IsUnlocked ||
                activation != Interlocked.Read(ref _activationGeneration) ||
                request != Interlocked.Read(ref _syncRequestGeneration)) return;

            await Task.Run(() => _totpService.SyncAfterUnlockAsync());
            if (_isActive && activation == Interlocked.Read(ref _activationGeneration))
                await MainThread.InvokeOnMainThreadAsync(() => HasSyncError = false);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[Authenticator] Synchronisation fehlgeschlagen: {ex.GetType().Name}");
            if (_isActive && activation == Interlocked.Read(ref _activationGeneration))
                await MainThread.InvokeOnMainThreadAsync(() => HasSyncError = true);
        }
        finally
        {
            _syncRunLock.Release();
        }
    }

    public void Deactivate()
    {
        _isActive = false;
        Interlocked.Increment(ref _loadGeneration);
        Interlocked.Increment(ref _activationGeneration);
        Interlocked.Increment(ref _syncRequestGeneration);
        HasSyncError = false;
        _totpService.EntriesChanged -= OnEntriesChanged;
        StopTimer();
        ReplaceGroups([]);

        // Pushing the add/edit modal also hides the list, but stays inside the Authenticator.
        if (_openingEditor && _totpService.IsUnlocked) return;

        _encryptionService.Locked -= OnLocked;
        if (_encryptionService.IsUnlocked) _encryptionService.Lock();
        ResetFilters();
    }

    private void OnLocked(object? sender, EventArgs e)
    {
        void ClearIfStillLocked()
        {
            if (!_encryptionService.IsUnlocked) Deactivate();
        }

        if (MainThread.IsMainThread) ClearIfStillLocked();
        else _dispatcher.Dispatch(ClearIfStillLocked);
    }

    private void ReplaceGroups(IReadOnlyList<TotpEntryGroup> groups)
    {
        foreach (var item in _allGroups.SelectMany(group => group)) item.ClearSensitiveData();
        _allGroups = groups;
        AvailableCategories = groups.Select(group => group.Category).ToArray();
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(HasEntries)));
        if (_isActive && SelectedCategory.Length > 0 &&
            !AvailableCategories.Contains(SelectedCategory, StringComparer.CurrentCultureIgnoreCase))
            SetProperty(ref _selectedCategory, string.Empty, nameof(SelectedCategory));
        ApplyFilters();
    }

    private void ApplyFilters()
        => EntryGroups = TotpEntryGroup.Filter(_allGroups, SearchQuery, SelectedCategory);

    private void ResetFilters()
    {
        SetProperty(ref _searchQuery, string.Empty, nameof(SearchQuery));
        SetProperty(ref _selectedCategory, string.Empty, nameof(SelectedCategory));
        ApplyFilters();
    }

    private void StartTimer()
    {
        if (_timer == null)
        {
            _timer = _dispatcher.CreateTimer();
            _timer.Interval = TimeSpan.FromSeconds(1);
            _timer.Tick += (s, e) => _dispatcher.Dispatch(UpdateCodes);
        }
        _timer.Start();
        _dispatcher.Dispatch(UpdateCodes); // Initial update
    }

    private void StopTimer()
    {
        _timer?.Stop();
    }

    private void UpdateCodes()
    {
        if (!_isActive || !_totpService.IsUnlocked) return;
        foreach (var item in _allGroups.SelectMany(group => group))
        {
            var result = _totpService.GenerateCode(item.Entry);
            if (result != null)
            {
                item.Code = FormatCode(result.Code);
                item.RemainingSeconds = result.RemainingSeconds;
                item.Period = result.Period;
                item.Progress = (double)result.RemainingSeconds / result.Period;
            }
        }
    }

    private string FormatCode(string code)
    {
        if (code.Length == 6)
            return $"{code.Substring(0, 3)} {code.Substring(3)}";
        return code;
    }

    private async Task LoadEntriesAsync()
    {
        if (!_isActive || !_totpService.IsUnlocked) return;
        var generation = Interlocked.Increment(ref _loadGeneration);
        if (Interlocked.Increment(ref _pendingLoads) == 1)
            await MainThread.InvokeOnMainThreadAsync(() => IsBusy = true);

        await _loadLock.WaitAsync();
        try
        {
            if (!_isActive || !_totpService.IsUnlocked) return;
            var entries = await _totpService.GetEntriesAsync();
            var viewModels = entries.Select(e => new TotpViewModelItem(e)).ToList();

            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                if (!_isActive || !_totpService.IsUnlocked ||
                    generation != Interlocked.Read(ref _loadGeneration))
                {
                    foreach (var vm in viewModels) vm.ClearSensitiveData();
                    return;
                }
                ReplaceGroups(TotpEntryGroup.Create(viewModels));
                UpdateCodes();
            });
        }
        catch (InvalidDataException ex)
        {
            // Show error to user
             _dispatcher.Dispatch(async () => 
             {
                 if (Application.Current?.MainPage is Page page)
                 {
                     await page.DisplayAlert("Fehler", $"Die Authenticator-Daten konnten nicht geladen werden: {ex.Message}", "OK");
                 }
             });
        }
        catch (Exception)
        {
             _dispatcher.Dispatch(async () => 
             {
                 if (Application.Current?.MainPage is Page page)
                 {
                     await page.DisplayAlert("Fehler", "Ein unerwarteter Fehler ist beim Laden der Authenticator-Daten aufgetreten.", "OK");
                 }
             });

        }
        finally
        {
            _loadLock.Release();
            if (Interlocked.Decrement(ref _pendingLoads) == 0)
                await MainThread.InvokeOnMainThreadAsync(() => IsBusy = false);
        }
    }

    private async void OnEntriesChanged(object? sender, EventArgs e)
    {
        if (_isActive) await LoadEntriesAsync();
    }

    private async void OpenEntryPageAsync(TotpViewModelItem? item)
    {
        if (_openingEditor || !_isActive || !_totpService.IsUnlocked) return;

        var currentPage = GetCurrentPage();
        if (currentPage is null) return;

        _openingEditor = true;
        try
        {
            var page = currentPage.Handler?.MauiContext?.Services.GetRequiredService<AddEntryPage>();
            if (page is null) return;
            page.ConfigureCategories(AvailableCategories);
            if (item is not null)
                page.ConfigureEdit(item.Entry.Id, item.Issuer, item.AccountName, item.Entry.Category);
            await currentPage.Navigation.PushModalAsync(page);
        }
        catch (InvalidOperationException)
        {
            if (_isActive && _totpService.IsUnlocked)
                await currentPage.DisplayAlert("Fehler", "Das Formular konnte nicht geöffnet werden.", "OK");
        }
        finally
        {
            _openingEditor = false;
        }
    }

    private async void DeleteEntryAsync(TotpViewModelItem? item)
    {
        if (item == null || !_isActive || !_totpService.IsUnlocked) return;

        var page = GetCurrentPage();
        if (page is null)
        {
            return;
        }

        var popup = new ConfirmationPopup(
            "Eintrag löschen",
            $"Möchtest du '{item.Issuer} ({item.AccountName})' wirklich löschen?",
            "Löschen",
            "Abbrechen",
            confirmIsDestructive: true);

        var generation = _encryptionService.LockGeneration;
        if (await page.ShowPopupAsync(popup) is not true || !_isActive || !_totpService.IsUnlocked ||
            generation != _encryptionService.LockGeneration) return;

        try
        {
            await _totpService.DeleteEntryAsync(item.Entry.Id);
        }
        catch (Exception)
        {
            if (_isActive && _totpService.IsUnlocked)
                await page.DisplayAlert("Fehler", "Der 2FA-Eintrag konnte nicht gelöscht werden.", "OK");
        }
    }

    private async void CopyCodeAsync(TotpViewModelItem? item)
    {
        if (item == null || !_isActive || !_totpService.IsUnlocked) return;

        // The last UI tick can be in the previous TOTP interval.
        var current = _totpService.GenerateCode(item.Entry);
        if (current is null) return;
        try
        {
            await SensitiveClipboard.CopyAsync(current.Code);
        }
        catch (Exception)
        {
            if (_isActive && _totpService.IsUnlocked && GetCurrentPage() is { } page)
                await page.DisplayAlert("Fehler", "Der Code konnte nicht kopiert werden.", "OK");
            return;
        }
        if (!_isActive || !_totpService.IsUnlocked || item.Entry.Secret is null) return;

        // Visual feedback for copy button + toast (match Vault behavior)
        var token = item.NextCopyFeedbackToken();
        item.IsCopyFeedbackActive = true;
        await ToastService.ShowCopiedAsync("Code");

        _ = Task.Run(async () =>
        {
            await Task.Delay(700);
            MainThread.BeginInvokeOnMainThread(() =>
            {
                if (item.CopyFeedbackToken == token)
                {
                    item.IsCopyFeedbackActive = false;
                }
            });
        });
    }

    private static Page? GetCurrentPage()
    {
        try
        {
            if (Application.Current?.MainPage is Page mainPage)
            {
                if (mainPage is Shell shell)
                {
                    return shell.CurrentPage;
                }

                if (mainPage is NavigationPage navPage)
                {
                    return navPage.CurrentPage;
                }

                return mainPage;
            }
        }
        catch
        {
        }

        return null;
    }

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        return true;
    }
}


