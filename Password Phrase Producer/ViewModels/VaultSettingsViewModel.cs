using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Storage;
using Microsoft.Maui.Storage;
using Microsoft.Maui.Graphics;
using CommunityToolkit.Maui.Storage;

namespace Password_Phrase_Producer.ViewModels;

public class VaultSettingsViewModel : INotifyPropertyChanged
{
    private readonly PasswordVaultService _vaultService;
    private readonly DataVaultService _dataVaultService;
    private readonly IBiometricAuthenticationService _biometricAuthenticationService;
    private readonly TotpEncryptionService _totpEncryptionService;
    private readonly TotpService _totpService;
    private readonly IAppLockService _appLockService;
    private readonly ISynchronizationService _syncService;
    private readonly Services.Storage.ISyncFileService _syncFileService;
    private readonly Command _changePasswordCommand;
    private readonly Command _changeDataVaultPasswordCommand;
    private readonly Command _changeAuthenticatorPasswordCommand;
    private readonly Command _configureAuthenticatorBiometricCommand;
    private readonly Command _changeAppPasswordCommand;
    private readonly Command _configureSyncCommand;
    private readonly Command _pickSyncFileCommand;
    private bool _isListening;
    private bool _hasVaultMasterPassword;
    private bool _hasDataVaultMasterPassword;
    private bool _hasAppPassword;
    
    private bool _isSyncConfigured;
    private string _syncPath = string.Empty;
    private string _syncPassword = string.Empty;
    private string _syncStatusMessage = string.Empty;
    private Color _syncStatusColor = Colors.Gray;
    private bool _isSyncBusy;
    private bool _isSyncReadOnly;

    private bool _isVaultUnlocked;
    private bool _canUseBiometric;
    private bool _isBiometricConfigured;
    private bool _enableBiometric;
    private string _currentMasterPassword = string.Empty;
    private string _newMasterPassword = string.Empty;
    private string _confirmMasterPassword = string.Empty;
    private string? _changePasswordError;
    private string? _changePasswordSuccess;
    private bool _isPasswordChangeBusy;

    private bool _isDataVaultUnlocked;
    private bool _canUseDataVaultBiometric;
    private bool _isDataVaultBiometricConfigured;
    private bool _enableDataVaultBiometric;
    private string _currentDataVaultMasterPassword = string.Empty;
    private string _newDataVaultMasterPassword = string.Empty;
    private string _confirmDataVaultMasterPassword = string.Empty;
    private string? _changeDataVaultPasswordError;
    private string? _changeDataVaultPasswordSuccess;
    private bool _isDataVaultPasswordChangeBusy;

    private bool _hasAuthenticatorPassword;
    private bool _canUseAuthenticatorBiometric;
    private bool _isAuthenticatorBiometricConfigured;
    private bool _enableAuthenticatorBiometric;
    private bool _isAuthenticatorBiometricBusy;
    private string _currentAuthenticatorPassword = string.Empty;
    private string _newAuthenticatorPassword = string.Empty;
    private string _confirmAuthenticatorPassword = string.Empty;
    private string? _changeAuthenticatorPasswordError;
    private string? _changeAuthenticatorPasswordSuccess;
    private bool _isAuthenticatorPasswordChangeBusy;

    private bool _isAppUnlocked;
    private bool _canUseAppBiometric;
    private bool _isAppBiometricConfigured;
    private bool _enableAppBiometric;
    private string _currentAppPassword = string.Empty;
    private string _newAppPassword = string.Empty;
    private string _confirmAppPassword = string.Empty;
    private string? _changeAppPasswordError;
    private string? _changeAppPasswordSuccess;
    private bool _isAppPasswordChangeBusy;

    public VaultSettingsViewModel(
        PasswordVaultService vaultService,
        DataVaultService dataVaultService,
        IBiometricAuthenticationService biometricAuthenticationService,
        TotpEncryptionService totpEncryptionService,
        TotpService totpService,
        IAppLockService appLockService,
        ISynchronizationService syncService,
        Services.Storage.ISyncFileService syncFileService)
    {
        _vaultService = vaultService;
        _dataVaultService = dataVaultService;
        _biometricAuthenticationService = biometricAuthenticationService;
        _totpEncryptionService = totpEncryptionService;
        _totpService = totpService;
        _appLockService = appLockService;
        _syncService = syncService;
        _syncFileService = syncFileService;

        _changePasswordCommand = new Command(async () => await ChangeMasterPasswordAsync(), () => !IsPasswordChangeBusy);
        ChangePasswordCommand = _changePasswordCommand;

        _changeDataVaultPasswordCommand = new Command(async () => await ChangeDataVaultPasswordAsync(), () => !IsDataVaultPasswordChangeBusy);
        ChangeDataVaultPasswordCommand = _changeDataVaultPasswordCommand;

        _changeAuthenticatorPasswordCommand = new Command(async () => await ChangeAuthenticatorPasswordAsync(), () => !IsAuthenticatorPasswordChangeBusy && !IsAuthenticatorBiometricBusy);
        ChangeAuthenticatorPasswordCommand = _changeAuthenticatorPasswordCommand;
        _configureAuthenticatorBiometricCommand = new Command(async () => await ConfigureAuthenticatorBiometricAsync(), () => !IsAuthenticatorPasswordChangeBusy && !IsAuthenticatorBiometricBusy);
        ConfigureAuthenticatorBiometricCommand = _configureAuthenticatorBiometricCommand;

        _changeAppPasswordCommand = new Command(async () => await ChangeAppPasswordAsync(), () => !IsAppPasswordChangeBusy);
        ChangeAppPasswordCommand = _changeAppPasswordCommand;
        
        _configureSyncCommand = new Command(async () => await ConfigureSyncAsync(), () => !IsSyncBusy);
        ConfigureSyncCommand = _configureSyncCommand;
        
        _pickSyncFileCommand = new Command(async () => await SelectSyncFileAsync(create: false), () => !IsSyncBusy);
        PickSyncFileCommand = _pickSyncFileCommand;
        
        CreateSyncFileCommand = new Command(async () => await SelectSyncFileAsync(create: true), () => !IsSyncBusy);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ICommand ChangePasswordCommand { get; }
    public ICommand ChangeDataVaultPasswordCommand { get; }
    public ICommand ChangeAuthenticatorPasswordCommand { get; }
    public ICommand ConfigureAuthenticatorBiometricCommand { get; }
    public ICommand ChangeAppPasswordCommand { get; }
    public ICommand ConfigureSyncCommand { get; }
    public ICommand PickSyncFileCommand { get; }
    public ICommand CreateSyncFileCommand { get; }

    public bool IsSyncConfigured
    {
        get => _isSyncConfigured;
        private set => SetProperty(ref _isSyncConfigured, value);
    }
    
    public string SyncPath
    {
        get => _syncPath;
        set => SetProperty(ref _syncPath, value);
    }
    
    public string SyncPassword
    {
        get => _syncPassword;
        set => SetProperty(ref _syncPassword, value);
    }
    
    public string SyncStatusMessage
    {
        get => _syncStatusMessage;
        private set => SetProperty(ref _syncStatusMessage, value);
    }
    
    public Color SyncStatusColor
    {
        get => _syncStatusColor;
        private set => SetProperty(ref _syncStatusColor, value);
    }
    
    public bool IsSyncBusy
    {
        get => _isSyncBusy;
        private set
        {
            if (SetProperty(ref _isSyncBusy, value))
            {
                _configureSyncCommand.ChangeCanExecute();
                _pickSyncFileCommand.ChangeCanExecute();
                if (CreateSyncFileCommand is Command create) create.ChangeCanExecute();
            }
        }
    }

    public bool IsSyncReadOnly
    {
        get => _isSyncReadOnly;
        set => SetProperty(ref _isSyncReadOnly, value);
    }

    public bool IsVaultUnlocked
    {
        get => _isVaultUnlocked;
        private set
        {
            if (SetProperty(ref _isVaultUnlocked, value))
            {
                UpdatePasswordCommandState();
            }
        }
    }

    public bool CanUseBiometric
    {
        get => _canUseBiometric;
        private set
        {
            if (SetProperty(ref _canUseBiometric, value))
            {
                UpdatePasswordCommandState();
            }
        }
    }

    public bool IsBiometricConfigured
    {
        get => _isBiometricConfigured;
        private set => SetProperty(ref _isBiometricConfigured, value);
    }

    public bool EnableBiometric
    {
        get => _enableBiometric;
        set
        {
            if (SetProperty(ref _enableBiometric, value))
            {
                UpdatePasswordCommandState();
            }
        }
    }

    public string CurrentMasterPassword
    {
        get => _currentMasterPassword;
        set
        {
            if (SetProperty(ref _currentMasterPassword, value))
            {
                ClearPasswordFeedback();
                UpdatePasswordCommandState();
            }
        }
    }

    public string NewMasterPassword
    {
        get => _newMasterPassword;
        set
        {
            if (SetProperty(ref _newMasterPassword, value))
            {
                ClearPasswordFeedback();
                UpdatePasswordCommandState();
            }
        }
    }

    public string ConfirmMasterPassword
    {
        get => _confirmMasterPassword;
        set
        {
            if (SetProperty(ref _confirmMasterPassword, value))
            {
                ClearPasswordFeedback();
                UpdatePasswordCommandState();
            }
        }
    }

    public string? ChangePasswordError
    {
        get => _changePasswordError;
        private set => SetProperty(ref _changePasswordError, value);
    }

    public string? ChangePasswordSuccess
    {
        get => _changePasswordSuccess;
        private set => SetProperty(ref _changePasswordSuccess, value);
    }

    public bool IsPasswordChangeBusy
    {
        get => _isPasswordChangeBusy;
        private set
        {
            if (SetProperty(ref _isPasswordChangeBusy, value))
            {
                UpdatePasswordCommandState();
            }
        }
    }

    public bool IsDataVaultUnlocked
    {
        get => _isDataVaultUnlocked;
        private set
        {
            if (SetProperty(ref _isDataVaultUnlocked, value))
            {
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public bool CanUseDataVaultBiometric
    {
        get => _canUseDataVaultBiometric;
        private set
        {
            if (SetProperty(ref _canUseDataVaultBiometric, value))
            {
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public bool IsDataVaultBiometricConfigured
    {
        get => _isDataVaultBiometricConfigured;
        private set => SetProperty(ref _isDataVaultBiometricConfigured, value);
    }

    public bool EnableDataVaultBiometric
    {
        get => _enableDataVaultBiometric;
        set
        {
            if (SetProperty(ref _enableDataVaultBiometric, value))
            {
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public string CurrentDataVaultMasterPassword
    {
        get => _currentDataVaultMasterPassword;
        set
        {
            if (SetProperty(ref _currentDataVaultMasterPassword, value))
            {
                ClearDataVaultPasswordFeedback();
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public string NewDataVaultMasterPassword
    {
        get => _newDataVaultMasterPassword;
        set
        {
            if (SetProperty(ref _newDataVaultMasterPassword, value))
            {
                ClearDataVaultPasswordFeedback();
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public string ConfirmDataVaultMasterPassword
    {
        get => _confirmDataVaultMasterPassword;
        set
        {
            if (SetProperty(ref _confirmDataVaultMasterPassword, value))
            {
                ClearDataVaultPasswordFeedback();
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public string? ChangeDataVaultPasswordError
    {
        get => _changeDataVaultPasswordError;
        private set => SetProperty(ref _changeDataVaultPasswordError, value);
    }

    public string? ChangeDataVaultPasswordSuccess
    {
        get => _changeDataVaultPasswordSuccess;
        private set => SetProperty(ref _changeDataVaultPasswordSuccess, value);
    }

    public bool IsDataVaultPasswordChangeBusy
    {
        get => _isDataVaultPasswordChangeBusy;
        private set
        {
            if (SetProperty(ref _isDataVaultPasswordChangeBusy, value))
            {
                UpdateDataVaultPasswordCommandState();
            }
        }
    }

    public bool HasAuthenticatorPassword
    {
        get => _hasAuthenticatorPassword;
        private set
        {
            if (SetProperty(ref _hasAuthenticatorPassword, value))
            {
                UpdateAuthenticatorPasswordCommandState();
            }
        }
    }

    public bool CanUseAuthenticatorBiometric
    {
        get => _canUseAuthenticatorBiometric;
        private set => SetProperty(ref _canUseAuthenticatorBiometric, value);
    }

    public string AuthenticatorBiometricLabel => OperatingSystem.IsWindows()
        ? "Windows Hello (PIN oder Biometrie) für 2FA-Codes"
        : "Biometrische Anmeldung für 2FA-Codes";

    public bool IsAuthenticatorBiometricConfigured
    {
        get => _isAuthenticatorBiometricConfigured;
        private set => SetProperty(ref _isAuthenticatorBiometricConfigured, value);
    }

    public bool EnableAuthenticatorBiometric
    {
        get => _enableAuthenticatorBiometric;
        set => SetProperty(ref _enableAuthenticatorBiometric, value);
    }

    public bool IsAuthenticatorBiometricBusy
    {
        get => _isAuthenticatorBiometricBusy;
        private set
        {
            if (SetProperty(ref _isAuthenticatorBiometricBusy, value))
                UpdateAuthenticatorPasswordCommandState();
        }
    }

    public string CurrentAuthenticatorPassword
    {
        get => _currentAuthenticatorPassword;
        set
        {
            if (SetProperty(ref _currentAuthenticatorPassword, value))
            {
                ClearAuthenticatorPasswordFeedback();
                UpdateAuthenticatorPasswordCommandState();
            }
        }
    }

    public string NewAuthenticatorPassword
    {
        get => _newAuthenticatorPassword;
        set
        {
            if (SetProperty(ref _newAuthenticatorPassword, value))
            {
                ClearAuthenticatorPasswordFeedback();
                UpdateAuthenticatorPasswordCommandState();
            }
        }
    }

    public string ConfirmAuthenticatorPassword
    {
        get => _confirmAuthenticatorPassword;
        set
        {
            if (SetProperty(ref _confirmAuthenticatorPassword, value))
            {
                ClearAuthenticatorPasswordFeedback();
                UpdateAuthenticatorPasswordCommandState();
            }
        }
    }

    public string? ChangeAuthenticatorPasswordError
    {
        get => _changeAuthenticatorPasswordError;
        private set => SetProperty(ref _changeAuthenticatorPasswordError, value);
    }

    public string? ChangeAuthenticatorPasswordSuccess
    {
        get => _changeAuthenticatorPasswordSuccess;
        private set => SetProperty(ref _changeAuthenticatorPasswordSuccess, value);
    }

    public bool IsAuthenticatorPasswordChangeBusy
    {
        get => _isAuthenticatorPasswordChangeBusy;
        private set
        {
            if (SetProperty(ref _isAuthenticatorPasswordChangeBusy, value))
            {
                UpdateAuthenticatorPasswordCommandState();
            }
        }
    }

    public bool IsAuthenticatorUnlocked => _totpEncryptionService.IsUnlocked;

    public bool HasAppPassword
    {
        get => _hasAppPassword;
        private set
        {
            if (SetProperty(ref _hasAppPassword, value))
            {
                UpdateAppPasswordCommandState();
            }
        }
    }

    public bool IsAppUnlocked
    {
        get => _isAppUnlocked;
        private set
        {
            if (SetProperty(ref _isAppUnlocked, value))
            {
                UpdateAppPasswordCommandState();
            }
        }
    }

    public bool CanUseAppBiometric
    {
        get => _canUseAppBiometric;
        private set
        {
            if (SetProperty(ref _canUseAppBiometric, value))
            {
                UpdateAppPasswordCommandState();
            }
        }
    }

    public bool IsAppBiometricConfigured
    {
        get => _isAppBiometricConfigured;
        private set => SetProperty(ref _isAppBiometricConfigured, value);
    }

    public bool EnableAppBiometric
    {
        get => _enableAppBiometric;
        set
        {
            if (SetProperty(ref _enableAppBiometric, value))
            {
                UpdateAppPasswordCommandState();
            }
        }
    }

    public string CurrentAppPassword
    {
        get => _currentAppPassword;
        set
        {
            if (SetProperty(ref _currentAppPassword, value))
            {
                ClearAppPasswordFeedback();
                UpdateAppPasswordCommandState();
            }
        }
    }

    public string NewAppPassword
    {
        get => _newAppPassword;
        set
        {
            if (SetProperty(ref _newAppPassword, value))
            {
                ClearAppPasswordFeedback();
                UpdateAppPasswordCommandState();
            }
        }
    }

    public string ConfirmAppPassword
    {
        get => _confirmAppPassword;
        set
        {
            if (SetProperty(ref _confirmAppPassword, value))
            {
                ClearAppPasswordFeedback();
                UpdateAppPasswordCommandState();
            }
        }
    }

    public string? ChangeAppPasswordError
    {
        get => _changeAppPasswordError;
        private set => SetProperty(ref _changeAppPasswordError, value);
    }

    public string? ChangeAppPasswordSuccess
    {
        get => _changeAppPasswordSuccess;
        private set => SetProperty(ref _changeAppPasswordSuccess, value);
    }

    public bool IsAppPasswordChangeBusy
    {
        get => _isAppPasswordChangeBusy;
        private set
        {
            if (SetProperty(ref _isAppPasswordChangeBusy, value))
            {
                UpdateAppPasswordCommandState();
            }
        }
    }

    public void Activate()
    {
        if (_isListening)
        {
            return;
        }

        _isListening = true;
    }

    public void Deactivate()
    {
        _isListening = false;
        SyncPassword = string.Empty;
        CurrentMasterPassword = string.Empty;
        NewMasterPassword = string.Empty;
        ConfirmMasterPassword = string.Empty;
        CurrentDataVaultMasterPassword = string.Empty;
        NewDataVaultMasterPassword = string.Empty;
        ConfirmDataVaultMasterPassword = string.Empty;
        CurrentAuthenticatorPassword = string.Empty;
        NewAuthenticatorPassword = string.Empty;
        ConfirmAuthenticatorPassword = string.Empty;
        CurrentAppPassword = string.Empty;
        NewAppPassword = string.Empty;
        ConfirmAppPassword = string.Empty;
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        // Load master password states and biometric availability sequentially to avoid deadlocks
        _hasVaultMasterPassword = await _vaultService.HasMasterPasswordAsync(cancellationToken).ConfigureAwait(false);
        _hasDataVaultMasterPassword = await _dataVaultService.HasMasterPasswordAsync(cancellationToken).ConfigureAwait(false);
        
        // Refresh states sequentially
        await RefreshVaultStateAsync(cancellationToken).ConfigureAwait(false);
        await RefreshDataVaultStateAsync(cancellationToken).ConfigureAwait(false);
        await RefreshAuthenticatorStateAsync(cancellationToken).ConfigureAwait(false);
        await RefreshAppLockStateAsync(cancellationToken).ConfigureAwait(false);
        await RefreshSyncStateAsync();
    }

    private static async Task<bool> ReadBiometricOptionAsync(Func<Task<bool>> read)
    {
        try { return await read().ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Device or credential-store failures must not hide unrelated password settings.
            System.Diagnostics.Debug.WriteLine($"Biometrie nicht verfügbar: {ex.GetType().Name}");
            return false;
        }
    }

    public async Task RefreshVaultStateAsync(CancellationToken cancellationToken = default)
    {
        var unlocked = _vaultService.IsUnlocked;
        
        // Check biometric availability and key sequentially
        var canUseBiometric = await ReadBiometricOptionAsync(() => _biometricAuthenticationService.IsAvailableAsync(cancellationToken)).ConfigureAwait(false);
        var hasBiometricKey = await ReadBiometricOptionAsync(() => _vaultService.HasBiometricKeyAsync(cancellationToken)).ConfigureAwait(false);
        var biometricConfigured = canUseBiometric && hasBiometricKey;
        
        // Update master password state
        _hasVaultMasterPassword = await _vaultService.HasMasterPasswordAsync(cancellationToken).ConfigureAwait(false);

        // Always use MainThread.InvokeOnMainThreadAsync to ensure we're on the UI thread
        await MainThread.InvokeOnMainThreadAsync(() =>
        {
            IsVaultUnlocked = unlocked;
            CanUseBiometric = canUseBiometric;
            IsBiometricConfigured = biometricConfigured;
            EnableBiometric = biometricConfigured;

            if (!unlocked)
            {
                NewMasterPassword = string.Empty;
                ConfirmMasterPassword = string.Empty;
            }

            ClearPasswordFeedback();
        }).ConfigureAwait(false);
    }

    public async Task RefreshDataVaultStateAsync(CancellationToken cancellationToken = default)
    {
        var unlocked = _dataVaultService.IsUnlocked;
        
        // Check biometric availability and key sequentially
        var canUseBiometric = await ReadBiometricOptionAsync(() => _biometricAuthenticationService.IsAvailableAsync(cancellationToken)).ConfigureAwait(false);
        var hasBiometricKey = await ReadBiometricOptionAsync(() => _dataVaultService.HasBiometricKeyAsync(cancellationToken)).ConfigureAwait(false);
        var biometricConfigured = canUseBiometric && hasBiometricKey;
        
        // Update master password state
        _hasDataVaultMasterPassword = await _dataVaultService.HasMasterPasswordAsync(cancellationToken).ConfigureAwait(false);

        // Always use MainThread.InvokeOnMainThreadAsync to ensure we're on the UI thread
        await MainThread.InvokeOnMainThreadAsync(() =>
        {
            IsDataVaultUnlocked = unlocked;
            CanUseDataVaultBiometric = canUseBiometric;
            IsDataVaultBiometricConfigured = biometricConfigured;
            EnableDataVaultBiometric = biometricConfigured;

            if (!unlocked)
            {
                NewDataVaultMasterPassword = string.Empty;
                ConfirmDataVaultMasterPassword = string.Empty;
            }

            ClearDataVaultPasswordFeedback();
        }).ConfigureAwait(false);
    }

    public async Task RefreshAuthenticatorStateAsync(CancellationToken cancellationToken = default)
    {
        var hasPassword = await _totpEncryptionService.HasPasswordAsync().ConfigureAwait(false);
        var canUseBiometric = await ReadBiometricOptionAsync(() => _biometricAuthenticationService.IsAvailableAsync(cancellationToken)).ConfigureAwait(false);
        var biometricConfigured = hasPassword && await ReadBiometricOptionAsync(_totpEncryptionService.HasBiometricKeyAsync).ConfigureAwait(false);

        await MainThread.InvokeOnMainThreadAsync(() =>
        {
            HasAuthenticatorPassword = hasPassword;
            CanUseAuthenticatorBiometric = canUseBiometric;
            IsAuthenticatorBiometricConfigured = biometricConfigured;
            EnableAuthenticatorBiometric = biometricConfigured;

            // Clear fields if the authenticator is not configured yet
            if (!HasAuthenticatorPassword)
            {
                CurrentAuthenticatorPassword = string.Empty;
            }

            NewAuthenticatorPassword = string.Empty;
            ConfirmAuthenticatorPassword = string.Empty;
            ClearAuthenticatorPasswordFeedback();
        }).ConfigureAwait(false);
    }

    private async Task ConfigureAuthenticatorBiometricAsync()
    {
        if (IsAuthenticatorBiometricBusy || IsAuthenticatorPasswordChangeBusy || !_appLockService.IsUnlocked) return;
        var enable = EnableAuthenticatorBiometric;
        var current = CurrentAuthenticatorPassword;
        var generation = _totpEncryptionService.LockGeneration;
        var unlockedHere = false;
        try
        {
            IsAuthenticatorBiometricBusy = true;
            ClearAuthenticatorPasswordFeedback();
            if (!HasAuthenticatorPassword)
                throw new InvalidOperationException("Richte zuerst ein Authenticator-Passwort ein.");

            if (enable)
            {
                if (!CanUseAuthenticatorBiometric)
                    throw new InvalidOperationException("Biometrische Anmeldung ist auf diesem Gerät nicht verfügbar.");
                if (!_totpEncryptionService.IsUnlocked)
                {
                    if (string.IsNullOrWhiteSpace(current) ||
                        !await _totpEncryptionService.UnlockWithPasswordAsync(current).ConfigureAwait(false))
                        throw new InvalidOperationException("Gib das aktuelle Authenticator-Passwort ein.");
                    unlockedHere = true;
                }
            }

            if (!_appLockService.IsUnlocked || generation != _totpEncryptionService.LockGeneration) return;
            await _totpEncryptionService.SetBiometricUnlockAsync(enable).ConfigureAwait(false);
            var configured = await _totpEncryptionService.HasBiometricKeyAsync().ConfigureAwait(false);
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                IsAuthenticatorBiometricConfigured = configured;
                EnableAuthenticatorBiometric = configured;
                CurrentAuthenticatorPassword = string.Empty;
                ChangeAuthenticatorPasswordSuccess = configured
                    ? "Biometrische Anmeldung aktiviert."
                    : "Biometrische Anmeldung deaktiviert.";
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                ChangeAuthenticatorPasswordError = ex.Message;
                EnableAuthenticatorBiometric = IsAuthenticatorBiometricConfigured;
            }).ConfigureAwait(false);
        }
        finally
        {
            if (unlockedHere && generation == _totpEncryptionService.LockGeneration) _totpEncryptionService.Lock();
            await MainThread.InvokeOnMainThreadAsync(() => IsAuthenticatorBiometricBusy = false).ConfigureAwait(false);
        }
    }

    public async Task RefreshAppLockStateAsync(CancellationToken cancellationToken = default)
    {
        var isConfigured = await _appLockService.IsConfiguredAsync().ConfigureAwait(false);
        var isUnlocked = _appLockService.IsUnlocked;
        var canUseBiometric = await ReadBiometricOptionAsync(() => _biometricAuthenticationService.IsAvailableAsync(cancellationToken)).ConfigureAwait(false);
        var isBiometricConfigured = isConfigured && await ReadBiometricOptionAsync(_appLockService.IsBiometricConfiguredAsync).ConfigureAwait(false);

        await MainThread.InvokeOnMainThreadAsync(() =>
        {
            HasAppPassword = isConfigured;
            IsAppUnlocked = isUnlocked;
            CanUseAppBiometric = canUseBiometric;
            IsAppBiometricConfigured = isBiometricConfigured;
            EnableAppBiometric = isBiometricConfigured;

            if (!isUnlocked)
            {
                NewAppPassword = string.Empty;
                ConfirmAppPassword = string.Empty;
            }

            ClearAppPasswordFeedback();
        }).ConfigureAwait(false);
    }

    public Task<byte[]> ExportWithFilePasswordAsync(string filePassword, CancellationToken cancellationToken = default)
        => _vaultService.ExportWithFilePasswordAsync(filePassword, cancellationToken);

    public Task ImportWithFilePasswordAsync(Stream stream, string filePassword, CancellationToken cancellationToken = default)
        => _vaultService.ImportWithFilePasswordAsync(stream, filePassword, cancellationToken);

    public Task<byte[]> ExportDataVaultWithFilePasswordAsync(string filePassword, CancellationToken cancellationToken = default)
        => _dataVaultService.ExportWithFilePasswordAsync(filePassword, cancellationToken);

    public Task ImportDataVaultWithFilePasswordAsync(Stream stream, string filePassword, CancellationToken cancellationToken = default)
        => _dataVaultService.ImportWithFilePasswordAsync(stream, filePassword, cancellationToken);

    public async Task<bool> UnlockVaultWithoutSyncAsync(string password, CancellationToken cancellationToken = default)
    {
        if (_vaultService.IsUnlocked)
        {
            return true;
        }

        return await _vaultService.UnlockWithoutSyncAsync(password, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> UnlockDataVaultWithoutSyncAsync(string password, CancellationToken cancellationToken = default)
    {
        if (_dataVaultService.IsUnlocked)
        {
            return true;
        }

        return await _dataVaultService.UnlockWithoutSyncAsync(password, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> UnlockAuthenticatorWithPasswordAsync(string password, CancellationToken cancellationToken = default)
    {
        if (_totpEncryptionService.IsUnlocked)
        {
            return true;
        }

        cancellationToken.ThrowIfCancellationRequested();
        return await _totpEncryptionService.UnlockWithPasswordAsync(password).ConfigureAwait(false);
    }



    public bool IsPasswordVaultConfigured => _vaultService.IsUnlocked || _hasVaultMasterPassword;
    public bool IsDataVaultConfigured => _dataVaultService.IsUnlocked || _hasDataVaultMasterPassword;

    public void LockVault()
    {
        _vaultService.Lock();
        IsVaultUnlocked = false;
    }

    public void LockDataVault()
    {
        _dataVaultService.Lock();
        IsDataVaultUnlocked = false;
    }

    public void LockAuthenticator()
    {
        _totpEncryptionService.Lock();
    }

    public void LockAllVaults()
    {
        LockVault();
        LockDataVault();
        LockAuthenticator();
    }



    public Task RestoreBackupWithMergeAsync(Stream backupStream, CancellationToken cancellationToken = default)
        => _vaultService.RestoreBackupWithMergeAsync(backupStream, cancellationToken);

    public Task RestoreDataVaultBackupWithMergeAsync(Stream backupStream, CancellationToken cancellationToken = default)
        => _dataVaultService.RestoreBackupWithMergeAsync(backupStream, cancellationToken);

    public Task RestoreAuthenticatorBackupWithMergeAsync(Stream backupStream, CancellationToken cancellationToken = default)
        => _totpService.RestoreBackupWithMergeAsync(backupStream, cancellationToken);

    private static readonly JsonSerializerOptions _jsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    public async Task<byte[]> CreateFullBackupAsync(string filePassword, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePassword);

        var passwords = await _vaultService.HasMasterPasswordAsync(cancellationToken).ConfigureAwait(false);
        var data = await _dataVaultService.HasMasterPasswordAsync(cancellationToken).ConfigureAwait(false);
        var authenticator = await _totpEncryptionService.HasPasswordAsync().ConfigureAwait(false);

        void EnsureReady()
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (passwords && !_vaultService.IsUnlocked || data && !_dataVaultService.IsUnlocked ||
                authenticator && !_totpEncryptionService.IsUnlocked)
                throw new InvalidOperationException("Alle eingerichteten Tresore müssen während des Exports entsperrt bleiben.");
        }

        PortableBackupDto ReadSection(byte[] bytes) =>
            JsonSerializer.Deserialize<PortableBackupDto>(bytes, _jsonOptions)
            ?? throw new InvalidDataException("Der exportierte Tresor ist unvollständig.");

        // Keep the set of sections fixed even if the user locks a vault while an export is running.
        EnsureReady();
        var backup = new FullBackupDto { Version = 3, CreatedAt = DateTimeOffset.UtcNow };
        if (passwords)
            backup.PasswordVault = ReadSection(await _vaultService.ExportWithFilePasswordAsync(filePassword, cancellationToken).ConfigureAwait(false));

        EnsureReady();
        if (data)
            backup.DataVault = ReadSection(await _dataVaultService.ExportWithFilePasswordAsync(filePassword, cancellationToken).ConfigureAwait(false));

        EnsureReady();
        if (authenticator)
            backup.AuthenticatorEncrypted = ReadSection(await _totpService.ExportWithFilePasswordAsync(filePassword, cancellationToken).ConfigureAwait(false));

        EnsureReady();
        FullBackupIntegrity.Seal(backup, filePassword, _jsonOptions);
        var result = JsonSerializer.SerializeToUtf8Bytes(backup, _jsonOptions);
        EnsureReady();
        return result;
    }

    public async Task<bool> RestoreFullBackupAsync(Stream backupStream, string filePassword,
        Func<Task<bool>>? approveLegacyBackup = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backupStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePassword);

        var json = await BackupInput.ReadJsonAsync(backupStream, cancellationToken).ConfigureAwait(false);
        var backup = JsonSerializer.Deserialize<FullBackupDto>(json, _jsonOptions)
                     ?? throw new InvalidOperationException("Ungültiges Backup-Format.");

        cancellationToken.ThrowIfCancellationRequested();
        if (backup.Version == 3)
        {
            FullBackupIntegrity.Verify(backup, filePassword, _jsonOptions);
        }
        else if (backup.Version == 2 && backup.Authenticator is null &&
                 (backup.PasswordVault is not null || backup.DataVault is not null || backup.AuthenticatorEncrypted is not null))
        {
            if (approveLegacyBackup is null || !await approveLegacyBackup().ConfigureAwait(false))
                return false;
        }
        else
        {
            throw new InvalidDataException("Nicht unterstütztes oder leeres Gesamtbackup.");
        }

        void EnsureReady()
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (backup.PasswordVault is not null && !_vaultService.IsUnlocked ||
                backup.DataVault is not null && !_dataVaultService.IsUnlocked ||
                backup.AuthenticatorEncrypted is not null && !_totpEncryptionService.IsUnlocked)
                throw new InvalidOperationException("Alle enthaltenen Tresore müssen während des Imports entsperrt bleiben.");
        }

        EnsureReady();
        // Check every encrypted section before changing any local vault.
        if (backup.PasswordVault is not null) BackupInput.VerifyDecryptable(backup.PasswordVault, filePassword, bytes =>
        {
            var snapshot = PasswordVaultSnapshotCodec.Read(bytes, _jsonOptions);
            if (snapshot?.Entries is null) throw new InvalidDataException("Ungültiger Passwort-Tresor-Snapshot.");
            foreach (var entry in snapshot.Entries) _ = entry.ToModel();
        }, passwordVault: true);
        cancellationToken.ThrowIfCancellationRequested();
        if (backup.DataVault is not null) BackupInput.VerifyDecryptable(backup.DataVault, filePassword, bytes =>
        {
            var snapshot = JsonSerializer.Deserialize<PasswordVaultSnapshotDto>(bytes, _jsonOptions);
            if (snapshot?.Entries is null) throw new InvalidDataException("Ungültiger Datentresor-Snapshot.");
            foreach (var entry in snapshot.Entries) _ = entry.ToModel();
        });
        cancellationToken.ThrowIfCancellationRequested();
        if (backup.AuthenticatorEncrypted is not null) BackupInput.VerifyDecryptable(backup.AuthenticatorEncrypted, filePassword, bytes =>
        {
            var snapshot = JsonSerializer.Deserialize<TotpSnapshotDto>(bytes, _jsonOptions);
            if (snapshot?.Entries is null) throw new InvalidDataException("Ungültiger Authenticator-Snapshot.");
            foreach (var entry in snapshot.Entries) _ = entry.ToModel();
        });

        EnsureReady();
        if (backup.PasswordVault is not null)
        {
            var vaultJson = JsonSerializer.Serialize(backup.PasswordVault, _jsonOptions);
            using var vaultStream = new MemoryStream(Encoding.UTF8.GetBytes(vaultJson));
            await _vaultService.ImportWithFilePasswordAsync(vaultStream, filePassword, cancellationToken).ConfigureAwait(false);
        }

        // Password and data vaults lock themselves after import. Subsequent services
        // check their own key and must reject a lock instead of skipping the section.
        cancellationToken.ThrowIfCancellationRequested();
        if (backup.DataVault is not null)
        {
            var dataVaultJson = JsonSerializer.Serialize(backup.DataVault, _jsonOptions);
            using var dataVaultStream = new MemoryStream(Encoding.UTF8.GetBytes(dataVaultJson));
            await _dataVaultService.ImportWithFilePasswordAsync(dataVaultStream, filePassword, cancellationToken).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (backup.AuthenticatorEncrypted is not null)
        {
            var authJson = JsonSerializer.Serialize(backup.AuthenticatorEncrypted, _jsonOptions);
            using var authStream = new MemoryStream(Encoding.UTF8.GetBytes(authJson));
            await _totpService.ImportWithFilePasswordAsync(authStream, filePassword, cancellationToken).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        return true;
    }

    private async Task ChangeMasterPasswordAsync()
    {
        if (IsPasswordChangeBusy)
        {
            return;
        }

        var wasLocked = !_vaultService.IsUnlocked;
        var current = CurrentMasterPassword;
        var replacement = NewMasterPassword;
        var enableBiometric = EnableBiometric && CanUseBiometric;
        try
        {
            IsPasswordChangeBusy = true;
            ClearPasswordFeedback();

            if (string.IsNullOrWhiteSpace(current))
            {
                ChangePasswordError = "Bitte gib dein aktuelles Master-Passwort ein.";
                return;
            }

            if (string.IsNullOrWhiteSpace(replacement))
            {
                ChangePasswordError = "Bitte gib ein neues Master-Passwort ein.";
                return;
            }

            if (!string.Equals(replacement, ConfirmMasterPassword, StringComparison.Ordinal))
            {
                ChangePasswordError = "Die Passwörter stimmen nicht überein.";
                return;
            }

            if (wasLocked && !await _vaultService.UnlockWithoutSyncAsync(current).ConfigureAwait(false))
            {
                await MainThread.InvokeOnMainThreadAsync(() => ChangePasswordError = "Das aktuelle Passwort ist falsch.");
                return;
            }

            await _vaultService.ChangeMasterPasswordAsync(current, replacement, false).ConfigureAwait(false);
            var biometricConfigured = false;
            var biometricFailed = false;
            if (enableBiometric)
            {
                try
                {
                    await _vaultService.SetBiometricUnlockAsync(true).ConfigureAwait(false);
                    biometricConfigured = true;
                }
                catch { biometricFailed = true; }
            }

            // Lock the vault after password change
            _vaultService.Lock();

            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                IsVaultUnlocked = false;
                CurrentMasterPassword = string.Empty;
                NewMasterPassword = string.Empty;
                ConfirmMasterPassword = string.Empty;
                ChangePasswordSuccess = biometricFailed
                    ? "Master-Passwort wurde aktualisiert; Biometrie konnte nicht aktiviert werden."
                    : "Master-Passwort wurde aktualisiert.";
                IsBiometricConfigured = biometricConfigured;
                EnableBiometric = biometricConfigured;
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                ChangePasswordError = ex.Message;
                ChangePasswordSuccess = null;
            }).ConfigureAwait(false);
        }
        finally
        {
            if (wasLocked && _vaultService.IsUnlocked) _vaultService.Lock();
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                IsVaultUnlocked = _vaultService.IsUnlocked;
                IsPasswordChangeBusy = false;
            }).ConfigureAwait(false);
        }
    }

    private async Task ChangeAuthenticatorPasswordAsync()
    {
        if (IsAuthenticatorPasswordChangeBusy || IsAuthenticatorBiometricBusy)
        {
            return;
        }

        var current = CurrentAuthenticatorPassword;
        var replacement = NewAuthenticatorPassword;
        var confirmation = ConfirmAuthenticatorPassword;
        var generation = _totpEncryptionService.LockGeneration;
        try
        {
            IsAuthenticatorPasswordChangeBusy = true;
            ClearAuthenticatorPasswordFeedback();

            if (string.IsNullOrWhiteSpace(replacement))
            {
                ChangeAuthenticatorPasswordError = "Bitte gib ein neues Authenticator-Passwort ein.";
                return;
            }

            if (!string.Equals(replacement, confirmation, StringComparison.Ordinal))
            {
                ChangeAuthenticatorPasswordError = "Die Passwörter stimmen nicht überein.";
                return;
            }

            var configured = await _totpEncryptionService.HasPasswordAsync();
            if (!_appLockService.IsUnlocked || generation != _totpEncryptionService.LockGeneration) return;
            if (configured && string.IsNullOrWhiteSpace(current))
            {
                ChangeAuthenticatorPasswordError = "Bitte gib dein aktuelles Authenticator-Passwort ein.";
                return;
            }

            try
            {
                // ChangePasswordAsync checks the current password through the attempt gate.
                if (configured)
                    await _totpEncryptionService.ChangePasswordAsync(current, replacement).ConfigureAwait(false);
                else
                    await _totpEncryptionService.SetupPasswordAsync(replacement).ConfigureAwait(false);

                if (!_appLockService.IsUnlocked || generation != _totpEncryptionService.LockGeneration) return;
                if (!await _totpEncryptionService.UnlockWithPasswordAsync(replacement).ConfigureAwait(false))
                    throw new InvalidOperationException("Neue Einrichtung konnte nicht verifiziert werden.");
            }
            finally
            {
                // Verification must not leave the Authenticator unlocked outside its own page.
                if (generation == _totpEncryptionService.LockGeneration && _totpEncryptionService.IsUnlocked)
                    _totpEncryptionService.Lock();
            }

            var biometricConfigured = await ReadBiometricOptionAsync(_totpEncryptionService.HasBiometricKeyAsync).ConfigureAwait(false);

            await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                HasAuthenticatorPassword = await _totpEncryptionService.HasPasswordAsync().ConfigureAwait(false);
                IsAuthenticatorBiometricConfigured = biometricConfigured;
                EnableAuthenticatorBiometric = biometricConfigured;
                NewAuthenticatorPassword = string.Empty;
                ConfirmAuthenticatorPassword = string.Empty;
                CurrentAuthenticatorPassword = string.Empty;
                
                await ToastService.ShowAsync("Passwort erfolgreich geändert");
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                ChangeAuthenticatorPasswordError = ex.Message;
                ChangeAuthenticatorPasswordSuccess = null;
            }).ConfigureAwait(false);
        }
        finally
        {
            await MainThread.InvokeOnMainThreadAsync(() => IsAuthenticatorPasswordChangeBusy = false).ConfigureAwait(false);
        }
    }

    private async Task ChangeAppPasswordAsync()
    {
        if (IsAppPasswordChangeBusy)
        {
            return;
        }

        var current = CurrentAppPassword;
        var replacement = NewAppPassword;
        var confirmation = ConfirmAppPassword;
        var canUseBiometric = CanUseAppBiometric;
        var enableBiometric = EnableAppBiometric;
        try
        {
            IsAppPasswordChangeBusy = true;
            ClearAppPasswordFeedback();

            if (string.IsNullOrWhiteSpace(replacement))
            {
                ChangeAppPasswordError = "Bitte gib ein neues App-Passwort ein.";
                return;
            }

            if (!string.Equals(replacement, confirmation, StringComparison.Ordinal))
            {
                ChangeAppPasswordError = "Die Passwörter stimmen nicht überein.";
                return;
            }

            var isConfigured = await _appLockService.IsConfiguredAsync();
            if (isConfigured && !_appLockService.IsUnlocked) return;
            if (isConfigured && string.IsNullOrWhiteSpace(current))
            {
                ChangeAppPasswordError = "Bitte gib dein aktuelles App-Passwort ein.";
                return;
            }

            if (!isConfigured)
            {
                await _appLockService.SetupAsync(replacement, false).ConfigureAwait(false);
            }
            else
            {
                await _appLockService.ChangePasswordAsync(current, replacement).ConfigureAwait(false);
            }

            var biometricFailed = false;
            if (canUseBiometric && _appLockService.IsUnlocked)
            {
                try { await _appLockService.EnableBiometricsAsync(enableBiometric).ConfigureAwait(false); }
                catch { biometricFailed = true; }
            }

            await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                HasAppPassword = await _appLockService.IsConfiguredAsync().ConfigureAwait(false);
                IsAppBiometricConfigured = await ReadBiometricOptionAsync(_appLockService.IsBiometricConfiguredAsync).ConfigureAwait(false);
                IsAppUnlocked = _appLockService.IsUnlocked;
                CurrentAppPassword = string.Empty;
                NewAppPassword = string.Empty;
                ConfirmAppPassword = string.Empty;
                ChangeAppPasswordSuccess = biometricFailed
                    ? "App-Passwort gespeichert; Biometrie konnte nicht geändert werden."
                    : isConfigured ? "App-Passwort wurde aktualisiert." : "App-Passwort wurde eingerichtet.";
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                ChangeAppPasswordError = ex.Message;
                ChangeAppPasswordSuccess = null;
            }).ConfigureAwait(false);
        }
        finally
        {
            await MainThread.InvokeOnMainThreadAsync(() => IsAppPasswordChangeBusy = false).ConfigureAwait(false);
        }
    }

    private async Task ChangeDataVaultPasswordAsync()
    {
        if (IsDataVaultPasswordChangeBusy)
        {
            return;
        }

        var wasLocked = !_dataVaultService.IsUnlocked;
        var current = CurrentDataVaultMasterPassword;
        var replacement = NewDataVaultMasterPassword;
        var enableBiometric = EnableDataVaultBiometric && CanUseDataVaultBiometric;
        try
        {
            IsDataVaultPasswordChangeBusy = true;
            ClearDataVaultPasswordFeedback();

            if (string.IsNullOrWhiteSpace(current))
            {
                ChangeDataVaultPasswordError = "Bitte gib dein aktuelles Master-Passwort ein.";
                return;
            }

            if (string.IsNullOrWhiteSpace(replacement))
            {
                ChangeDataVaultPasswordError = "Bitte gib ein neues Master-Passwort ein.";
                return;
            }

            if (!string.Equals(replacement, ConfirmDataVaultMasterPassword, StringComparison.Ordinal))
            {
                ChangeDataVaultPasswordError = "Die Passwörter stimmen nicht überein.";
                return;
            }

            if (wasLocked && !await _dataVaultService.UnlockWithoutSyncAsync(current).ConfigureAwait(false))
            {
                await MainThread.InvokeOnMainThreadAsync(() => ChangeDataVaultPasswordError = "Das aktuelle Passwort ist falsch.");
                return;
            }

            await _dataVaultService.ChangeMasterPasswordAsync(current, replacement, false).ConfigureAwait(false);
            var biometricConfigured = false;
            var biometricFailed = false;
            if (enableBiometric)
            {
                try
                {
                    await _dataVaultService.SetBiometricUnlockAsync(true).ConfigureAwait(false);
                    biometricConfigured = true;
                }
                catch { biometricFailed = true; }
            }

            // Lock the data vault after password change
            _dataVaultService.Lock();

            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                IsDataVaultUnlocked = false;
                CurrentDataVaultMasterPassword = string.Empty;
                NewDataVaultMasterPassword = string.Empty;
                ConfirmDataVaultMasterPassword = string.Empty;
                ChangeDataVaultPasswordSuccess = biometricFailed
                    ? "Master-Passwort wurde aktualisiert; Biometrie konnte nicht aktiviert werden."
                    : "Master-Passwort wurde aktualisiert.";
                IsDataVaultBiometricConfigured = biometricConfigured;
                EnableDataVaultBiometric = biometricConfigured;
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                ChangeDataVaultPasswordError = ex.Message;
                ChangeDataVaultPasswordSuccess = null;
            }).ConfigureAwait(false);
        }
        finally
        {
            if (wasLocked && _dataVaultService.IsUnlocked) _dataVaultService.Lock();
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                IsDataVaultUnlocked = _dataVaultService.IsUnlocked;
                IsDataVaultPasswordChangeBusy = false;
            }).ConfigureAwait(false);
        }
    }

    private void UpdatePasswordCommandState()
    {
        if (_changePasswordCommand is not null)
        {
            MainThread.BeginInvokeOnMainThread(_changePasswordCommand.ChangeCanExecute);
        }
    }

    private void UpdateAuthenticatorPasswordCommandState()
    {
        if (_changeAuthenticatorPasswordCommand is not null)
        {
            MainThread.BeginInvokeOnMainThread(() =>
            {
                _changeAuthenticatorPasswordCommand.ChangeCanExecute();
                _configureAuthenticatorBiometricCommand.ChangeCanExecute();
            });
        }
    }

    private void UpdateDataVaultPasswordCommandState()
    {
        if (_changeDataVaultPasswordCommand is not null)
        {
            MainThread.BeginInvokeOnMainThread(_changeDataVaultPasswordCommand.ChangeCanExecute);
        }
    }

    private void UpdateAppPasswordCommandState()
    {
        if (_changeAppPasswordCommand is not null)
        {
            MainThread.BeginInvokeOnMainThread(_changeAppPasswordCommand.ChangeCanExecute);
        }
    }

    private async Task SelectSyncFileAsync(bool create)
    {
        if (IsSyncBusy || !_appLockService.IsUnlocked) return;
        IsSyncBusy = true;
        string? path;
        try
        {
            path = create
                ? await _syncFileService.CreateAndPersistFileAsync("sync.vault")
                : await _syncFileService.PickAndPersistFileAsync();
            if (string.IsNullOrEmpty(path)) return;
        }
        catch (OperationCanceledException) { return; }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Sync-Dateiauswahl: {ex.GetType().Name}");
            path = null;
        }
        finally { IsSyncBusy = false; }

        if (_appLockService.IsUnlocked)
            ApplySyncSelection(path, create);
        else if (Application.Current is App app)
            app.PendingSyncSelection = (path, create);
    }

    internal void ApplySyncSelection(string? path, bool created)
    {
        if (path is null)
        {
            SyncStatusMessage = "Kein dauerhafter Zugriff auf die Sync-Datei. Bitte wähle sie erneut aus.";
            SyncStatusColor = Colors.Red;
            return;
        }

        SyncPath = path;
        var name = _syncFileService.GetDisplayName(path);
        SyncStatusMessage = created ? $"Datei erstellt: {name}. Bitte Passwort festlegen." : $"Ausgewählt: {name}";
        SyncStatusColor = created ? Colors.Orange : Colors.Green;
    }

    private async Task ConfigureSyncAsync()
    {
        if (IsSyncBusy) return;
        IsSyncBusy = true;
        SyncStatusMessage = "";
        
        try
        {
            if (string.IsNullOrWhiteSpace(SyncPath))
            {
                throw new InvalidOperationException("Bitte wähle einen Dateipfad.");
            }
            if (string.IsNullOrWhiteSpace(SyncPassword))
            {
                 throw new InvalidOperationException("Bitte gib ein Passwort ein.");
            }

            await _syncService.ConfigureAsync(SyncPath, SyncPassword);
            
            SyncStatusMessage = "Synchronisation erfolgreich eingerichtet.";
            SyncStatusColor = Colors.Green;
            SyncPassword = ""; // Clear password after success
            
            await RefreshSyncStateAsync();
        }
        catch (Exception ex)
        {
            SyncStatusMessage = $"Fehler: {ex.Message}";
            SyncStatusColor = Colors.Red;
        }
        finally
        {
            IsSyncBusy = false;
        }
    }

    public async Task SetSyncAccessModeAsync(bool isReadOnly)
    {
        if (IsSyncBusy) return;

        IsSyncBusy = true;
        try
        {
            var mode = isReadOnly ? SyncAccessMode.ReadMerge : SyncAccessMode.ReadWrite;
            await _syncService.SetAccessModeAsync(mode).ConfigureAwait(false);

            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                IsSyncReadOnly = isReadOnly;
                SyncStatusMessage = isReadOnly
                    ? "Sync-Modus: Nur lesen & zusammenführen."
                    : "Sync-Modus: Lesen & Schreiben.";
                SyncStatusColor = isReadOnly ? Colors.Orange : Colors.Green;
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await MainThread.InvokeOnMainThreadAsync(() =>
            {
                SyncStatusMessage = $"Fehler beim Sync-Modus: {ex.Message}";
                SyncStatusColor = Colors.Red;
            }).ConfigureAwait(false);
        }
        finally
        {
            await MainThread.InvokeOnMainThreadAsync(() => IsSyncBusy = false).ConfigureAwait(false);
        }
    }
    
    public async Task SyncAllVaultsAsync(CancellationToken cancellationToken = default)
    {
        try 
        {
            if (!await _syncService.HasConfigurationAsync())
                throw new InvalidOperationException("Die Synchronisation ist nicht eingerichtet.");

            IsSyncBusy = true;
            SyncStatusMessage = "Synchronisiere...";
            SyncStatusColor = Colors.Orange;

            // Sync Password Vault
            if (_vaultService.IsUnlocked)
            {
                await _vaultService.SyncNowAsync(cancellationToken);
            }

            // Sync Data Vault
            if (_dataVaultService.IsUnlocked)
            {
                await _dataVaultService.SyncNowAsync(cancellationToken);
            }

            // Sync Authenticator
            if (_totpEncryptionService.IsUnlocked)
            {
                // TotpService doesn't have SyncNowAsync, but SyncAfterUnlockAsync does the same thing
                await _totpService.SyncAfterUnlockAsync(cancellationToken);
            }
            
            cancellationToken.ThrowIfCancellationRequested();
            SyncStatusMessage = "Manuelle Synchronisation erfolgreich.";
            SyncStatusColor = Colors.Green;
        }
        catch (Exception ex)
        {
            var message = ex.InnerException != null ? $"{ex.Message} -> {ex.InnerException.Message}" : ex.Message;
            SyncStatusMessage = $"Fehler beim Sync: {message}";
            SyncStatusColor = Colors.Red;
            throw; // Re-throw to let UI handle it too
        }
        finally
        {
            IsSyncBusy = false;
        }
    }

    public async Task LoadFromSyncAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            if (!await _syncService.HasConfigurationAsync())
                throw new InvalidOperationException("Die Synchronisation ist nicht eingerichtet.");

            IsSyncBusy = true;
            SyncStatusMessage = "Lade aus Sync-Datei...";
            SyncStatusColor = Colors.Orange;

            if (_vaultService.IsUnlocked)
            {
                await _vaultService.LoadFromSyncAsync(cancellationToken);
            }

            if (_dataVaultService.IsUnlocked)
            {
                await _dataVaultService.LoadFromSyncAsync(cancellationToken);
            }

            if (_totpEncryptionService.IsUnlocked)
            {
                await _totpService.LoadFromSyncAsync(cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            SyncStatusMessage = "Sync-Daten geladen (kein Upload).";
            SyncStatusColor = Colors.Green;
        }
        catch (Exception ex)
        {
            var message = ex.InnerException != null ? $"{ex.Message} -> {ex.InnerException.Message}" : ex.Message;
            SyncStatusMessage = $"Fehler beim Laden: {message}";
            SyncStatusColor = Colors.Red;
            throw;
        }
        finally
        {
            IsSyncBusy = false;
        }
    }

    public async Task RemoveSyncConfigurationAsync()
    {
        if (IsSyncBusy) return;

        IsSyncBusy = true;
        SyncStatusMessage = string.Empty;

        try
        {
            await _syncService.ClearConfigurationAsync();
            SyncPath = string.Empty;
            SyncPassword = string.Empty;
            IsSyncConfigured = false;
            SyncStatusMessage = "Sync-Verbindung entfernt.";
            SyncStatusColor = Colors.Gray;
        }
        catch (Exception ex)
        {
            SyncStatusMessage = $"Fehler beim Entfernen: {ex.Message}";
            SyncStatusColor = Colors.Red;
            throw;
        }
        finally
        {
            IsSyncBusy = false;
        }
    }

    private async Task RefreshSyncStateAsync()
    {
        var configured = await _syncService.HasConfigurationAsync();
        var accessMode = await _syncService.GetAccessModeAsync().ConfigureAwait(false);
        var isReadOnly = accessMode == SyncAccessMode.ReadMerge;
        await MainThread.InvokeOnMainThreadAsync(() =>
        {
             IsSyncConfigured = configured;
             IsSyncReadOnly = isReadOnly;
             if (!configured && string.IsNullOrEmpty(SyncStatusMessage))
             {
                 SyncStatusMessage = "Nicht konfiguriert";
                 SyncStatusColor = Colors.Gray;
             }
             if (configured && string.IsNullOrEmpty(SyncStatusMessage)) // Keep success message if just configured
             {
                 SyncStatusMessage = isReadOnly ? "Sync eingerichtet (Nur lesen & zusammenführen)" : "Sync eingerichtet";
                 SyncStatusColor = Colors.Gray;
                 
                 // Pre-fill path if configured (read propery from SyncService? It stores in Preferences)
                 // We don't have direct access here easily without exposing, but we can read preferences.
                 SyncPath = Preferences.Get("SyncFilePath", "");
             }
        });
        
        // Notify timestamps
        MainThread.BeginInvokeOnMainThread(NotifySyncTimestampsChanged);
    }

    private void ClearPasswordFeedback()
    {
        ChangePasswordError = null;
        ChangePasswordSuccess = null;
    }

    private void ClearAuthenticatorPasswordFeedback()
    {
        ChangeAuthenticatorPasswordError = null;
        ChangeAuthenticatorPasswordSuccess = null;
    }

    private void ClearDataVaultPasswordFeedback()
    {
        ChangeDataVaultPasswordError = null;
        ChangeDataVaultPasswordSuccess = null;
    }

    private void ClearAppPasswordFeedback()
    {
        ChangeAppPasswordError = null;
        ChangeAppPasswordSuccess = null;
    }

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    public async Task ResetPasswordVaultAsync(CancellationToken cancellationToken = default)
    {
        await _vaultService.ResetVaultAsync(cancellationToken).ConfigureAwait(false);
        LockVault();
        _hasVaultMasterPassword = false;
        await RefreshVaultStateAsync(cancellationToken).ConfigureAwait(false);
    }

    public Task<bool> VerifyAppPasswordAsync(string password)
        => _appLockService.VerifyPasswordAsync(password);

    public async Task ResetDataVaultAsync(CancellationToken cancellationToken = default)
    {
        await _dataVaultService.ResetVaultAsync(cancellationToken).ConfigureAwait(false);
        LockDataVault();
        _hasDataVaultMasterPassword = false;
        await RefreshDataVaultStateAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task ResetAuthenticatorAsync(CancellationToken cancellationToken = default)
    {
        await _totpService.ResetVaultAsync(cancellationToken).ConfigureAwait(false);
        LockAuthenticator();
        await RefreshAuthenticatorStateAsync(cancellationToken).ConfigureAwait(false);
    }
    
    public string PasswordVaultSyncTime => GetFormattedSyncTime("PasswordVaultLastSync");
    public string DataVaultSyncTime => GetFormattedSyncTime("DataVaultLastSync");
    public string AuthenticatorSyncTime => GetFormattedSyncTime("AuthenticatorLastSync");

    private string GetFormattedSyncTime(string key)
    {
        var time = Preferences.Get(key, DateTime.MinValue);
        if (time == DateTime.MinValue) return "Nie";
        return time.ToLocalTime().ToString("g"); // Short date, short time
    }

    private void NotifySyncTimestampsChanged()
    {
        OnPropertyChanged(nameof(PasswordVaultSyncTime));
        OnPropertyChanged(nameof(DataVaultSyncTime));
        OnPropertyChanged(nameof(AuthenticatorSyncTime));
    }
}
