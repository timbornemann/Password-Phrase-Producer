using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Maui.Storage;
using CommunityToolkit.Maui.Views;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Storage;
using Microsoft.Maui.Devices;
using Password_Phrase_Producer.ViewModels;
using Password_Phrase_Producer.Views.Dialogs;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Vault;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Views.Security;

namespace Password_Phrase_Producer.Views;

public partial class SettingsPage : ContentPage
{
    private readonly VaultSettingsViewModel _viewModel;
    private readonly IRecoveryQuestionsService _recoveryQuestions;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly IBiometricAuthenticationService _biometrics;
    private readonly SyncWorkspace _workspace;
    private readonly LocalTransferActivity _localTransferActivity;
    private readonly IAppLockService _appLock;
    private readonly PasswordVaultService _passwordVault;
    private readonly DataVaultService _dataVault;
    private readonly TotpEncryptionService _authenticator;
    private LoadingPage? _loadingPage;
    private bool _vaultActionBusy;
    private bool IsVaultActionBusy => _vaultActionBusy ||
        _viewModel.IsPasswordChangeBusy || _viewModel.IsDataVaultPasswordChangeBusy ||
        _viewModel.IsAuthenticatorPasswordChangeBusy || _viewModel.IsAuthenticatorBiometricBusy ||
        _viewModel.IsAppPasswordChangeBusy;

    public SettingsPage(VaultSettingsViewModel viewModel, UpdateSettingsViewModel updates,
        IRecoveryQuestionsService recoveryQuestions, IUnlockAttemptGate attemptGate,
        LocalTransferActivity localTransferActivity, IAppLockService appLock, IBiometricAuthenticationService biometrics,
        PasswordVaultService passwordVault, DataVaultService dataVault, TotpEncryptionService authenticator,
        SyncWorkspace workspace)
    {
        InitializeComponent();
        BindingContext = _viewModel = viewModel;
        UpdatePanel.BindingContext = updates;
        _recoveryQuestions = recoveryQuestions;
        _attemptGate = attemptGate;
        _biometrics = biometrics;
        _workspace = workspace;
        _localTransferActivity = localTransferActivity;
        _appLock = appLock;
        _passwordVault = passwordVault;
        _dataVault = dataVault;
        _authenticator = authenticator;
        LocalTransferSection.IsVisible = DeviceInfo.Platform == DevicePlatform.WinUI ||
                                         DeviceInfo.Platform == DevicePlatform.Android;
        ShowSettingsCategory("security");
        ShowVaultPasswordCategory("password");
    }

    private async void OnSettingsCategoryClicked(object? sender, EventArgs e)
    {
        if (sender is not Button button || button.CommandParameter is not string category)
            return;

        ShowSettingsCategory(category);
        await SettingsScroll.ScrollToAsync(0, 0, false);
    }

    private void ShowSettingsCategory(string category)
    {
        SecuritySettingsSection.IsVisible = category == "security";
        VaultSettingsSection.IsVisible = category == "vaults";
        DataSettingsSection.IsVisible = category == "data";
        AppSettingsSection.IsVisible = category == "app";

        SettingsSectionTitle.Text = category switch
        {
            "vaults" => "Tresor-Passwörter",
            "data" => "Daten & Synchronisation",
            "app" => "App & Updates",
            _ => "Zugriff & Sicherheit"
        };

        foreach (var (tab, key) in new[]
        {
            (SecurityTab, "security"), (VaultTab, "vaults"),
            (DataTab, "data"), (AppTab, "app")
        })
        {
            var selected = key == category;
            tab.BackgroundColor = Microsoft.Maui.Graphics.Color.FromArgb(selected ? "#2B343D" : "#171C21");
            tab.TextColor = Microsoft.Maui.Graphics.Color.FromArgb(selected ? "#F7F8F9" : "#9EAAB5");
            tab.BorderColor = Microsoft.Maui.Graphics.Color.FromArgb(selected ? "#536D81" : "#313B44");
            tab.BorderWidth = 1;
        }
    }

    private void OnVaultCategoryClicked(object? sender, EventArgs e)
    {
        if (sender is Button { CommandParameter: string category })
            ShowVaultPasswordCategory(category);
    }

    private void ShowVaultPasswordCategory(string category)
    {
        PasswordVaultSettingsCard.IsVisible = category == "password";
        DataVaultSettingsCard.IsVisible = category == "data";
        AuthenticatorSettingsCard.IsVisible = category == "authenticator";

        foreach (var (tab, key) in new[]
        {
            (PasswordVaultTab, "password"), (DataVaultTab, "data"),
            (AuthenticatorTab, "authenticator")
        })
        {
            var selected = key == category;
            tab.BackgroundColor = Microsoft.Maui.Graphics.Color.FromArgb(selected ? "#2B343D" : "#171C21");
            tab.TextColor = Microsoft.Maui.Graphics.Color.FromArgb(selected ? "#F7F8F9" : "#9EAAB5");
            tab.BorderColor = Microsoft.Maui.Graphics.Color.FromArgb(selected ? "#536D81" : "#313B44");
            tab.BorderWidth = 1;
        }
    }

    private async void OnConfigureRecoveryClicked(object? sender, EventArgs e)
    {
        await RunVaultActionAsync(async token =>
        {
            var page = new RecoverySettingsPage(_recoveryQuestions, _attemptGate);
            await Navigation.PushModalAsync(page);
            await page.WaitForCloseAsync().WaitAsync(token);
        });
    }

    // Include the prompts in the lifetime of the action. A later cancellation must also
    // release keys opened by earlier prompts, even if a view-model refresh is pending.
    private async Task RunVaultActionAsync(Func<CancellationToken, Task> action,
        string? loadingMessage = null, bool preserveOpenVaults = false)
    {
        if (IsVaultActionBusy || !_appLock.IsUnlocked) return;
        _vaultActionBusy = true;
        var keepPasswords = preserveOpenVaults && _passwordVault.IsUnlocked;
        var keepData = preserveOpenVaults && _dataVault.IsUnlocked;
        var keepAuthenticator = preserveOpenVaults && _authenticator.IsUnlocked;
        string? failure = null;
        using var lifetime = new CancellationTokenSource();
        _appLock.Locked += lifetime.Cancel;
        try
        {
            if (loadingMessage is not null) await ShowLoadingPageAsync(loadingMessage);
            if (!await EnsureConfiguredVaultsAsync(lifetime.Token)) return;
            lifetime.Token.ThrowIfCancellationRequested();
            await action(lifetime.Token);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception ex)
        {
            failure = ex.Message;
        }
        finally
        {
            _appLock.Locked -= lifetime.Cancel;
            if (!keepPasswords && _passwordVault.IsUnlocked) _viewModel.LockVault();
            if (!keepData && _dataVault.IsUnlocked) _viewModel.LockDataVault();
            if (!keepAuthenticator && _authenticator.IsUnlocked) _viewModel.LockAuthenticator();
            try
            {
                if (loadingMessage is not null) await HideLoadingPageAsync();
            }
            finally { _vaultActionBusy = false; }
        }
        if (failure is not null && !lifetime.IsCancellationRequested && _appLock.IsUnlocked)
            await this.ShowPopupAsync(new MessagePopup("Fehler", failure));
    }

    private async Task<bool> EnsureConfiguredVaultsAsync(CancellationToken token)
    {
        if (!_passwordVault.IsUnlocked && await _passwordVault.HasMasterPasswordAsync(token) &&
            !await PromptForVaultAsync(ProtectedAccess.PasswordVault, "Passwort-Tresor",
                _viewModel.UnlockVaultAsync, token)) return false;
        if (!_dataVault.IsUnlocked && await _dataVault.HasMasterPasswordAsync(token) &&
            !await PromptForVaultAsync(ProtectedAccess.DataVault, "Datentresor",
                _viewModel.UnlockDataVaultAsync, token)) return false;
        if (!_authenticator.IsUnlocked && await _authenticator.HasPasswordAsync() &&
            !await PromptForVaultAsync(ProtectedAccess.Authenticator, "Authenticator",
                _viewModel.UnlockAuthenticatorWithPasswordAsync, token)) return false;
        return _appLock.IsUnlocked;
    }

    private async Task<bool> PromptForVaultAsync(ProtectedAccess access, string name,
        Func<string, CancellationToken, Task<bool>> unlock, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!await EnsureAttemptsAvailableAsync(access)) return false;
        token.ThrowIfCancellationRequested();
        var password = await DisplayPasswordPromptAsync($"{name} entsperren",
            "Gib dein Master-Passwort ein, um fortzufahren.", "Entsperren", "Abbrechen");
        if (string.IsNullOrWhiteSpace(password) || !_appLock.IsUnlocked) return false;
        var success = await Task.Run(() => unlock(password, token), token);
        token.ThrowIfCancellationRequested();
        if (!success) await ShowUnlockFailureAsync(access);
        return success;
    }

    private async Task<bool> EnsureAttemptsAvailableAsync(ProtectedAccess access)
    {
        var status = await _attemptGate.GetStatusAsync(access);
        if (!status.IsLocked) return true;
        await DisplayAlert("Vorübergehend gesperrt",
            $"Dieser Zugang ist bis {status.LockedUntil!.Value.ToLocalTime():g} gesperrt. Öffne den Tresor nach Ablauf der Wartezeit oder nutze dort den einmaligen Notzugang.", "OK");
        return false;
    }

    private async Task ShowUnlockFailureAsync(ProtectedAccess access)
    {
        var status = await _attemptGate.GetStatusAsync(access);
        await DisplayAlert(status.IsLocked ? "Vorübergehend gesperrt" : "Passwort ungültig",
            status.IsLocked ? $"Erneut versuchen ab {status.LockedUntil!.Value.ToLocalTime():g}." :
                $"Noch {status.PasswordAttemptsRemaining} Passwortversuche.", "OK");
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        _viewModel.Activate();
#if ANDROID
        if (OperatingSystem.IsAndroidVersionAtLeast(36)) _ = RefreshAutofillAsync();
#endif

        // Run initialization in background to avoid blocking UI thread
        _ = Task.Run(async () =>
        {
            try
            {
                await _viewModel.InitializeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // Log error and show user-friendly message
                System.Diagnostics.Debug.WriteLine($"Error initializing settings page: {ex}");
                await MainThread.InvokeOnMainThreadAsync(async () =>
                {
                    await DisplayAlert("Fehler", "Die Einstellungen konnten nicht geladen werden. Bitte versuche es erneut.", "OK");
                }).ConfigureAwait(false);
            }
        });
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _viewModel.Deactivate();
    }

    private async void OnBackRequested(object? sender, EventArgs e)
    {
        if (Shell.Current is not null)
        {
            await Shell.Current.GoToAsync("//home");
        }
    }

    protected override bool OnBackButtonPressed()
    {
        Dispatcher.Dispatch(async () =>
        {
            if (Shell.Current is not null)
            {
                await Shell.Current.GoToAsync("//home");
            }
        });
        return true;
    }

    private void OnOpenFlyoutTapped(object? sender, TappedEventArgs e)
    {
        if (Shell.Current is not null)
        {
            Shell.Current.FlyoutIsPresented = true;
        }
    }

    private async void OnExportFullBackupClicked(object? sender, EventArgs e)
    {
        byte[]? encrypted = null;
        await WithVaultsAsync("Gesamtbackup erstellen", async (progress, vaults, token) =>
        {
            await vaults.PrepareAsync(null, progress, token);
            var password = await DisplayPasswordPromptAsync("Gesamtbackup schützen",
                "Wähle ein Passwort für die verschlüsselte Sicherung.", "Sichern", "Abbrechen", showStrengthMeter: true);
            if (string.IsNullOrWhiteSpace(password)) return;
            progress.ShowBusy("Verschlüssle die Tresore und den Verlauf …");
            var snapshot = await _workspace.ReadAsync(token);
            var configured = await vaults.ConfiguredAsync(token);
            if (configured.PasswordVault != snapshot.Vaults.Any(v => v.Kind == VaultKind.Password) ||
                configured.DataVault != snapshot.Vaults.Any(v => v.Kind == VaultKind.Data) ||
                configured.Authenticator != snapshot.Vaults.Any(v => v.Kind == VaultKind.Authenticator))
                throw new InvalidOperationException("Bitte alle eingerichteten Tresore entsperren.");
            var bytes = await Task.Run(() => DeviceBackup.Export(snapshot, password), token);
            token.ThrowIfCancellationRequested();
            encrypted = bytes;
        });

        // A system picker may put the app to sleep. Close all vaults before opening it.
        if (encrypted is null || !_appLock.IsUnlocked || Shell.Current?.CurrentPage != this) return;
        _vaultActionBusy = true;
        try
        {
            using var stream = new MemoryStream(encrypted, writable: false);
            var timestamp = DateTime.Now.ToString("yyyy-MM-dd_HHmmss");
            var result = await FileSaver.Default.SaveAsync($"full-backup-{timestamp}.json.enc", stream, CancellationToken.None);
            if (!result.IsSuccessful && result.Exception is not OperationCanceledException)
                throw new IOException("Gesamtbackup konnte nicht gespeichert werden.", result.Exception);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Backup speichern: {ex.GetType().Name}");
            if (_appLock.IsUnlocked && Shell.Current?.CurrentPage == this)
                await this.ShowPopupAsync(new MessagePopup("Export fehlgeschlagen", "Das Gesamtbackup konnte nicht gespeichert werden."));
        }
        finally { _vaultActionBusy = false; }
    }

    private async void OnImportFullBackupClicked(object? sender, EventArgs e)
    {
        if (IsVaultActionBusy || !_appLock.IsUnlocked) return;
        FileResult? file;
        _vaultActionBusy = true;
        try
        {
            file = await FilePicker.Default.PickAsync(new PickOptions { PickerTitle = "Gesamtbackup auswählen" });
        }
        catch (OperationCanceledException) { return; }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Backup auswählen: {ex.GetType().Name}");
            if (_appLock.IsUnlocked && Shell.Current?.CurrentPage == this)
                await this.ShowPopupAsync(new MessagePopup("Import fehlgeschlagen", "Die Datei konnte nicht ausgewählt werden."));
            return;
        }
        finally { _vaultActionBusy = false; }

        if (file is null) return;
        if (!_appLock.IsUnlocked)
        {
            // Resume on the next authenticated shell. No file contents or passwords are retained.
            if (Application.Current is App app) app.PendingBackupImport = file;
            return;
        }
        if (Shell.Current?.CurrentPage == this) await ImportSelectedFileAsync(file);
    }

    internal async Task ImportSelectedFileAsync(FileResult file)
    {
        ShowSettingsCategory("data");
        var success = false;
        await WithVaultsAsync("Gesamtbackup importieren", async (progress, vaults, token) =>
        {
            var password = await DisplayPasswordPromptAsync("Gesamtbackup öffnen",
                "Gib das Passwort der Sicherung ein.", "Öffnen", "Abbrechen");
            if (string.IsNullOrWhiteSpace(password)) return;
            progress.ShowBusy("Prüfe alle Bestandteile des Backups …");
            await using var stream = await file.OpenReadAsync();
            var incoming = await Task.Run(() => DeviceBackup.ReadAsync(stream, password,
                () => MainThread.InvokeOnMainThreadAsync(async () =>
                {
                    token.ThrowIfCancellationRequested();
                    var popup = new ConfirmationPopup("Älteres Gesamtbackup",
                        "Bei dieser Version könnten einzelne Tresore unbemerkt entfernt worden sein. Importiere sie nur, wenn du der Herkunft und Vollständigkeit vertraust.",
                        "Trotzdem prüfen", "Abbrechen");
                    return await Navigation.ModalStack.Last().ShowPopupAsync(popup) is true;
                }), token), token);
            if (incoming == null) return;

            var configured = await vaults.ConfiguredAsync(token);
            bool Has(VaultKind kind) => incoming.Vaults.Any(v => v.Kind == kind);
            await vaults.PrepareAsync(new LocalBackupContents(configured.PasswordVault || Has(VaultKind.Password),
                configured.DataVault || Has(VaultKind.Data), configured.Authenticator || Has(VaultKind.Authenticator)), progress, token);
            var local = await _workspace.ReadAsync(token);
            var operation = Guid.NewGuid();
            var time = DateTimeOffset.UtcNow;
            Dictionary<string, MergeChoice> choices = [];
            while (true)
            {
                progress.ShowBusy("Vergleiche die Sicherung mit diesem Gerät …");
                var result = await Task.Run(() => DeviceBackup.Compare(local, incoming, operation, time, SyncIdentity.LocalId, choices), token);
                var selection = await DeviceReviewPage.ReviewAsync(Navigation, result.Preview, "Dieses Gerät", "Backup", token);
                if (selection == null) return;
                choices = selection;
                if (!result.Preview.Complete || result.Preview.Conflicts.Any(c =>
                    !selection.TryGetValue(c.Key, out var choice) || choice != c.Decision)) continue;
                progress.ShowBusy("Übernehme bestätigte Änderungen …", canCancel: false);
                await _workspace.ApplyAsync(local, result, token, vaults.CreateMissingAsync);
                success = true;
                return;
            }
        });
        if (success && _appLock.IsUnlocked && Shell.Current?.CurrentPage == this)
            await this.ShowPopupAsync(new SuccessPopup("Import abgeschlossen", "Die bestätigten Änderungen wurden übernommen."));
    }

    private sealed class ProgressPage(Action cancel) : ContentPage
    {
        protected override bool OnBackButtonPressed() { cancel(); return true; }
    }

    private async Task WithVaultsAsync(string title, Func<LocalTransferProgressView, LocalTransferVaults, CancellationToken, Task> action)
    {
        if (IsVaultActionBusy || !_appLock.IsUnlocked) return;
        _vaultActionBusy = true;
        using var lifetime = new CancellationTokenSource();
        _appLock.Locked += lifetime.Cancel;
        var progress = new LocalTransferProgressView(lifetime.Cancel, title);
        var page = new ProgressPage(lifetime.Cancel) { Content = progress, BackgroundColor = Color.FromArgb("#12171B") };
        string? failure = null;
        try
        {
            using var vaults = GetTransferVaults();
            progress.ShowBusy("Bereite den Zugriff vor …");
            await Navigation.PushModalAsync(page);
            await action(progress, vaults, lifetime.Token);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { failure = ex.Message; }
        finally
        {
            _appLock.Locked -= lifetime.Cancel;
            _vaultActionBusy = false;
            if (Navigation.ModalStack.LastOrDefault() == page) await Navigation.PopModalAsync();
        }
        if (failure != null && _appLock.IsUnlocked) await this.ShowPopupAsync(new MessagePopup(title, failure));
    }

    private async void OnStartSyncClicked(object? sender, EventArgs e) => await OpenSyncAsync(true);
    private async void OnJoinSyncClicked(object? sender, EventArgs e) => await OpenSyncAsync(false);

    private async Task OpenSyncAsync(bool host)
    {
        if (IsVaultActionBusy || !_appLock.IsUnlocked) return;
        _vaultActionBusy = true;
        var vaults = GetTransferVaults();
        try { await Navigation.PushModalAsync(new DeviceSyncPage(host, _workspace, _localTransferActivity, vaults)); }
        catch (Exception ex)
        {
            vaults.Dispose();
            if (_appLock.IsUnlocked) await this.ShowPopupAsync(new MessagePopup("Geräteabgleich", ex.Message));
        }
        finally { _vaultActionBusy = false; }
    }

    private async void OnHistoryClicked(object? sender, EventArgs e)
    {
        if (!IsVaultActionBusy && _appLock.IsUnlocked)
            await Navigation.PushModalAsync(new SyncHistoryPage(_workspace, GetTransferVaults, _appLock));
    }

    private LocalTransferVaults GetTransferVaults() =>
        new(_passwordVault, _dataVault, _authenticator, _attemptGate, _biometrics);

    private async Task ExecuteSettingsActionAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            await DisplayAlert("Fehler", ex.Message, "OK");
        }
    }

    private async Task<string?> DisplayPasswordPromptAsync(string title, string message, string accept, string cancel,
        bool showStrengthMeter = false)
    {
        var navigation = Navigation ?? Microsoft.Maui.Controls.Application.Current?.MainPage?.Navigation;
        if (navigation is null)
        {
            throw new InvalidOperationException("Keine Navigationsinstanz verfügbar, um den Passwortdialog zu öffnen.");
        }

        var promptPage = new PasswordPromptPage(title, message, accept, cancel, showStrengthMeter);

        try
        {
            await navigation.PushModalAsync(promptPage);
            return await promptPage.WaitForResultAsync();
        }
        finally
        {
            if (navigation.ModalStack.LastOrDefault() == promptPage)
                await navigation.PopModalAsync();
        }
    }

    private async Task ShowLoadingPageAsync(string message)
    {
        if (_loadingPage != null)
        {
            return;
        }

        var navigation = Navigation ?? Microsoft.Maui.Controls.Application.Current?.MainPage?.Navigation;
        if (navigation is null)
        {
            return;
        }

        _loadingPage = new LoadingPage(message);
        await navigation.PushModalAsync(_loadingPage);
    }

    private async Task HideLoadingPageAsync()
    {
        if (_loadingPage == null)
        {
            return;
        }

         var navigation = Navigation ?? Microsoft.Maui.Controls.Application.Current?.MainPage?.Navigation;
        if (navigation != null && navigation.ModalStack.LastOrDefault() == _loadingPage)
        {
            await navigation.PopModalAsync();
        }

        _loadingPage = null;
    }

    private async void OnResetPasswordVaultClicked(object? sender, EventArgs e)
    {
        var popup = new ConfirmationPopup(
            "Passwort-Tresor zurücksetzen",
            "Möchtest du den Passwort-Tresor wirklich zurücksetzen? Alle gespeicherten Passwörter und das Master-Passwort werden unwiderruflich gelöscht. Diese Aktion kann nicht rückgängig gemacht werden.",
            "Zurücksetzen",
            "Abbrechen",
            confirmIsDestructive: true);

        var result = await this.ShowPopupAsync(popup);
        if (result is not bool confirm || !confirm)
        {
            return;
        }

        if (!await ConfirmResetIdentityAsync()) return;

        await ExecuteSettingsActionAsync(async () =>
        {
            await _workspace.ResetCheckpointAsync(VaultKind.Password);
            await _viewModel.ResetPasswordVaultAsync();
            var successPopup = new SuccessPopup("Erfolg", "Der Passwort-Tresor wurde erfolgreich zurückgesetzt.", "OK");
            await this.ShowPopupAsync(successPopup);
        });
    }

    private async void OnResetDataVaultClicked(object? sender, EventArgs e)
    {
        var popup = new ConfirmationPopup(
            "Datentresor zurücksetzen",
            "Möchtest du den Datentresor wirklich zurücksetzen? Alle gespeicherten Daten und das Master-Passwort werden unwiderruflich gelöscht. Diese Aktion kann nicht rückgängig gemacht werden.",
            "Zurücksetzen",
            "Abbrechen",
            confirmIsDestructive: true);

        var result = await this.ShowPopupAsync(popup);
        if (result is not bool confirm || !confirm)
        {
            return;
        }

        if (!await ConfirmResetIdentityAsync()) return;

        await ExecuteSettingsActionAsync(async () =>
        {
            await _workspace.ResetCheckpointAsync(VaultKind.Data);
            await _viewModel.ResetDataVaultAsync();
            var successPopup = new SuccessPopup("Erfolg", "Der Datentresor wurde erfolgreich zurückgesetzt.", "OK");
            await this.ShowPopupAsync(successPopup);
        });
    }

    private async void OnResetAuthenticatorClicked(object? sender, EventArgs e)
    {
        var popup = new ConfirmationPopup(
            "2FA-Tresor zurücksetzen",
            "Möchtest du den 2FA-Tresor wirklich zurücksetzen? Alle gespeicherten 2FA-Codes und das Authenticator-Passwort werden unwiderruflich gelöscht. Diese Aktion kann nicht rückgängig gemacht werden.",
            "Zurücksetzen",
            "Abbrechen",
            confirmIsDestructive: true);

        var result = await this.ShowPopupAsync(popup);
        if (result is not bool confirm || !confirm)
        {
            return;
        }

        if (!await ConfirmResetIdentityAsync()) return;

        await ExecuteSettingsActionAsync(async () =>
        {
            await _workspace.ResetCheckpointAsync(VaultKind.Authenticator);
            await _viewModel.ResetAuthenticatorAsync();
            var successPopup = new SuccessPopup("Erfolg", "Der 2FA-Tresor wurde erfolgreich zurückgesetzt.", "OK");
            await this.ShowPopupAsync(successPopup);
        });
    }

    private async Task<bool> ConfirmResetIdentityAsync()
    {
        var password = await DisplayPasswordPromptAsync(
            "App-Passwort bestätigen",
            "Gib dein App-Passwort ein, um den Tresor endgültig zurückzusetzen.",
            "Bestätigen",
            "Abbrechen");
        if (string.IsNullOrEmpty(password)) return false;
        if (await _viewModel.VerifyAppPasswordAsync(password)) return true;
        await DisplayAlert("Fehler", "Das App-Passwort ist falsch.", "OK");
        return false;
    }
}
