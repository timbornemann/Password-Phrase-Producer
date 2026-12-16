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
using System.Security.Cryptography;
using Password_Phrase_Producer.PasswordGenerationTechniques.DicewareTechnique;
using Password_Phrase_Producer.Views.Security;

namespace Password_Phrase_Producer.Views;

public partial class SettingsPage : ContentPage
{
    private readonly VaultSettingsViewModel _viewModel;
    private readonly IRecoveryQuestionsService _recoveryQuestions;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly IBiometricAuthenticationService _biometrics;
    private readonly LocalTransferActivity _localTransferActivity;
    private readonly IAppLockService _appLock;
    private readonly PasswordVaultService _passwordVault;
    private readonly DataVaultService _dataVault;
    private readonly TotpEncryptionService _authenticator;
    private LoadingPage? _loadingPage;
    private bool _vaultActionBusy;
    private bool IsVaultActionBusy => _vaultActionBusy || _viewModel.IsSyncBusy ||
        _viewModel.IsPasswordChangeBusy || _viewModel.IsDataVaultPasswordChangeBusy ||
        _viewModel.IsAuthenticatorPasswordChangeBusy || _viewModel.IsAuthenticatorBiometricBusy ||
        _viewModel.IsAppPasswordChangeBusy;

    public SettingsPage(VaultSettingsViewModel viewModel, UpdateSettingsViewModel updates,
        IRecoveryQuestionsService recoveryQuestions, IUnlockAttemptGate attemptGate,
        LocalTransferActivity localTransferActivity, IAppLockService appLock, IBiometricAuthenticationService biometrics,
        PasswordVaultService passwordVault, DataVaultService dataVault, TotpEncryptionService authenticator)
    {
        InitializeComponent();
        BindingContext = _viewModel = viewModel;
        UpdatePanel.BindingContext = updates;
        _recoveryQuestions = recoveryQuestions;
        _attemptGate = attemptGate;
        _biometrics = biometrics;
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

    internal void ApplySyncSelection(string? path, bool created)
    {
        if (!_appLock.IsUnlocked) return;
        ShowSettingsCategory("data");
        _viewModel.ApplySyncSelection(path, created);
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
        // A manual sync runs only once, after all required prompts have succeeded.
        if (!_passwordVault.IsUnlocked && await _passwordVault.HasMasterPasswordAsync(token) &&
            !await PromptForVaultAsync(ProtectedAccess.PasswordVault, "Passwort-Tresor",
                _viewModel.UnlockVaultWithoutSyncAsync, token)) return false;
        if (!_dataVault.IsUnlocked && await _dataVault.HasMasterPasswordAsync(token) &&
            !await PromptForVaultAsync(ProtectedAccess.DataVault, "Datentresor",
                _viewModel.UnlockDataVaultWithoutSyncAsync, token)) return false;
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

    private async Task<bool?> AskMergeOrReplaceAsync()
    {
        var result = await DisplayActionSheet(
            "Import-Modus wählen",
            "Abbrechen",
            null,
            "Zusammenführen (Merge)",
            "Ersetzen");

        return result switch
        {
            "Zusammenführen (Merge)" => true,
            "Ersetzen" => false,
            _ => null
        };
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
        await RunVaultActionAsync(async token =>
        {
            encrypted = await ExportFullBackupAsync(token);
        }, "Exportiere Daten …");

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
        await RunVaultActionAsync(async token =>
        {
            success = await ImportFullBackupAsync(file, token);
        }, "Importiere Daten …");

        if (success && _appLock.IsUnlocked && Shell.Current?.CurrentPage == this)
            await this.ShowPopupAsync(new SuccessPopup("Erfolg", "Das Gesamtbackup wurde erfolgreich importiert."));
    }

    private async Task ExportBackupAsync()
    {
        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib ein Passwort zum Verschlüsseln der Export-Datei ein:",
            "Export",
            "Abbrechen", showStrengthMeter: true);

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        var backupBytes = await _viewModel.ExportWithFilePasswordAsync(filePassword);
        await using var stream = new MemoryStream(backupBytes);
        var result = await FileSaver.Default.SaveAsync("vault-export.json.enc", stream, CancellationToken.None);
        if (!result.IsSuccessful && result.Exception is not null)
        {
            throw new InvalidOperationException(result.Exception.Message, result.Exception);
        }
    }

    private async Task ImportBackupAsync()
    {
        var file = await FilePicker.Default.PickAsync(new PickOptions
        {
            PickerTitle = "Export-Datei auswählen"
        });

        if (file is null)
        {
            return;
        }

        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib das Passwort der Export-Datei ein:",
            "Import",
            "Abbrechen");

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        await using var stream = await file.OpenReadAsync();
        await _viewModel.ImportWithFilePasswordAsync(stream, filePassword);
    }

    private async Task ExportDataVaultBackupAsync()
    {
        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib ein Passwort zum Verschlüsseln der Export-Datei ein:",
            "Export",
            "Abbrechen", showStrengthMeter: true);

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        var backupBytes = await _viewModel.ExportDataVaultWithFilePasswordAsync(filePassword);
        await using var stream = new MemoryStream(backupBytes);
        var result = await FileSaver.Default.SaveAsync("data-vault-export.json.enc", stream, CancellationToken.None);
        if (!result.IsSuccessful && result.Exception is not null)
        {
            throw new InvalidOperationException(result.Exception.Message, result.Exception);
        }
    }

    private async Task ImportDataVaultBackupAsync()
    {
        var file = await FilePicker.Default.PickAsync(new PickOptions
        {
            PickerTitle = "Export-Datei auswählen"
        });

        if (file is null)
        {
            return;
        }

        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib das Passwort der Export-Datei ein:",
            "Import",
            "Abbrechen");

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        await using var stream = await file.OpenReadAsync();
        await _viewModel.ImportDataVaultWithFilePasswordAsync(stream, filePassword);
    }

    private async Task ExportEncryptedAsync()
    {
        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib ein Passwort zum Verschlüsseln der Export-Datei ein:",
            "Export",
            "Abbrechen", showStrengthMeter: true);

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        var bytes = await _viewModel.ExportWithFilePasswordAsync(filePassword);
        await using var stream = new MemoryStream(bytes);
        var result = await FileSaver.Default.SaveAsync("vault-export.json.enc", stream, CancellationToken.None);
        if (!result.IsSuccessful && result.Exception is not null)
        {
            throw new InvalidOperationException(result.Exception.Message, result.Exception);
        }
    }

    private async Task ImportEncryptedAsync()
    {
        var file = await FilePicker.Default.PickAsync(new PickOptions
        {
            PickerTitle = "Export-Datei auswählen"
        });

        if (file is null)
        {
            return;
        }

        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib das Passwort der Export-Datei ein:",
            "Import",
            "Abbrechen");

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        await using var stream = await file.OpenReadAsync();
        await _viewModel.ImportWithFilePasswordAsync(stream, filePassword);
    }

    private async Task ExportDataVaultEncryptedAsync()
    {
        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib ein Passwort zum Verschlüsseln der Export-Datei ein:",
            "Export",
            "Abbrechen", showStrengthMeter: true);

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        var bytes = await _viewModel.ExportDataVaultWithFilePasswordAsync(filePassword);
        await using var stream = new MemoryStream(bytes);
        var result = await FileSaver.Default.SaveAsync("data-vault-export.json.enc", stream, CancellationToken.None);
        if (!result.IsSuccessful && result.Exception is not null)
        {
            throw new InvalidOperationException(result.Exception.Message, result.Exception);
        }
    }



    private async Task<byte[]?> ExportFullBackupAsync(CancellationToken token)
    {
        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib ein Passwort zum Verschlüsseln des Gesamtbackups ein:",
            "Export",
            "Abbrechen", showStrengthMeter: true);

        if (string.IsNullOrEmpty(filePassword))
        {
            return null;
        }

        return await Task.Run(() => _viewModel.CreateFullBackupAsync(filePassword, token), token);
    }

    private async Task<bool> ImportFullBackupAsync(FileResult file, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib das Passwort des Gesamtbackups ein:",
            "Import",
            "Abbrechen");

        if (string.IsNullOrEmpty(filePassword))
        {
            return false;
        }

        await using var stream = await file.OpenReadAsync();
        token.ThrowIfCancellationRequested();
        return await _viewModel.RestoreFullBackupAsync(stream, filePassword,
            () => MainThread.InvokeOnMainThreadAsync(() => DisplayAlert("Älteres Gesamtbackup",
                "Dieses Backup schützt die Liste seiner Tresore nicht gegen nachträgliches Entfernen. Importiere es nur, wenn du seiner Herkunft und Vollständigkeit vertraust.",
                "Trotzdem importieren", "Abbrechen")), token);
    }

    private async void OnLocalSendClicked(object? sender, EventArgs e) =>
        await RunLocalTransferAsync(sending: true);

    private async void OnLocalReceiveClicked(object? sender, EventArgs e) =>
        await RunLocalTransferAsync(sending: false);

    private async Task RunLocalTransferAsync(bool sending)
    {
        if (IsVaultActionBusy) return;
        _vaultActionBusy = true;
        var activity = _localTransferActivity.Begin();
        LocalTransferPage? page = null;
        try
        {
            if (!_appLock.IsUnlocked) return;
            page = sending ? new LocalSendPage(activity) : new LocalReceivePage(activity);
            await Navigation.PushModalAsync(page);
            page.Token.ThrowIfCancellationRequested();
            if (page is LocalSendPage sender)
                await SendLocalBackupAsync(sender);
            else
                await ReceiveLocalBackupAsync((LocalReceivePage)page);
        }
        catch (OperationCanceledException) when (activity.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (_appLock.IsUnlocked && !activity.IsCancellationRequested)
            {
                var message = ex is System.Net.Sockets.SocketException
                    ? "Lokaler Port konnte nicht geöffnet werden. Firewall prüfen."
                    : ex.Message;
                var popup = new MessagePopup("Transfer nicht abgeschlossen", message, "Schließen");
                if (page is null) await this.ShowPopupAsync(popup);
                else await page.ShowTransferPopupAsync(popup, activity.Token);
            }
        }
        finally
        {
            try
            {
                if (page is not null && Navigation.ModalStack.LastOrDefault() == page)
                    await Navigation.PopModalAsync();
            }
            finally
            {
                _localTransferActivity.End(activity);
                _vaultActionBusy = false;
            }
        }
    }

    private LocalTransferVaults GetTransferVaults() =>
        new(_passwordVault, _dataVault, _authenticator, _attemptGate, _biometrics);

    private async Task SendLocalBackupAsync(LocalSendPage page)
    {
        var token = page.Token;
        var addresses = await Task.Run(LocalTransferAddresses.Find, token);
        if (addresses.Count == 0)
            throw new InvalidOperationException("Keine private LAN-Adresse gefunden. Verbinde beide Geräte mit demselben Netzwerk.");
        token.ThrowIfCancellationRequested();
        var address = addresses[0];
        if (addresses.Count > 1)
        {
            var options = addresses.Select(ip => new ActionSheetPopupOption(ip.ToString(), ip.ToString()));
            var popup = new ActionSheetPopup("LAN-Adresse wählen", options, cancelText: "Abbrechen");
            if (await page.ShowTransferPopupAsync(popup, token) is not string selection) return;
            address = addresses.First(ip => ip.ToString() == selection);
        }

        byte[]? backup = null;
        try
        {
            var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
            using (var vaults = GetTransferVaults())
            {
                await vaults.PrepareAsync(null, page.Progress, token);
                page.Progress.ShowBusy("Verschlüssele Gesamtbackup …");
                backup = await Task.Run(() => _viewModel.CreateFullBackupAsync(phrase, token), token);
            }
            // The sender no longer needs unlocked stores while waiting for the other device.
            token.ThrowIfCancellationRequested();
            await page.SendAsync(address, phrase, backup);
            token.ThrowIfCancellationRequested();
            await page.ShowTransferPopupAsync(new SuccessPopup("Sicherung gesendet",
                "Schließe den Import auf dem empfangenden Gerät ab.", "Fertig"), token);
        }
        finally
        {
            if (backup is not null) CryptographicOperations.ZeroMemory(backup);
        }
    }

    private async Task ReceiveLocalBackupAsync(LocalReceivePage page)
    {
        var token = page.Token;
        var received = await page.WaitForResultAsync();
        try
        {
            token.ThrowIfCancellationRequested();
            page.Progress.ShowBusy("Prüfe empfangene Sicherung …");
            var contents = await Task.Run(() => LocalBackupVerifier.Verify(received.Bytes, received.Phrase), token);
            token.ThrowIfCancellationRequested();
            var overview = new ConfirmationPopup("Sicherung empfangen",
                $"{contents.Description}\n\nMit „Weiter“ bereitest du den Import vor. " +
                "Du bestätigst die Zusammenführung im letzten Schritt.", "Weiter", "Abbrechen");
            if (await page.ShowTransferPopupAsync(overview, token) is not true) return;

            using var vaults = GetTransferVaults();
            await vaults.PrepareAsync(contents, page.Progress, token);
            page.Progress.ShowBusy("Warte auf Bestätigung …");
            var merge = new ConfirmationPopup("Tresore zusammenführen?",
                $"{contents.Description}\n\nMit „Importieren“ führst du die empfangenen Einträge " +
                "mit deinen lokalen Daten zusammen.", "Importieren", "Abbrechen");
            if (await page.ShowTransferPopupAsync(merge, token) is not true) return;

            token.ThrowIfCancellationRequested();
            page.BeginImport();
            await Task.Run(async () =>
            {
                await vaults.CreateMissingAsync(token);
                token.ThrowIfCancellationRequested();
                using var stream = new MemoryStream(received.Bytes, writable: false);
                if (!await _viewModel.RestoreFullBackupAsync(stream, received.Phrase, cancellationToken: token))
                    throw new InvalidOperationException("Der Import wurde abgebrochen.");
            }, token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(received.Bytes);
        }
        token.ThrowIfCancellationRequested();
        await page.ShowTransferPopupAsync(new SuccessPopup("Import abgeschlossen",
            "Die Tresore wurden zusammengeführt.", "Fertig"), token);
    }

    private async Task ImportDataVaultEncryptedAsync()
    {
        var file = await FilePicker.Default.PickAsync(new PickOptions
        {
            PickerTitle = "Export-Datei auswählen"
        });

        if (file is null)
        {
            return;
        }

        var filePassword = await DisplayPasswordPromptAsync(
            "Export-Passwort",
            "Gib das Passwort der Export-Datei ein:",
            "Import",
            "Abbrechen");

        if (string.IsNullOrEmpty(filePassword))
        {
            return;
        }

        await using var stream = await file.OpenReadAsync();
        await _viewModel.ImportDataVaultWithFilePasswordAsync(stream, filePassword);
    }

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

    private async void OnSyncAccessModeToggled(object sender, ToggledEventArgs e)
    {
        await _viewModel.SetSyncAccessModeAsync(e.Value);
    }

    private async void OnManualSyncClicked(object sender, EventArgs e) =>
        await RunSyncAsync(loadOnly: false);

    private async void OnLoadSyncClicked(object sender, EventArgs e) =>
        await RunSyncAsync(loadOnly: true);

    private async Task RunSyncAsync(bool loadOnly)
    {
        if (!_viewModel.IsSyncConfigured)
        {
            await DisplayAlert("Info", "Bitte richte die Synchronisation zuerst ein.", "OK");
            return;
        }

        await RunVaultActionAsync(
            loadOnly ? _viewModel.LoadFromSyncAsync : _viewModel.SyncAllVaultsAsync,
            loadOnly ? "Lade Tresore …" : "Synchronisiere Tresore …",
            preserveOpenVaults: true);
    }

    private async void OnRemoveSyncClicked(object sender, EventArgs e)
    {
        var popup = new ConfirmationPopup(
            "Sync-Verbindung entfernen",
            "Möchtest du die Sync-Verbindung wirklich löschen? Danach werden keine Daten mehr geladen oder hochgeladen.",
            "Entfernen",
            "Abbrechen",
            confirmIsDestructive: true);

        var result = await this.ShowPopupAsync(popup);
        if (result is not bool confirm || !confirm)
        {
            return;
        }

        try
        {
            await _viewModel.RemoveSyncConfigurationAsync();
        }
        catch (Exception ex)
        {
            var fullError = ex.InnerException?.ToString() ?? ex.ToString();
            if (fullError.Length > 800) fullError = fullError.Substring(0, 800) + "...";
            await DisplayAlert("Fehler Details", fullError, "OK");
        }
    }
}
