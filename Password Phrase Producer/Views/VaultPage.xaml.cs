using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using CommunityToolkit.Maui.Views;
using CommunityToolkit.Maui.Storage;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.ApplicationModel.DataTransfer;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Storage;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Vault;
using Password_Phrase_Producer.ViewModels;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Views.Dialogs;
using Password_Phrase_Producer.Views.Controls;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Views.Security;

namespace Password_Phrase_Producer.Views;

public partial class VaultPage : ContentPage
{
    private readonly VaultPageViewModel _viewModel;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly IRecoveryQuestionsService _recoveryQuestions;
    private Microsoft.Maui.Dispatching.IDispatcherTimer? _lockoutTimer;
    private bool _refreshingLockout;
    private long _appearance;
    private int _modalDepth;
    private PendingVaultEntryRequest? _pendingVaultRequest;
    private bool _isSubscribedToUnlockChanges;
    private bool _processingPendingRequest;

    public VaultPage(VaultPageViewModel viewModel, IUnlockAttemptGate attemptGate,
        IRecoveryQuestionsService recoveryQuestions)
    {
        InitializeComponent();
        BindingContext = _viewModel = viewModel;
        _attemptGate = attemptGate;
        _recoveryQuestions = recoveryQuestions;
    }

    private void OnVaultPasswordCompleted(object? sender, EventArgs e)
    {
        if (_viewModel.IsNewVault && string.IsNullOrEmpty(ConfirmPasswordEntry.Text))
        {
            ConfirmPasswordEntry.Focus();
            return;
        }

        SubmitPasswordFromKeyboard();
    }

    private void OnConfirmPasswordCompleted(object? sender, EventArgs e)
        => SubmitPasswordFromKeyboard();

    private void SubmitPasswordFromKeyboard()
    {
        if (!UnlockButton.IsEnabled) return;

        _viewModel.Password = VaultPasswordEntry.Text ?? string.Empty;
        _viewModel.ConfirmPassword = ConfirmPasswordEntry.Text ?? string.Empty;
        if (_viewModel.UnlockCommand.CanExecute(null))
            _viewModel.UnlockCommand.Execute(null);
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();

        if (_modalDepth > 0)
        {
            return;
        }

        var appearance = ++_appearance;
        _lockoutTimer?.Stop();
        _viewModel.Activate();
        await _viewModel.InitializeAsync();
        if (appearance != _appearance) return;
        await RefreshLockoutAsync();
        if (appearance != _appearance) return;
        _lockoutTimer = Dispatcher.CreateTimer();
        _lockoutTimer.Interval = TimeSpan.FromSeconds(1);
        _lockoutTimer.Tick += async (_, _) =>
        {
            await RefreshLockoutAsync();
            _viewModel.RefreshPasswordAgeIndicators();
        };
        _lockoutTimer.Start();

        await HandlePendingVaultRequestAsync();
    }

    private async void OnTrashClicked(object? sender, EventArgs e)
    {
        if (!_viewModel.HasActiveSession) return;
        await TrashDialog.OpenAsync(VaultKind.Password, () => _viewModel.ReloadAsync());
    }

    protected override void OnDisappearing()
    {
        TrashDialog.Cancel();
        TotpDialog.Cancel();
        base.OnDisappearing();

        if (_modalDepth > 0)
        {
            return;
        }

        _appearance++;
        _lockoutTimer?.Stop();
        _lockoutTimer = null;
        _viewModel.Deactivate();
        DetachUnlockSubscription();
        if (_pendingVaultRequest is { } pendingRequest)
        {
            VaultNavigationCoordinator.ClearPendingRequest(pendingRequest.Id);
            _pendingVaultRequest = null;
        }
    }

    private async void OnRecoveryClicked(object? sender, EventArgs e)
    {
        try
        {
            var page = new RecoveryChallengePage(_recoveryQuestions, _attemptGate, ProtectedAccess.PasswordVault);
            await Navigation.PushModalAsync(page);
            await page.WaitForCloseAsync();
            await RefreshLockoutAsync();
        }
        catch (Exception)
        {
            AttemptStatusLabel.Text = "Der Notzugang konnte nicht geöffnet werden.";
        }
    }

    private async Task RefreshLockoutAsync()
    {
        if (_refreshingLockout) return;
        var appearance = _appearance;
        _refreshingLockout = true;
        try
        {
            if (_viewModel.IsNewVault || _viewModel.IsUnlocked)
            {
                AttemptStatusLabel.IsVisible = false;
                RecoveryButton.IsVisible = false;
                UnlockButton.IsEnabled = true;
                VaultPasswordEntry.IsEnabled = true;
                return;
            }
            var status = await _attemptGate.GetStatusAsync(ProtectedAccess.PasswordVault);
            var canRecover = status.CanUseRecovery && await _recoveryQuestions.IsConfiguredAsync();
            if (appearance != _appearance || _viewModel.IsUnlocked || _viewModel.IsNewVault) return;
            AttemptStatusLabel.IsVisible = true;
            AttemptStatusLabel.Text = status.IsLocked
                ? $"Gesperrt für {FormatLockout(status.LockedUntil!.Value)}"
                : $"Noch {status.PasswordAttemptsRemaining} Passwort{(status.PasswordAttemptsRemaining == 1 ? "versuch" : "versuche")}";
            UnlockButton.IsEnabled = VaultPasswordEntry.IsEnabled = !status.IsLocked;
            BiometricUnlockButton.IsEnabled = status.CanUseBiometrics;
            RecoveryButton.IsVisible = canRecover;
        }
        catch (Exception)
        {
            if (appearance != _appearance || _viewModel.IsUnlocked || _viewModel.IsNewVault) return;
            UnlockButton.IsEnabled = VaultPasswordEntry.IsEnabled = BiometricUnlockButton.IsEnabled = false;
            AttemptStatusLabel.IsVisible = true;
            AttemptStatusLabel.Text = "Der Sperrstatus konnte nicht geprüft werden.";
            RecoveryButton.IsVisible = false;
        }
        finally { _refreshingLockout = false; }
    }

    private static string FormatLockout(DateTimeOffset until)
    {
        var remaining = until - DateTimeOffset.UtcNow;
        if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
        return $"{(int)remaining.TotalHours:00}:{remaining.Minutes:00}:{remaining.Seconds:00}";
    }

    private async void OnAddEntryClicked(object? sender, EventArgs e)
    {
        if (!_viewModel.IsUnlocked)
        {
            await DisplayAlert("Passwort Tresor gesperrt", "Bitte entsperre den Passwort Tresor, bevor du neue Einträge hinzufügst.", "OK");
            return;
        }

        var entry = new PasswordVaultEntry();
        await ShowEditorAsync(entry, "Neuer Passwort-Tresor-Eintrag", isNew: true);
    }

    private async Task HandlePendingVaultRequestAsync()
    {
        var request = VaultNavigationCoordinator.GetPendingRequest();
        if (request is null)
        {
            _pendingVaultRequest = null;
            DetachUnlockSubscription();
            return;
        }

        if (_viewModel.IsUnlocked)
        {
            await ProcessPendingVaultRequestAsync(request);
        }
        else
        {
            _pendingVaultRequest = request;
            AttachUnlockSubscription();
        }
    }

    private async Task ProcessPendingVaultRequestAsync(PendingVaultEntryRequest request)
    {
        if (!_viewModel.HasActiveSession || _processingPendingRequest)
        {
            return;
        }

        _pendingVaultRequest = null;
        DetachUnlockSubscription();
        _processingPendingRequest = true;
        var appearance = _appearance;
        try
        {
            var choice = await ShowModalAsync(() => DisplayActionSheet(
                "Passwort verwenden", "Abbrechen", null, "Neuer Eintrag", "Bestehender Eintrag"));
            if (appearance != _appearance || !_viewModel.HasActiveSession || string.IsNullOrEmpty(request.Password)) return;
            if (choice == "Neuer Eintrag")
                await ShowEditorAsync(new PasswordVaultEntry(), "Neuer Passwort-Tresor-Eintrag", isNew: true, generatedPassword: request.Password);
            else if (choice == "Bestehender Eintrag")
            {
                var entries = await _viewModel.GetEntriesForSelectionAsync();
                if (appearance != _appearance || !_viewModel.HasActiveSession) return;
                var entry = await ShowModalAsync(() => VaultEntryPickerPage.ShowAsync(Navigation, entries, _viewModel.VaultService));
                if (entry is not null && appearance == _appearance && _viewModel.HasActiveSession && !string.IsNullOrEmpty(request.Password))
                    await ShowEditorAsync(entry, "Passwortwechsel vormerken", generatedPassword: request.Password);
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Passwort konnte nicht übernommen werden: {ex.GetType().Name}");
            await ShowEntryErrorAsync(appearance, "Passwort übernehmen",
                "Das Passwort konnte nicht übernommen werden. Bitte öffne den Eintrag erneut.");
        }
        finally
        {
            VaultNavigationCoordinator.ClearPendingRequest(request.Id);
            _processingPendingRequest = false;
        }
    }

    private void AttachUnlockSubscription()
    {
        if (_isSubscribedToUnlockChanges)
        {
            return;
        }

        _viewModel.PropertyChanged += OnViewModelPropertyChanged;
        _isSubscribedToUnlockChanges = true;
    }

    private void DetachUnlockSubscription()
    {
        if (!_isSubscribedToUnlockChanges)
        {
            return;
        }

        _viewModel.PropertyChanged -= OnViewModelPropertyChanged;
        _isSubscribedToUnlockChanges = false;
    }

    private async void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!string.Equals(e.PropertyName, nameof(VaultPageViewModel.IsUnlocked), StringComparison.Ordinal))
        {
            return;
        }

        if (!_viewModel.IsUnlocked)
        {
            return;
        }

        var request = _pendingVaultRequest ?? VaultNavigationCoordinator.GetPendingRequest();
        if (request is null)
        {
            DetachUnlockSubscription();
            return;
        }

        await ProcessPendingVaultRequestAsync(request);
    }

    private async void OnShowDetailTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not PasswordVaultEntry entry)
        {
            return;
        }

        if (!_viewModel.HasActiveSession || _modalDepth > 0) return;
        var appearance = _appearance;
        bool editRequested;
        try
        {
            editRequested = await ShowModalAsync(() => VaultEntryDetailPage.ShowAsync(Navigation, entry, async (snapshot, action) =>
            {
                var updated = await _viewModel.VaultService.ApplyPasswordChangeAsync(snapshot.Id, snapshot.ModifiedAt, action);
                entry = updated;
                return updated;
            }, async (snapshot, index, used, token) =>
            {
                var updated = await _viewModel.VaultService.SetBackupCodeUsedAsync(snapshot, index, used, token);
                token.ThrowIfCancellationRequested();
                entry = updated;
                return updated;
            }));
        }
        catch (VaultEntryConflictException)
        {
            await ShowEntryErrorAsync(appearance, "Eintrag geändert",
                "Der Eintrag wurde inzwischen geändert oder gelöscht. Bitte öffne ihn erneut.");
            return;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Detailansicht konnte nicht geöffnet werden: {ex.GetType().Name}");
            await ShowEntryErrorAsync(appearance, "Eintrag nicht verfügbar",
                "Die Detailansicht konnte nicht geöffnet werden.");
            return;
        }
        if (editRequested && appearance == _appearance && _viewModel.HasActiveSession)
            await ShowEditorAsync(entry.Clone(), "Eintrag bearbeiten");
    }

    private void OnReleaseTotp(object? sender, EventArgs e)
    {
        if (!_viewModel.HasActiveSession || _modalDepth > 0) return;
        if (sender is LinkedTotpRow row) TotpDialog.Release(row);
    }

    private async void OnEditEntryTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not PasswordVaultEntry entry)
        {
            return;
        }

        var editable = entry.Clone();
        await ShowEditorAsync(editable, "Eintrag bearbeiten");
    }

    private async void OnDeleteEntryTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not PasswordVaultEntry entry)
        {
            return;
        }

        if (!_viewModel.HasActiveSession || _modalDepth > 0) return;
        var appearance = _appearance;
        try
        {
            var popup = new ConfirmationPopup("Eintrag löschen",
                $"„{entry.Label}“ in den Papierkorb verschieben? Du kannst den Eintrag sieben Tage lang wiederherstellen." +
                (string.IsNullOrEmpty(entry.PendingPassword) ? "" : " Das vorgemerkte Passwort wird sofort endgültig verworfen."),
                "Verschieben", "Abbrechen", true);
            if (await ShowModalAsync(() => this.ShowPopupAsync(popup)) is not true ||
                appearance != _appearance || !_viewModel.HasActiveSession)
                return;
            await _viewModel.DeleteEntryAsync(entry);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Löschen fehlgeschlagen: {ex.GetType().Name}");
            await ShowEntryErrorAsync(appearance, "Löschen fehlgeschlagen",
                "Prüfe den aktuellen Eintrag und versuche es erneut.");
        }
    }

    private async void OnOpenUrl(object? sender, TappedEventArgs e)
    {
        var url = e.Parameter as string;
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        url = url.Trim();
        if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            url = $"https://{url}";
        }

        try
        {
            await Launcher.OpenAsync(url);
        }
        catch (Exception)
        {
            if (_viewModel.HasActiveSession)
                await DisplayAlert("Fehler", "Die URL konnte nicht geöffnet werden.", "OK");
        }
    }

    private async void OnBackRequested(object? sender, EventArgs e)
    {
        if (Shell.Current is not null)
        {
            await Shell.Current.GoToAsync("//home");
        }
    }

    private async Task ShowEditorAsync(PasswordVaultEntry entry, string title, bool isNew = false, string? generatedPassword = null)
    {
        var expectedRevision = isNew ? (DateTimeOffset?)null : entry.ModifiedAt;
        if (!_viewModel.HasActiveSession || _modalDepth > 0) return;
        var appearance = _appearance;
        VaultEntryEditorResult? result;
        try
        {
            result = await ShowModalAsync(() => VaultEntryEditorPage.ShowAsync(Navigation, entry, title, _viewModel.AvailableCategories,
                isNew ? VaultEntryEditorKind.NewPassword : VaultEntryEditorKind.ExistingPassword, generatedPassword));
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Editor konnte nicht geöffnet werden: {ex.GetType().Name}");
            await ShowEntryErrorAsync(appearance, "Editor nicht verfügbar",
                "Der Eintrag konnte nicht zum Bearbeiten geöffnet werden.");
            return;
        }

        if (result is null || appearance != _appearance || !_viewModel.HasActiveSession) return;
        try
        {
            await _viewModel.SaveEntryAsync(result.Entry, expectedRevision, confirmPasswordChange: result.ConfirmPasswordChange);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Speichern fehlgeschlagen: {ex.GetType().Name}");
            await ShowEntryErrorAsync(appearance, "Speichern fehlgeschlagen", ex is VaultEntryConflictException
                ? "Der Eintrag wurde inzwischen geändert oder gelöscht. Bitte öffne ihn erneut."
                : "Der Eintrag konnte nicht gespeichert werden. Prüfe, ob der Tresor noch entsperrt ist.");
        }
    }

    private async void OnCopyPasswordTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not PasswordVaultEntry entry)
        {
            return;
        }

        if (string.IsNullOrEmpty(entry.Password))
        {
            return;
        }

        if (!_viewModel.IsUnlocked || !await SensitiveClipboard.TryCopyAsync(entry.Password)) return;

        // Visual feedback - find the Border element
        Border? border = null;
        if (sender is TapGestureRecognizer tapRecognizer && tapRecognizer.Parent is Border b)
        {
            border = b;
        }
        else if (sender is Border borderDirect)
        {
            border = borderDirect;
        }

        if (border is not null)
        {
            await AnimateCopyButton(border);
        }
        await ToastService.ShowCopiedAsync("Passwort");
    }

    private async void OnCopyUsernameTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not PasswordVaultEntry entry)
        {
            return;
        }

        if (string.IsNullOrEmpty(entry.Username))
        {
            return;
        }

        if (!_viewModel.IsUnlocked || !await SensitiveClipboard.TryCopyAsync(entry.Username)) return;

        // Visual feedback - find the Border element
        Border? border = null;
        if (sender is TapGestureRecognizer tapRecognizer && tapRecognizer.Parent is Border b)
        {
            border = b;
        }
        else if (sender is Border borderDirect)
        {
            border = borderDirect;
        }

        if (border is not null)
        {
            await AnimateCopyButton(border);
        }
        await ToastService.ShowCopiedAsync("Benutzername");
    }

    private static async Task AnimateCopyButton(Border border)
    {
        var originalColor = border.BackgroundColor ?? Microsoft.Maui.Graphics.Color.FromArgb("#313B44");
        var highlightColor = Microsoft.Maui.Graphics.Color.FromArgb("#536D81");

        // Cancel any existing animations
        border.AbortAnimation("CopyButtonAnimation1");
        border.AbortAnimation("CopyButtonAnimation2");

        // Animate to highlight color
        var animation1 = new Animation(
            value => border.BackgroundColor = LerpColor(originalColor, highlightColor, value),
            0, 1, Easing.CubicOut);
        animation1.Commit(border, "CopyButtonAnimation1", 16, 150, Easing.CubicOut, (v, c) =>
        {
            // Ensure we're at highlight color when animation completes
            border.BackgroundColor = highlightColor;
        });

        await Task.Delay(150);

        // Animate back to original color
        var animation2 = new Animation(
            value => border.BackgroundColor = LerpColor(highlightColor, originalColor, value),
            0, 1, Easing.CubicIn);
        animation2.Commit(border, "CopyButtonAnimation2", 16, 200, Easing.CubicIn, (v, c) =>
        {
            // Ensure we're back to original color when animation completes
            border.BackgroundColor = originalColor;
        });

        await Task.Delay(200);
        
        // Final safety check - ensure original color is set
        border.BackgroundColor = originalColor;
    }

    private static Microsoft.Maui.Graphics.Color LerpColor(
        Microsoft.Maui.Graphics.Color from,
        Microsoft.Maui.Graphics.Color to,
        double t)
    {
        var r = (int)(from.Red + (to.Red - from.Red) * t);
        var g = (int)(from.Green + (to.Green - from.Green) * t);
        var b = (int)(from.Blue + (to.Blue - from.Blue) * t);
        var a = (int)(from.Alpha + (to.Alpha - from.Alpha) * t);
        return Microsoft.Maui.Graphics.Color.FromRgba(r, g, b, a);
    }

    private void OnTogglePasswordVisibilityTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not PasswordVaultEntry entry)
        {
            return;
        }

        entry.IsPasswordVisible = !entry.IsPasswordVisible;
    }

    private void OnOpenMenuTapped(object? sender, TappedEventArgs e)
    {
        if (Shell.Current is not null)
        {
            Shell.Current.FlyoutIsPresented = true;
        }
    }

    private async void OnSettingsTapped(object? sender, TappedEventArgs e)
        => await NavigateToSettingsAsync();

    private async void OnSettingsButtonClicked(object? sender, EventArgs e)
        => await NavigateToSettingsAsync();

    private static async Task NavigateToSettingsAsync()
    {
        if (Shell.Current is null)
        {
            return;
        }

        await Shell.Current.GoToAsync("//home/settings");
    }

    private async void OnCategoryFilterTapped(object? sender, TappedEventArgs e)
    {
        if (_viewModel.CategoryFilterOptions.Count == 0)
        {
            return;
        }

        var options = new List<ActionSheetPopupOption>();
        foreach (var category in _viewModel.CategoryFilterOptions)
        {
            var isSelected = string.Equals(category, _viewModel.SelectedCategory, StringComparison.CurrentCultureIgnoreCase);
            options.Add(new ActionSheetPopupOption(category, category, IsSelected: isSelected));
        }

        var popup = new ActionSheetPopup("Kategorie wählen", options, cancelText: "Abbrechen");
        var selection = await this.ShowPopupAsync(popup) as string;

        if (string.IsNullOrWhiteSpace(selection) || string.Equals(selection, _viewModel.SelectedCategory, StringComparison.CurrentCultureIgnoreCase))
        {
            return;
        }

        foreach (var category in _viewModel.CategoryFilterOptions)
        {
            if (string.Equals(category, selection, StringComparison.CurrentCultureIgnoreCase))
            {
                _viewModel.SelectedCategory = category;
                break;
            }
        }
    }


    private async void OnChangePasswordMenuItemClicked(object? sender, EventArgs e)
    {
        if (!_viewModel.IsUnlocked)
        {
            await DisplayAlert("Passwort Tresor gesperrt", "Bitte entsperre den Passwort Tresor, bevor du das Master-Passwort ändern kannst.", "OK");
            return;
        }

        await ExecuteVaultActionAsync(ChangeMasterPasswordAsync);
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

    private async Task ChangeMasterPasswordAsync()
    {
        var currentPassword = await DisplayPasswordPromptAsync(
            "Master-Passwort prüfen",
            "Bitte gib das bisherige Master-Passwort ein.",
            "Weiter",
            "Abbrechen");
        if (currentPassword is null) return;
        if (string.IsNullOrWhiteSpace(currentPassword))
        {
            await DisplayAlert("Fehler", "Das bisherige Master-Passwort ist erforderlich.", "OK");
            return;
        }

        var newPassword = await DisplayPasswordPromptAsync(
            "Master-Passwort ändern",
            "Bitte gib das neue Master-Passwort ein.",
            "Weiter",
            "Abbrechen", showStrengthMeter: true);

        if (newPassword is null)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(newPassword))
        {
            await DisplayAlert("Fehler", "Das Master-Passwort darf nicht leer sein.", "OK");
            return;
        }

        var confirmPassword = await DisplayPasswordPromptAsync(
            "Master-Passwort bestätigen",
            "Bitte gib das neue Master-Passwort erneut ein.",
            "Ändern",
            "Abbrechen");

        if (confirmPassword is null)
        {
            return;
        }

        if (!string.Equals(newPassword, confirmPassword, StringComparison.Ordinal))
        {
            await DisplayAlert("Fehler", "Die Passwörter stimmen nicht überein.", "OK");
            return;
        }

        bool enableBiometric = _viewModel.EnableBiometric;
        if (_viewModel.CanUseBiometric)
        {
            enableBiometric = await DisplayAlert(
                "Biometrische Anmeldung",
                "Soll die biometrische Anmeldung weiterhin verfügbar sein?",
                "Ja",
                "Nein");
        }

        try
        {
            var biometricReady = await _viewModel.ChangeMasterPasswordAsync(currentPassword, newPassword, enableBiometric);
            await DisplayAlert("Erfolg", biometricReady
                ? "Das Master-Passwort wurde aktualisiert."
                : "Das Master-Passwort wurde aktualisiert; Biometrie konnte nicht aktiviert werden.", "OK");
        }
        catch (Exception ex)
        {
            await DisplayAlert("Fehler", ex is UnauthorizedAccessException
                ? "Das bisherige Master-Passwort ist falsch oder der Tresor ist gesperrt."
                : "Die Änderung des Master-Passworts konnte nicht bestätigt werden.", "OK");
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

        BeginModalInteraction();
        try
        {
            await navigation.PushModalAsync(promptPage);
            var result = await promptPage.WaitForResultAsync();

            if (navigation.ModalStack.LastOrDefault() == promptPage)
            {
                await navigation.PopModalAsync();
            }

            return result;
        }
        finally
        {
            EndModalInteraction();
        }
    }

    // Only the visible dialog suspends locking on navigation. Saving may outlive this page.
    private async Task<T> ShowModalAsync<T>(Func<Task<T>> show)
    {
        BeginModalInteraction();
        try { return await show(); }
        finally { EndModalInteraction(); }
    }

    private async Task ShowEntryErrorAsync(long appearance, string title, string message)
    {
        if (appearance != _appearance || !_viewModel.HasActiveSession || _modalDepth > 0) return;
        try { await ShowModalAsync(() => this.ShowPopupAsync(new MessagePopup(title, message))); }
        catch (Exception ex) { Debug.WriteLine($"Dialog konnte nicht geöffnet werden: {ex.GetType().Name}"); }
    }

    private void BeginModalInteraction()
        => _modalDepth++;

    private void EndModalInteraction()
    {
        if (_modalDepth > 0)
        {
            _modalDepth--;
        }
    }

    private async Task ExecuteVaultActionAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception)
        {
            await DisplayAlert("Fehler", "Die Aktion konnte nicht abgeschlossen werden.", "OK");
        }
    }

    protected override bool OnBackButtonPressed()
    {
        if (TrashDialog.GoBack()) return true;
        if (TotpDialog.Cancel()) return true;
        Dispatcher.Dispatch(async () =>
        {
            if (Shell.Current is not null)
            {
                await Shell.Current.GoToAsync("//home");
            }
        });
        return true;
    }
}
