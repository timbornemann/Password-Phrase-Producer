using System;
using System.Threading.Tasks;
using Microsoft.Maui.Controls;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.DeviceSync;

namespace Password_Phrase_Producer.Views.Security;

public partial class AppLoginPage : ContentPage
{
    private readonly IAppLockService _appLockService;
    private readonly SyncWorkspace _workspace;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly IRecoveryQuestionsService _recoveryQuestions;
    private Microsoft.Maui.Dispatching.IDispatcherTimer? _timer;
    private bool _isBusy;
    private bool _refreshing;
    private bool _isVisible;
    private bool _autoPromptAttempted;
    private bool IsCurrent => _isVisible && Application.Current?.MainPage == this;

    public AppLoginPage(IAppLockService appLockService, IUnlockAttemptGate attemptGate,
        IRecoveryQuestionsService recoveryQuestions, SyncWorkspace workspace)
    {
        InitializeComponent();
        _appLockService = appLockService;
        _workspace = workspace;
        _attemptGate = attemptGate;
        _recoveryQuestions = recoveryQuestions;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        _isVisible = true;
        try
        {
            var status = await RefreshStatusAsync();
            if (!IsCurrent) return;
            _timer?.Stop();
            _timer = Dispatcher.CreateTimer();
            _timer.Interval = TimeSpan.FromSeconds(1);
            _timer.Tick += async (_, _) => await RefreshStatusAsync();
            _timer.Start();
            await CheckBiometricAvailabilityAsync(status?.CanUseBiometrics == true);
            if (!IsCurrent) return;
            if (!RepairPanel.IsVisible && PasswordEntry.IsEnabled) PasswordEntry.Focus();
        }
        catch (Exception ex)
        {
            UnlockButton.IsEnabled = PasswordEntry.IsEnabled = BiometricButton.IsEnabled = false;
            ErrorLabel.Text = ex.Message;
            ErrorLabel.IsVisible = true;
        }
    }

    private async Task CheckBiometricAvailabilityAsync(bool autoPromptAllowed)
    {
        bool configured;
        try { configured = await _appLockService.IsBiometricConfiguredAsync(); }
        catch (Exception)
        {
            // A failed check for the optional prompt must not disable password entry.
            if (IsCurrent) ShowBiometricOutcome(BiometricAuthOutcome.Unavailable);
            return;
        }
        if (!IsCurrent) return;
        BiometricButton.IsVisible = configured && !RepairPanel.IsVisible;
        if (!configured || _autoPromptAttempted) return;
        _autoPromptAttempted = true;
        if (autoPromptAllowed && string.IsNullOrEmpty(PasswordEntry.Text))
            await UnlockWithBiometricsAsync();
    }

    private async void OnUnlockClicked(object sender, EventArgs e)
    {
        await UnlockWithPasswordAsync();
    }

    private async void OnPasswordCompleted(object sender, EventArgs e)
    {
        await UnlockWithPasswordAsync();
    }

    private async Task UnlockWithPasswordAsync()
    {
        if (_isBusy || !IsCurrent) return;
        var password = PasswordEntry.Text;
        if (string.IsNullOrWhiteSpace(password))
        {
            ErrorLabel.Text = "Bitte Passwort eingeben.";
            ErrorLabel.IsVisible = true;
            return;
        }

        var repair = RepairPanel.IsVisible && RepairBiometrics.IsChecked;
        BeginUnlock("Passwort wird geprüft …");
        PasswordEntry.Text = string.Empty;
        try
        {
            var success = await _appLockService.UnlockAsync(password);
            if (!IsCurrent) return;
            if (success && _appLockService.IsUnlocked)
            {
                await OpenAppAsync(repair);
            }
            else
            {
                ErrorLabel.Text = "Passwort ungültig oder Zugang gesperrt.";
                ErrorLabel.IsVisible = true;
            }
        }
        catch (Exception ex)
        {
            ErrorLabel.Text = ex.Message;
            ErrorLabel.IsVisible = true;
        }
        finally { await EndUnlockAsync(); }
    }

    private async void OnBiometricClicked(object sender, EventArgs e)
    {
        await UnlockWithBiometricsAsync();
    }

    private async Task UnlockWithBiometricsAsync()
    {
        if (_isBusy || !IsCurrent) return;
        BeginUnlock("Biometrie wird geprüft …");
        try
        {
            var outcome = await _appLockService.UnlockWithBiometricsDetailedAsync();
            if (!IsCurrent) return;
            if (outcome is null && _appLockService.IsUnlocked)
                await OpenAppAsync();
            else
                ShowBiometricOutcome(outcome ?? BiometricAuthOutcome.Interrupted);
        }
        catch (Exception ex)
        {
            ErrorLabel.Text = ex.Message;
            ErrorLabel.IsVisible = true;
        }
        finally { await EndUnlockAsync(); }
    }

    private void BeginUnlock(string text)
    {
        _isBusy = true;
        ErrorLabel.IsVisible = false;
        UnlockButton.Text = text;
        UnlockButton.IsEnabled = PasswordEntry.IsEnabled = BiometricButton.IsEnabled = RepairBiometrics.IsEnabled = false;
    }

    private async Task EndUnlockAsync()
    {
        _isBusy = false;
        if (!IsCurrent) return;
        UnlockButton.Text = "Entsperren";
        RepairBiometrics.IsEnabled = true;
        await RefreshStatusAsync();
    }

    private void ShowBiometricOutcome(BiometricAuthOutcome outcome)
    {
        var repair = outcome == BiometricAuthOutcome.RequiresEnrollment;
        RepairPanel.IsVisible = repair;
        if (repair) BiometricButton.IsVisible = false;
        BiometricHint.Text = outcome switch
        {
            BiometricAuthOutcome.RequiresEnrollment => "Die gespeicherte Biometrie-Freigabe ist ungültig. Entsperre die App mit deinem App-Passwort.",
            BiometricAuthOutcome.Rejected => "Biometrie nicht erkannt. Du kannst dein App-Passwort verwenden.",
            BiometricAuthOutcome.Cancelled => "Biometrie abgebrochen. Du kannst dein App-Passwort verwenden.",
            BiometricAuthOutcome.LockedOut => "Das Gerät hat die Biometrie gesperrt. Verwende dein App-Passwort.",
            BiometricAuthOutcome.TimedOut => "Zeit für die Biometrie abgelaufen. Versuche es erneut oder verwende dein App-Passwort.",
            BiometricAuthOutcome.Interrupted => "Die Biometrie wurde unterbrochen. Versuche es erneut oder verwende dein App-Passwort.",
            _ => "Biometrie derzeit nicht verfügbar. Verwende dein App-Passwort oder versuche es später erneut."
        };
        BiometricHint.IsVisible = true;
    }

    private async Task OpenAppAsync(bool repairBiometrics = false)
    {
        var repairFailed = false;
        if (repairBiometrics)
        {
            UnlockButton.Text = "Biometrie wird eingerichtet …";
            try { await _appLockService.EnableBiometricsAsync(true); }
            catch (Exception) { repairFailed = true; }
            if (!IsCurrent || !_appLockService.IsUnlocked) return;
        }

        try
        {
            await _workspace.InitializeAsync();
            if (!IsCurrent || !_appLockService.IsUnlocked) return;
            Application.Current!.MainPage = new AppShell();
        }
        catch
        {
            _appLockService.Lock();
            throw;
        }
        if (repairFailed && Application.Current?.MainPage is AppShell shell)
            await shell.DisplayAlert("Biometrie nicht eingerichtet",
                "Du hast die App mit deinem Passwort entsperrt. Die erneute Einrichtung der Biometrie wurde nicht abgeschlossen.", "OK");
    }

    private async void OnRecoveryClicked(object sender, EventArgs e)
    {
        if (_isBusy || !IsCurrent) return;
        try
        {
            var page = new RecoveryChallengePage(_recoveryQuestions, _attemptGate, ProtectedAccess.App);
            await Navigation.PushModalAsync(page);
            await page.WaitForCloseAsync();
            await RefreshStatusAsync();
        }
        catch (Exception ex) { ErrorLabel.Text = ex.Message; ErrorLabel.IsVisible = true; }
    }

    private async Task<UnlockAttemptStatus?> RefreshStatusAsync()
    {
        if (_refreshing || _isBusy || !IsCurrent) return null;
        _refreshing = true;
        try
        {
            var status = await _attemptGate.GetStatusAsync(ProtectedAccess.App);
            var locked = status.IsLocked;
            UnlockButton.IsEnabled = !locked && !_isBusy;
            PasswordEntry.IsEnabled = !locked && !_isBusy;
            BiometricButton.IsEnabled = status.CanUseBiometrics && !_isBusy;
            RecoveryButton.IsVisible = status.CanUseRecovery && await _recoveryQuestions.IsConfiguredAsync();
            AttemptStatusLabel.Text = locked
                ? $"Gesperrt für {FormatRemaining(status.LockedUntil!.Value)}"
                : $"Noch {status.PasswordAttemptsRemaining} Passwort{(status.PasswordAttemptsRemaining == 1 ? "versuch" : "versuche")}";
            return status;
        }
        catch (Exception ex)
        {
            UnlockButton.IsEnabled = PasswordEntry.IsEnabled = BiometricButton.IsEnabled = false;
            AttemptStatusLabel.Text = ex.Message;
            return null;
        }
        finally { _refreshing = false; }
    }

    private static string FormatRemaining(DateTimeOffset until)
    {
        var remaining = until - DateTimeOffset.UtcNow;
        if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
        return $"{(int)remaining.TotalHours:00}:{remaining.Minutes:00}:{remaining.Seconds:00}";
    }

    protected override void OnDisappearing()
    {
        _isVisible = false;
        base.OnDisappearing();
        _timer?.Stop();
        PasswordEntry.Text = string.Empty;
        RepairBiometrics.IsChecked = false;
    }
}
