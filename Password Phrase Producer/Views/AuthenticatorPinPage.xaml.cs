using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Views.Security;

namespace Password_Phrase_Producer.Views;

public partial class AuthenticatorPinPage : ContentPage
{
    private readonly TotpEncryptionService _encryptionService;
    private readonly IBiometricAuthenticationService _biometricService;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly IRecoveryQuestionsService _recoveryQuestions;
    private Microsoft.Maui.Dispatching.IDispatcherTimer? _lockoutTimer;
    private bool _refreshingLockout;
    private bool _isSetupMode;
    private bool _isBusy;
    private bool _isPageActive;
    private bool _closing;
    private bool _hasAttemptedAutoBiometric;
    private bool _needsBiometricRepair;

    public AuthenticatorPinPage(TotpEncryptionService encryptionService, IBiometricAuthenticationService biometricService,
        IUnlockAttemptGate attemptGate, IRecoveryQuestionsService recoveryQuestions)
    {
        InitializeComponent();
        _encryptionService = encryptionService;
        _biometricService = biometricService;
        _attemptGate = attemptGate;
        _recoveryQuestions = recoveryQuestions;
        PinEntry.TextChanged += (_, e) => StrengthMeter.Password = e.NewTextValue;
        if (OperatingSystem.IsWindows())
        {
            BiometricSetupLabel.Text = "Windows Hello (PIN oder Biometrie) für den Authenticator aktivieren";
            BiometricUnlockButton.Text = "Windows Hello";
        }
        
        // Initial state (will be updated in OnAppearing)
        TitleLabel.Text = "Lade...";
        UnlockButton.IsEnabled = false;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        _isPageActive = true;
        try
        {
            _isSetupMode = !await _encryptionService.HasPasswordAsync();
            var canUseBiometrics = false;
            var hasBiometricKey = false;
            try
            {
                canUseBiometrics = await _biometricService.IsAvailableAsync();
                hasBiometricKey = canUseBiometrics && !_isSetupMode && await _encryptionService.HasBiometricKeyAsync();
            }
            catch (Exception ex)
            {
                // The optional biometric provider must not block password entry.
                canUseBiometrics = false;
                System.Diagnostics.Debug.WriteLine($"[Authenticator] Biometrie nicht verfügbar: {ex.GetType().Name}");
            }
            if (!_isPageActive) return;
            BiometricSetupRow.IsVisible = canUseBiometrics && (!hasBiometricKey || _needsBiometricRepair);
            BiometricUnlockButton.IsVisible = hasBiometricKey && !_needsBiometricRepair;
            UpdateUiState();
            if (canUseBiometrics && _needsBiometricRepair) ShowBiometricRepair();
            await RefreshLockoutAsync();
            if (!_isPageActive) return;
            _lockoutTimer?.Stop();
            _lockoutTimer = Dispatcher.CreateTimer();
            _lockoutTimer.Interval = TimeSpan.FromSeconds(1);
            _lockoutTimer.Tick += async (_, _) => await RefreshLockoutAsync();
            _lockoutTimer.Start();

            if (_isPageActive && !_isSetupMode && BiometricUnlockButton.IsVisible && BiometricUnlockButton.IsEnabled &&
                !_hasAttemptedAutoBiometric)
            {
                _hasAttemptedAutoBiometric = true;
                await UnlockWithBiometricsAsync();
            }
        }
        catch (Exception ex)
        {
            ShowError($"Fehler beim Laden: {ex.Message}");
        }
    }

    private async void OnRecoveryClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;
        try
        {
            var page = new RecoveryChallengePage(_recoveryQuestions, _attemptGate, ProtectedAccess.Authenticator);
            await Navigation.PushModalAsync(page);
            await page.WaitForCloseAsync();
            await RefreshLockoutAsync();
        }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private async Task RefreshLockoutAsync()
    {
        if (_refreshingLockout) return;
        _refreshingLockout = true;
        try
        {
            if (_isSetupMode)
            {
                AttemptStatusLabel.IsVisible = false;
                RecoveryButton.IsVisible = false;
                return;
            }
            var status = await _attemptGate.GetStatusAsync(ProtectedAccess.Authenticator);
            AttemptStatusLabel.IsVisible = true;
            AttemptStatusLabel.Text = status.IsLocked
                ? $"Gesperrt für {FormatLockout(status.LockedUntil!.Value)}"
                : $"Noch {status.PasswordAttemptsRemaining} Passwort{(status.PasswordAttemptsRemaining == 1 ? "versuch" : "versuche")}";
            UnlockButton.IsEnabled = PinEntry.IsEnabled = !status.IsLocked && !_isBusy;
            BiometricUnlockButton.IsEnabled = status.CanUseBiometrics && !_isBusy;
            RecoveryButton.IsVisible = status.CanUseRecovery && await _recoveryQuestions.IsConfiguredAsync();
        }
        catch (Exception ex)
        {
            UnlockButton.IsEnabled = PinEntry.IsEnabled = BiometricUnlockButton.IsEnabled = false;
            AttemptStatusLabel.IsVisible = true;
            AttemptStatusLabel.Text = ex.Message;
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

    private void UpdateUiState()
    {
        UnlockButton.IsEnabled = true;
        BiometricUnlockButton.IsEnabled = true;
        if (_isSetupMode)
        {
            TitleLabel.Text = "Authenticator einrichten";
            SubtitleLabel.Text = "Bitte gib dein Master-Passwort ein.";
            UnlockButton.Text = "Passwort erstellen";
            StrengthMeter.IsVisible = true;
            ConfirmPinEntry.IsVisible = true;
            BackButton.IsVisible = false; // Kein Zurück im Setup-Mode
        }
        else
        {
            TitleLabel.Text = "Authenticator gesperrt";
            SubtitleLabel.Text = "Bitte gib dein Master-Passwort ein.";
            UnlockButton.Text = "Entsperren";
            StrengthMeter.IsVisible = false;
            ConfirmPinEntry.IsVisible = false;
            BackButton.IsVisible = true; // Zurück-Button im Unlock-Mode
        }
    }

    private async void OnBackTapped(object? sender, TappedEventArgs e)
        => await CancelUnlockAsync();

    private async Task CancelUnlockAsync()
    {
        if (_isBusy || _isSetupMode || _closing || !_isPageActive) return;
        _closing = true;
        await Navigation.PopModalAsync();

        if (Shell.Current is not null)
        {
            await Shell.Current.GoToAsync("//home");
        }
    }

    private async Task FinishUnlockAsync()
    {
        if (!_isPageActive || _closing || !_encryptionService.IsUnlocked ||
            Navigation.ModalStack.LastOrDefault() != this) return;

        _closing = true;
        await Navigation.PopModalAsync();
    }

    private async void OnUnlockClicked(object sender, EventArgs e)
    {
        if (!_isPageActive || _closing || _isBusy) return;
        var password = PinEntry.Text;
        
        if (string.IsNullOrWhiteSpace(password))
        {
            ShowError("Bitte Passwort eingeben");
            return;
        }

        if (_isSetupMode)
        {
            // Setup mode: verify password confirmation
            var confirmPassword = ConfirmPinEntry.Text;
            
            if (string.IsNullOrWhiteSpace(confirmPassword))
            {
                ShowError("Bitte Passwort bestätigen");
                return;
            }

            if (password != confirmPassword)
            {
                ShowError("Passwörter stimmen nicht überein");
                PinEntry.Text = string.Empty;
                ConfirmPinEntry.Text = string.Empty;
                PinEntry.Focus();
                return;
            }

            // Create password
            try
            {
                _isBusy = true;
                UnlockButton.IsEnabled = false;
                BiometricUnlockButton.IsEnabled = false;
                UnlockButton.Text = "Erstelle...";
                
                await _encryptionService.SetupPasswordAsync(password);
                await EnableBiometricsIfRequestedAsync();
                await FinishUnlockAsync();
            }
            catch (Exception ex)
            {
                ShowError($"Fehler: {ex.Message}");
                UnlockButton.IsEnabled = true;
                UnlockButton.Text = _encryptionService.IsUnlocked ? "Entsperren" : "Passwort erstellen";
                BiometricUnlockButton.IsEnabled = true;
                _isSetupMode = !await _encryptionService.HasPasswordAsync();
                UpdateUiState();
            }
            finally { _isBusy = false; await RefreshLockoutAsync(); }
        }
        else
        {
            // Unlock mode
            try
            {
                _isBusy = true;
                UnlockButton.IsEnabled = false;
                BiometricUnlockButton.IsEnabled = false;
                BiometricSetupSwitch.IsEnabled = false;
                UnlockButton.Text = "Entsperre...";
                
                var success = await _encryptionService.UnlockWithPasswordAsync(password);
                
                if (success)
                {
                    await EnableBiometricsIfRequestedAsync();
                    await FinishUnlockAsync();
                }
                else
                {
                    ShowError("Passwort falsch oder Authenticator-Daten beschädigt.");
                    PinEntry.Text = string.Empty;
                    PinEntry.Focus();
                    UnlockButton.IsEnabled = true;
                    UnlockButton.Text = "Entsperren";
                }
            }
            catch (Exception ex)
            {
                ShowError($"Fehler: {ex.Message}");
                UnlockButton.IsEnabled = true;
                UnlockButton.Text = "Entsperren";
            }
            finally
            {
                BiometricUnlockButton.IsEnabled = true;
                BiometricSetupSwitch.IsEnabled = true;
                _isBusy = false;
                await RefreshLockoutAsync();
            }
        }
    }

    private async Task EnableBiometricsIfRequestedAsync()
    {
        if (!_isPageActive || _closing || !_encryptionService.IsUnlocked ||
            !BiometricSetupRow.IsVisible || !BiometricSetupSwitch.IsToggled) return;
        try
        {
            await _encryptionService.SetBiometricUnlockAsync(true);
        }
        catch (Exception)
        {
            if (_isPageActive && !_closing && _encryptionService.IsUnlocked)
                await DisplayAlert("Biometrie nicht aktiviert",
                    "Der Authenticator wurde mit deinem Passwort entsperrt. Du kannst die Biometrie später erneut einrichten.", "OK");
        }
    }

    private void ShowBiometricRepair()
    {
        _needsBiometricRepair = true;
        BiometricUnlockButton.IsVisible = false;
        BiometricSetupSwitch.IsToggled = false;
        BiometricSetupLabel.Text = "Biometrie nach dem Entsperren neu einrichten";
        BiometricSetupRow.IsVisible = true;
        SubtitleLabel.Text = BiometricUnlockFeedback.Message(BiometricAuthOutcome.RequiresEnrollment, "Authenticator-Passwort");
    }

    private async void OnBiometricUnlockClicked(object sender, EventArgs e)
        => await UnlockWithBiometricsAsync();

    private async Task UnlockWithBiometricsAsync()
    {
        if (!_isPageActive || _closing || _isBusy || !BiometricUnlockButton.IsEnabled) return;
        try
        {
            _isBusy = true;
            UnlockButton.IsEnabled = false;
            BiometricUnlockButton.IsEnabled = false;
            var outcome = await _encryptionService.UnlockWithBiometricsDetailedAsync();
            if (!_isPageActive || _closing) return;
            if (outcome is null)
                await FinishUnlockAsync();
            else if (outcome == BiometricAuthOutcome.RequiresEnrollment)
                ShowBiometricRepair();
            else
                ShowError(BiometricUnlockFeedback.Message(outcome.Value, "Authenticator-Passwort"));
        }
        catch (Exception ex)
        {
            ShowError($"Biometrische Entsperrung fehlgeschlagen: {ex.Message}");
        }
        finally
        {
            _isBusy = false;
            UnlockButton.IsEnabled = true;
            BiometricUnlockButton.IsEnabled = true;
            await RefreshLockoutAsync();
        }
    }

    private void OnPinEntered(object sender, EventArgs e)
    {
        if (_isBusy || !UnlockButton.IsEnabled) return;

        if (_isSetupMode && string.IsNullOrEmpty(ConfirmPinEntry.Text))
        {
            ConfirmPinEntry.Focus();
        }
        else
        {
            OnUnlockClicked(UnlockButton, EventArgs.Empty);
        }
    }

    private void OnConfirmPinEntered(object sender, EventArgs e)
    {
        if (_isBusy || !UnlockButton.IsEnabled) return;
        OnUnlockClicked(UnlockButton, EventArgs.Empty);
    }

    private void ShowError(string message)
    {
        ErrorLabel.Text = message;
        ErrorLabel.IsVisible = !string.IsNullOrWhiteSpace(message);
        
        // Hide error after 3 seconds
        if (!string.IsNullOrWhiteSpace(message))
        {
            Task.Run(async () =>
            {
                await Task.Delay(3000);
                MainThread.BeginInvokeOnMainThread(() =>
                {
                    ErrorLabel.IsVisible = false;
                    ErrorLabel.Text = string.Empty;
                });
            });
        }
    }

    protected override bool OnBackButtonPressed()
    {
        if (!_isBusy && !_isSetupMode)
            Dispatcher.Dispatch(async () => await CancelUnlockAsync());
        return true;
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _isPageActive = false;
        if (_isBusy && !_closing) _encryptionService.Lock();
        _lockoutTimer?.Stop();
        PinEntry.Text = string.Empty;
        ConfirmPinEntry.Text = string.Empty;
        BiometricSetupSwitch.IsToggled = false;
    }
}

