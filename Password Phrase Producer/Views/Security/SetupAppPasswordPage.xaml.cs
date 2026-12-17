using System;
using Microsoft.Maui.Controls;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.DeviceSync;

namespace Password_Phrase_Producer.Views.Security;

public partial class SetupAppPasswordPage : ContentPage
{
    private readonly IAppLockService _appLockService;
    private bool _isBusy;

    private readonly SyncWorkspace _workspace;

    public SetupAppPasswordPage(IAppLockService appLockService, SyncWorkspace workspace)
    {
        InitializeComponent();
        _appLockService = appLockService;
        _workspace = workspace;
        PasswordEntry.TextChanged += (_, e) => StrengthMeter.Password = e.NewTextValue;
    }

    private async void OnSetupClicked(object sender, EventArgs e)
    {
        if (_isBusy || Application.Current?.MainPage != this) return;
        var password = PasswordEntry.Text;
        var confirm = ConfirmPasswordEntry.Text;

        if (string.IsNullOrWhiteSpace(password))
        {
            ShowError("Bitte Passwort eingeben.");
            return;
        }

        if (password != confirm)
        {
            ShowError("Passwörter stimmen nicht überein.");
            return;
        }

        ErrorLabel.IsVisible = false;
        var enableBiometrics = BiometricSwitch.IsToggled;
        _isBusy = true;
        Content.IsEnabled = false;
        try
        {
            await _appLockService.SetupAsync(password, enableBiometrics);
            await _workspace.InitializeAsync();
            if (Application.Current?.MainPage != this || !_appLockService.IsUnlocked) return;
            var shell = new AppShell();
            Application.Current.MainPage = shell;
            if (enableBiometrics && !await _appLockService.IsBiometricConfiguredAsync()
                && Application.Current?.MainPage == shell)
                await shell.DisplayAlert("Biometrie nicht verfügbar",
                    "Das App-Passwort ist eingerichtet. Biometrisches Entsperren konnte nicht aktiviert werden und kann später in den Einstellungen erneut versucht werden.", "OK");
        }
        catch (Exception ex)
        {
            if (Application.Current?.MainPage == this)
                ShowError($"Fehler beim Einrichten: {ex.Message}");
        }
        finally { _isBusy = false; Content.IsEnabled = true; }
    }

    private void ShowError(string message)
    {
        ErrorLabel.Text = message;
        ErrorLabel.IsVisible = true;
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        PasswordEntry.Text = string.Empty;
        ConfirmPasswordEntry.Text = string.Empty;
    }
}
