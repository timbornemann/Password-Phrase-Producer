using Password_Phrase_Producer.Services.Security;
#if ANDROID
using Android.Content;
using Android.Views.Autofill;
using Password_Phrase_Producer.Platforms.Android.Autofill;
#endif

namespace Password_Phrase_Producer.Views;

public partial class SettingsPage
{
#if ANDROID
    [System.Runtime.Versioning.SupportedOSPlatform("android36.0")]
    private async Task RefreshAutofillAsync()
    {
        if (MainActivity.Current is not { } activity) return;
        AutofillCard.IsVisible = true;
        try
        {
            bool enabled = AutofillSession.Enabled(activity);
            AutofillStatus.Text = enabled ? "Android · Dienst aktiv" : "Android · Dienst nicht ausgewählt";
            AutofillProviderButton.Text = enabled ? "Autofill deaktivieren" : "In Android auswählen";
            var access = VaultAutofillService.Resolve<AutofillAccessService>();
            var configured = await access.IsConfiguredAsync();
            AutofillAccessButton.Text = configured ? "Biometrie für Autofill entfernen" : "Biometrie einrichten";
            AutofillAccessStatus.Text = !configured
                ? "Du kannst die bestehenden App- und Tresorpasswörter verwenden."
                : await access.CanIncludeAuthenticatorAsync()
                    ? "Biometrie eingerichtet · Authenticator verfügbar"
                    : "Biometrie eingerichtet · Authenticator separat freigeben";
        }
        catch (Exception) { Feedback("Autofill-Status konnte nicht ermittelt werden."); }
    }

    private void Feedback(string text)
    {
        AutofillFeedback.Text = text;
        AutofillFeedback.IsVisible = text.Length > 0;
    }
#endif

    private void OnAutofillProviderClicked(object? sender, EventArgs e)
    {
#if ANDROID
        if (!OperatingSystem.IsAndroidVersionAtLeast(36) || IsVaultActionBusy || !_appLock.IsUnlocked ||
            MainActivity.Current is not { } activity) return;
        try
        {
            if (activity.GetSystemService("autofill") is AutofillManager { HasEnabledAutofillServices: true } manager)
            {
                VaultAutofillService.Resolve<AutofillAccessService>().Disable();
                manager.DisableAutofillServices();
                Feedback("Autofill und die zugehörige biometrische Freigabe wurden deaktiviert.");
                _ = RefreshAutofillAsync();
                return;
            }

            var request = new Intent(Android.Provider.Settings.ActionRequestSetAutofillService,
                Android.Net.Uri.Parse("package:" + activity.PackageName));
            activity.StartActivity(request);
        }
        catch (Exception) { Feedback("Öffne in den Android-Einstellungen die Auswahl für den Autofill-Dienst."); }
#endif
    }

    private async void OnAutofillAccessClicked(object? sender, EventArgs e)
    {
#if ANDROID
        if (!OperatingSystem.IsAndroidVersionAtLeast(36) || IsVaultActionBusy ||
            !_appLock.IsUnlocked || MainActivity.Current is not { } activity) return;
        _vaultActionBusy = true;
        AutofillAccessButton.IsEnabled = false;
        using var lifetime = new CancellationTokenSource();
        _appLock.Locked += lifetime.Cancel;
        try
        {
            Feedback(string.Empty);
            var access = VaultAutofillService.Resolve<AutofillAccessService>();
            if (await access.IsConfiguredAsync())
            {
                access.Disable();
                Feedback("Die biometrische Freigabe für Autofill wurde entfernt.");
                return;
            }
            await access.ConfigureAsync(activity, (area, remaining) => MainThread.InvokeOnMainThreadAsync(() =>
            {
                lifetime.Token.ThrowIfCancellationRequested();
                string title = area switch
                {
                    ProtectedAccess.App => "App-Passwort",
                    ProtectedAccess.PasswordVault => "Passworttresor",
                    ProtectedAccess.Authenticator => "Authenticator",
                    _ => throw new OperationCanceledException()
                };
                return DisplayPasswordPromptAsync(title, $"Autofill einrichten · Noch {remaining} Versuche",
                    "Bestätigen", "Abbrechen");
            }), lifetime.Token);
            Feedback("Die gemeinsame biometrische Freigabe ist eingerichtet.");
        }
        catch (OperationCanceledException) { Feedback("Einrichtung abgebrochen."); }
        catch (InvalidOperationException ex) { Feedback(ex.Message); }
        catch (Exception) { Feedback("Die biometrische Freigabe konnte nicht eingerichtet werden."); }
        finally
        {
            _appLock.Locked -= lifetime.Cancel;
            _vaultActionBusy = false;
            AutofillAccessButton.IsEnabled = true;
            if (_appLock.IsUnlocked) await RefreshAutofillAsync();
        }
#else
        await Task.CompletedTask;
#endif
    }
}
