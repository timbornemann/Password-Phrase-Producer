using System;
using System.Threading.Tasks;
using Microsoft.Maui;
using Microsoft.Maui.Controls;
using Microsoft.Extensions.DependencyInjection;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;
using Password_Phrase_Producer.Views.Security;
using Password_Phrase_Producer.Services.Updates;
using Password_Phrase_Producer.Services.LocalTransfer;
using PasswordPhraseProducer.Updates;

namespace Password_Phrase_Producer
{
    public partial class App : Application
    {
        private readonly IServiceProvider _serviceProvider;
        private readonly IAppLockService _appLockService;
        private bool _storageChecked;
        private bool _sleeping;
        private long _navigationGeneration;
        internal FileResult? PendingBackupImport { get; set; }

        public App(IServiceProvider serviceProvider, IAppLockService appLockService, IUnlockAttemptGate attemptGate,
            LocalTransferActivity localTransferActivity)
        {
            InitializeComponent();
            _serviceProvider = serviceProvider;
            _appLockService = appLockService;
            _appLockService.Locked += localTransferActivity.CancelAll;
            attemptGate.LockedOut += access =>
            {
                if (access != ProtectedAccess.App) return;
                _appLockService.Lock();
                _serviceProvider.GetRequiredService<PasswordVaultService>().Lock();
                _serviceProvider.GetRequiredService<DataVaultService>().Lock();
                _serviceProvider.GetRequiredService<TotpEncryptionService>().Lock();
                VaultNavigationCoordinator.ClearAllPending();
                MainThread.BeginInvokeOnMainThread(() =>
                {
                    PendingBackupImport = null;
                    if (!_sleeping && !_appLockService.IsUnlocked && MainPage is not AppLoginPage)
                        MainPage = _serviceProvider.GetRequiredService<AppLoginPage>();
                });
            };

            // Initial splash/loading state
            MainPage = CreateSplashPage();
        }

        protected override async void OnStart()
        {
            base.OnStart();
            await InitializeNavigationAsync();
            if (!_sleeping) _serviceProvider.GetRequiredService<UpdateLifecycle>().Start();
        }

        protected override void OnSleep()
        {
            // Remove secrets and sensitive pages before the OS can retain an app preview.
            _sleeping = true;
            PendingBackupImport = null;
            _navigationGeneration++;
            _appLockService.Lock();
            _serviceProvider.GetRequiredService<PasswordVaultService>().Lock();
            _serviceProvider.GetRequiredService<DataVaultService>().Lock();
            _serviceProvider.GetRequiredService<TotpEncryptionService>().Lock();
            VaultNavigationCoordinator.ClearAllPending();
            MainPage = CreateSplashPage();
            base.OnSleep();
            _serviceProvider.GetRequiredService<UpdateLifecycle>().Stop();
        }

        protected override async void OnResume()
        {
            base.OnResume();
            _sleeping = false;
            _ = Services.SensitiveClipboard.ClearExpiredAsync();
            _serviceProvider.GetRequiredService<UpdateLifecycle>().Start();

            await InitializeNavigationAsync();
        }


        private static void ForgetLegacySyncFile()
        {
            // Retire only the app's key and file access. The user's external file remains untouched.
            try
            {
                SecureStorage.Default.Remove("SyncCommonKey_Encrypted");
                Preferences.Remove("SyncAccessMode");
                Preferences.Remove("PasswordVaultLastSync");
                Preferences.Remove("DataVaultLastSync");
                Preferences.Remove("AuthenticatorLastSync");
#if ANDROID
                var path = Preferences.Get("SyncFilePath", "");
                if (path.StartsWith("content://", StringComparison.Ordinal) &&
                    global::Android.App.Application.Context.ContentResolver is { } resolver)
                {
                    var grant = resolver.PersistedUriPermissions?.FirstOrDefault(p => p.Uri?.ToString() == path);
                    if (grant?.Uri is { } uri)
                    {
                        var flags = (grant.IsReadPermission ? global::Android.Content.ActivityFlags.GrantReadUriPermission : 0)
                                  | (grant.IsWritePermission ? global::Android.Content.ActivityFlags.GrantWriteUriPermission : 0);
                        resolver.ReleasePersistableUriPermission(uri, flags);
                    }
                }
#endif
                Preferences.Remove("SyncFilePath");
            }
            catch (Exception ex)
            {
                // Storage or a grant can be temporarily unavailable. Retry the cleanup at next startup.
                System.Diagnostics.Debug.WriteLine($"Legacy sync cleanup: {ex.GetType().Name}");
            }
        }

        private async Task InitializeNavigationAsync()
        {
             var generation = ++_navigationGeneration;
             try
             {
#if ANDROID
                 if (Platforms.Android.Services.AndroidUpdateInstaller.RecoveryError is { } recoveryError)
                     throw new InvalidOperationException(recoveryError);
#endif
                 if (!_storageChecked)
                 {
                     await StartupDataGuard.VerifyAsync(FileSystem.AppDataDirectory, key => SecureStorage.Default.GetAsync(key));
                     ForgetLegacySyncFile();
#if IOS || MACCATALYST
                     // Previous biometric fallback persisted unwrapped vault keys.
                     SecureStorage.Default.Remove("PasswordVaultBiometricKey_V2");
                     SecureStorage.Default.Remove("DataVaultBiometricKey_V2");
#endif
                     _storageChecked = true;
                 }
                 var isConfigured = await _appLockService.IsConfiguredAsync();

                 MainThread.BeginInvokeOnMainThread(() =>
                 {
                     if (_sleeping || generation != _navigationGeneration) return;
                     if (isConfigured)
                     {
                         // Only navigate to login if NOT unlocked and NOT already on login page
                         if (!_appLockService.IsUnlocked && MainPage is not AppLoginPage)
                         {
                             MainPage = _serviceProvider.GetRequiredService<AppLoginPage>();
                         }
                     }
                     else
                     {
                         if (MainPage is not SetupAppPasswordPage)
                         {
                             MainPage = _serviceProvider.GetRequiredService<SetupAppPasswordPage>();
                         }
                     }
                 });
             }
             catch (Exception ex)
             {
                 System.Diagnostics.Debug.WriteLine($"Startup data check: {ex.GetType().Name}");
                 await MainThread.InvokeOnMainThreadAsync(() =>
                 {
                     if (_sleeping || generation != _navigationGeneration) return;
                     MainPage = new ContentPage
                     {
                         Title = "Wiederherstellung erforderlich",
                         Content = new VerticalStackLayout
                         {
                             Padding = 24,
                             Spacing = 16,
                             Children =
                             {
                                 new Label { Text = "Gespeicherte Daten können nicht sicher geöffnet werden.", FontSize = 22 },
                                 new Label { Text = "Die vorhandenen Dateien bleiben erhalten. Bitte verwende eine Sicherung oder repariere die Installation. Die App legt keinen neuen Tresor über den bestehenden Daten an." }
                             }
                         }
                     };
                 });
             }
        }

        private ContentPage CreateSplashPage()
        {
            return new ContentPage
            {
                BackgroundColor = Color.FromArgb("#0D1013"),
                Content = new ActivityIndicator
                {
                    IsRunning = true,
                    Color = Color.FromArgb("#A9BBC9"),
                    VerticalOptions = LayoutOptions.Center,
                    HorizontalOptions = LayoutOptions.Center
                }
            };
        }

        protected override Window CreateWindow(IActivationState? activationState)
        {
            var window = base.CreateWindow(activationState);

            #if WINDOWS
                  window.Width = 440;
                  window.Height = 740;
            #endif

            return window;
        }
    }
}
