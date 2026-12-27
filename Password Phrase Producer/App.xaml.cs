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
        private bool _sleeping = true;
        private long _navigationGeneration;
        private Window? _mainWindow;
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
                    if (!_sleeping && !_appLockService.IsUnlocked && _mainWindow is { } window &&
                        window.Page is not AppLoginPage)
                        window.Page = _serviceProvider.GetRequiredService<AppLoginPage>();
                });
            };

        }

#if !ANDROID
        protected override void OnStart()
        {
            base.OnStart();
            EnterForeground();
        }

        protected override void OnSleep()
        {
            EnterBackground();
            base.OnSleep();
        }

        protected override void OnResume()
        {
            base.OnResume();
            EnterForeground();
        }
#endif

        internal void EnterBackground()
        {
            if (_sleeping) return;
            // Remove secrets and sensitive pages before the OS can retain an app preview.
            _sleeping = true;
            PendingBackupImport = null;
            _navigationGeneration++;
            _appLockService.Lock();
            _serviceProvider.GetRequiredService<PasswordVaultService>().Lock();
            _serviceProvider.GetRequiredService<DataVaultService>().Lock();
            _serviceProvider.GetRequiredService<TotpEncryptionService>().Lock();
            VaultNavigationCoordinator.ClearAllPending();
            if (_mainWindow is { } window) window.Page = CreateSplashPage();
            _serviceProvider.GetRequiredService<UpdateLifecycle>().Stop();
        }

        internal async void EnterForeground()
        {
            // Android can resume after a permission dialog without ever
            // stopping. Do not start a second login or biometric prompt.
            if (!_sleeping || _mainWindow is null) return;
            _sleeping = false;
            _ = Services.SensitiveClipboard.ClearExpiredAsync();
            var generation = ++_navigationGeneration;
            await InitializeNavigationAsync(_mainWindow, generation);
            if (!_sleeping && generation == _navigationGeneration)
                _serviceProvider.GetRequiredService<UpdateLifecycle>().Start();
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

        private async Task InitializeNavigationAsync(Window window, long generation)
        {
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

                 await MainThread.InvokeOnMainThreadAsync(() =>
                 {
                     if (_sleeping || generation != _navigationGeneration || window != _mainWindow) return;
                     if (isConfigured)
                     {
                         // A foreground transition always starts a locked session.
                         // Never leave the loading page waiting for a stale unlock.
                         if (_appLockService.IsUnlocked) _appLockService.Lock();
                         if (window.Page is not AppLoginPage)
                             window.Page = _serviceProvider.GetRequiredService<AppLoginPage>();
                     }
                     else
                     {
                         if (window.Page is not SetupAppPasswordPage)
                         {
                             window.Page = _serviceProvider.GetRequiredService<SetupAppPasswordPage>();
                         }
                     }
                 });
             }
             catch (Exception ex)
             {
                 System.Diagnostics.Debug.WriteLine($"Startup data check: {ex.GetType().Name}");
                 await MainThread.InvokeOnMainThreadAsync(() =>
                 {
                     if (_sleeping || generation != _navigationGeneration || window != _mainWindow) return;
                     window.Page = new ContentPage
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
            // A replacement Activity can be created before the old one has
            // detached. A native window cannot be shared between them.
            if (_mainWindow is not null) EnterBackground();
            var window = new Window(CreateSplashPage());
            _mainWindow = window;
            window.Destroying += OnWindowDestroying;

            #if WINDOWS
                  window.Width = 440;
                  window.Height = 740;
            #endif

            return window;
        }

        private void OnWindowDestroying(object? sender, EventArgs e)
        {
            if (sender is not Window window) return;
            window.Destroying -= OnWindowDestroying;
            if (window != _mainWindow) return;
            EnterBackground();
            _mainWindow = null;
        }
    }
}
