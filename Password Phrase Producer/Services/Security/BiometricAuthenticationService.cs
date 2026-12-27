using System;
using System.Threading;
using System.Threading.Tasks;

namespace Password_Phrase_Producer.Services.Security;

public class BiometricAuthenticationService : IBiometricAuthenticationService
{
#if ANDROID
    private const string AndroidKeyStore = "AndroidKeyStore";
    private const string KeyAlias = "PasswordPhraseProducerBiometricKey";
    private const string LogTag = "PPP.Biometry";
    private static readonly object KeyInitialization = new();

    private static BiometricAuthenticationException Unavailable(string message) =>
        new(BiometricAuthOutcome.Unavailable, message);

    private static BiometricAuthenticationException EnrollmentRequired(string reason)
    {
        Android.Util.Log.Warn(LogTag, reason);
        return new(BiometricAuthOutcome.RequiresEnrollment,
            "Die biometrische Freigabe muss neu eingerichtet werden.");
    }

    public Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(23)) return Task.FromResult(false);
        var context = Microsoft.Maui.ApplicationModel.Platform.CurrentActivity ?? Microsoft.Maui.ApplicationModel.Platform.AppContext;
        if (context is null)
        {
            return Task.FromResult(false);
        }

        var manager = AndroidX.Biometric.BiometricManager.From(context);
        if (manager is null)
        {
            return Task.FromResult(false);
        }

        // CryptoObject-backed keys require a strong biometric. A weak sensor
        // must not make the settings UI offer a flow that cannot unlock keys.
        var status = manager.CanAuthenticate((int)AndroidX.Biometric.BiometricManager.Authenticators.BiometricStrong);

        return Task.FromResult(status == AndroidX.Biometric.BiometricManager.BiometricSuccess);
    }

    public async Task<bool> AuthenticateAsync(string reason, CancellationToken cancellationToken = default)
    {
        return await AuthenticateInternalAsync(reason, null, cancellationToken).ConfigureAwait(false) is null;
    }

    public async Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var cipher = GetCipher(Javax.Crypto.CipherMode.EncryptMode);
        var outcome = await AuthenticateInternalAsync("Biometrie einrichten", cipher, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        
        if (outcome is not null || cipher is null)
        {
            throw new BiometricAuthenticationException(outcome ?? BiometricAuthOutcome.Unavailable,
                "Biometric authentication failed or cancelled.");
        }

        var iv = cipher.GetIV();
        if (iv is not { Length: 16 })
            throw Unavailable("Android did not provide a valid AES initialization vector.");
        byte[] encrypted;
        try 
        {
            encrypted = cipher.DoFinal(data)
                ?? throw Unavailable("Android returned no encrypted data.");
        }
        catch (Java.Lang.Exception ex)
        {
             throw new UnauthorizedAccessException("Encryption failed at DoFinal.", ex);
        }

        // Combine IV and encrypted data
        try 
        {
            var result = new byte[iv.Length + encrypted.Length];
            Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
            Buffer.BlockCopy(encrypted, 0, result, iv.Length, encrypted.Length);
            return result;
        }
        catch (Exception ex)
        {
             throw new InvalidOperationException("Encryption processing failed.", ex);
        }
    }

    public async Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        const int ivLength = 16; // AES block size
        if (data.Length <= ivLength || data.Length % ivLength != 0)
        {
            throw EnrollmentRequired("invalid-wrapper");
        }

        var iv = new byte[ivLength];
        Buffer.BlockCopy(data, 0, iv, 0, ivLength);
        
        var cipherText = new byte[data.Length - ivLength];
        Buffer.BlockCopy(data, ivLength, cipherText, 0, cipherText.Length);

        using var cipher = GetCipher(Javax.Crypto.CipherMode.DecryptMode, iv);
        var outcome = await AuthenticateInternalAsync("Tresor entsperren", cipher, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        if (outcome is not null || cipher is null)
        {
             throw new BiometricAuthenticationException(outcome ?? BiometricAuthOutcome.Unavailable,
                 "Biometric authentication failed or cancelled.");
        }

        try 
        {
            return cipher.DoFinal(cipherText)
                ?? throw Unavailable("Android returned no decrypted data.");
        }
        catch (Javax.Crypto.BadPaddingException)
        {
            // A previous, permanently invalidated key may already have been
            // replaced when a different vault was enrolled again.
            throw EnrollmentRequired("wrapper-key-mismatch");
        }
        catch (Java.Lang.Exception)
        {
            Android.Util.Log.Warn(LogTag, "decrypt-failed");
            throw Unavailable("Android konnte die biometrische Freigabe nicht abschließen.");
        }
    }

    internal static async Task<BiometricAuthOutcome?> AuthenticateInternalAsync(string reason, Javax.Crypto.Cipher? cipher,
        CancellationToken cancellationToken, AndroidX.Fragment.App.FragmentActivity? host = null)
    {
        if (cancellationToken.IsCancellationRequested) return BiometricAuthOutcome.Cancelled;
        if (string.IsNullOrWhiteSpace(reason))
        {
            reason = "Authentifizierung erforderlich";
        }

        // OnAppearing can run before OnResume or while the previous window is
        // being replaced. AndroidX silently ignores prompts after state saving.
        // Always keep an explicit Autofill host separate from the main window.
        var callback = new AndroidBiometricAuthCallback();
        try
        {
            bool TryStart()
            {
                if (cancellationToken.IsCancellationRequested) return true;
                var fragmentActivity = host ?? MainActivity.Current;
                // A MAUI modal owns the focused window while its host Activity
                // remains resumed. Requiring focus on the underlying window
                // would block the Authenticator and other modal unlock screens.
                if (fragmentActivity is null || fragmentActivity.IsFinishing || fragmentActivity.IsDestroyed ||
                    fragmentActivity.SupportFragmentManager.IsStateSaved ||
                    fragmentActivity.Lifecycle.CurrentState != AndroidX.Lifecycle.Lifecycle.State.Resumed)
                    return false;

                var executor = AndroidX.Core.Content.ContextCompat.GetMainExecutor(fragmentActivity);
                if (executor is null) throw Unavailable("Android kann den Biometriedialog nicht starten.");
                var prompt = new AndroidX.Biometric.BiometricPrompt(fragmentActivity, executor, callback);
                callback.SetPrompt(prompt);

                var promptInfoBuilder = new AndroidX.Biometric.BiometricPrompt.PromptInfo.Builder()
                    .SetTitle("Password Phrase Producer")
                    .SetSubtitle(reason)
                    .SetNegativeButtonText("Abbrechen")
                    .SetConfirmationRequired(false);

                promptInfoBuilder.SetAllowedAuthenticators((int)AndroidX.Biometric.BiometricManager.Authenticators.BiometricStrong);

                var promptInfo = promptInfoBuilder.Build();

                if (cipher != null)
                {
                     var cryptoObject = new AndroidX.Biometric.BiometricPrompt.CryptoObject(cipher);
                     prompt.Authenticate(promptInfo, cryptoObject);
                }
                else
                {
                    prompt.Authenticate(promptInfo);
                }
                return true;
            }

            var start = System.Diagnostics.Stopwatch.StartNew();
            while (!await MainThread.InvokeOnMainThreadAsync(TryStart).ConfigureAwait(false))
            {
                if (start.Elapsed >= TimeSpan.FromSeconds(3))
                {
                    Android.Util.Log.Warn(LogTag, "window-not-ready");
                    return BiometricAuthOutcome.Interrupted;
                }
                await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }
            // Bound ignored/missing platform callbacks so the password field
            // cannot remain blocked indefinitely.
            return await callback.Task.WaitAsync(TimeSpan.FromSeconds(90), cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await MainThread.InvokeOnMainThreadAsync(callback.Cancel).ConfigureAwait(false);
            return BiometricAuthOutcome.Cancelled;
        }
        catch (TimeoutException)
        {
            await MainThread.InvokeOnMainThreadAsync(callback.Cancel).ConfigureAwait(false);
            return BiometricAuthOutcome.TimedOut;
        }
        catch (Exception)
        {
            Android.Util.Log.Warn(LogTag, "prompt-start-failed");
            await MainThread.InvokeOnMainThreadAsync(callback.Cancel).ConfigureAwait(false);
            return BiometricAuthOutcome.Unavailable;
        }
    }

    private static Javax.Crypto.Cipher GetCipher(Javax.Crypto.CipherMode mode, byte[]? iv = null)
    {
        lock (KeyInitialization)
        {
            try
            {
                return InitializeCipher(mode, iv);
            }
            catch (Exception ex) when (IsPermanentlyInvalidated(ex))
            {
                // Never rotate on unlock. Only an authenticated enrollment may
                // replace a key Android has definitively retired.
                if (mode != Javax.Crypto.CipherMode.EncryptMode)
                    throw EnrollmentRequired("key-invalidated");
                GenerateKey();
                return InitializeCipher(mode, iv);
            }
            catch (Java.Lang.Exception)
            {
                Android.Util.Log.Warn(LogTag, "keystore-unavailable");
                throw Unavailable("Android kann den biometrischen Schlüssel derzeit nicht verwenden.");
            }
        }
    }

    private static bool IsPermanentlyInvalidated(Exception? error)
    {
        // JCA providers may wrap the original Android Keystore exception.
        for (var depth = 0; error is not null && depth < 8; depth++)
        {
            if (error is Android.Security.Keystore.KeyPermanentlyInvalidatedException) return true;
            error = (error as Java.Lang.Throwable)?.Cause ?? error.InnerException;
        }
        return false;
    }

    private static Javax.Crypto.Cipher InitializeCipher(Javax.Crypto.CipherMode mode, byte[]? iv)
    {
        using var keyStore = Java.Security.KeyStore.GetInstance(AndroidKeyStore)
            ?? throw Unavailable("Android KeyStore is unavailable.");
        keyStore.Load(null);

        if (!keyStore.ContainsAlias(KeyAlias))
        {
            if (mode == Javax.Crypto.CipherMode.DecryptMode)
            {
                throw EnrollmentRequired("key-missing");
            }
            GenerateKey();
        }

        using var key = keyStore.GetKey(KeyAlias, null)
            ?? throw Unavailable("The biometric key is unavailable.");
        var cipher = Javax.Crypto.Cipher.GetInstance("AES/CBC/PKCS7Padding")
            ?? throw Unavailable("The biometric cipher is unavailable.");

        try
        {
            if (mode == Javax.Crypto.CipherMode.EncryptMode)
                cipher.Init(mode, key);
            else
            {
                using var ivSpec = new Javax.Crypto.Spec.IvParameterSpec(iv ?? throw new ArgumentNullException(nameof(iv)));
                cipher.Init(mode, key, ivSpec);
            }
            return cipher;
        }
        catch
        {
            cipher.Dispose();
            throw;
        }
    }

    private static void GenerateKey()
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(23))
            throw Unavailable("Android does not support biometric keys on this device.");
        using var keyGenerator = Javax.Crypto.KeyGenerator.GetInstance(Android.Security.Keystore.KeyProperties.KeyAlgorithmAes, AndroidKeyStore)
            ?? throw Unavailable("The biometric key generator is unavailable.");
        var builder = new Android.Security.Keystore.KeyGenParameterSpec.Builder(KeyAlias, 
             Android.Security.Keystore.KeyStorePurpose.Encrypt | Android.Security.Keystore.KeyStorePurpose.Decrypt)
             .SetBlockModes(Android.Security.Keystore.KeyProperties.BlockModeCbc)
             .SetEncryptionPaddings(Android.Security.Keystore.KeyProperties.EncryptionPaddingPkcs7)
             .SetUserAuthenticationRequired(true);
        if (OperatingSystem.IsAndroidVersionAtLeast(24))
            builder.SetInvalidatedByBiometricEnrollment(true);
        
        if (OperatingSystem.IsAndroidVersionAtLeast(30))
        {
             builder.SetUserAuthenticationParameters(0, (int)Android.Security.Keystore.KeyPropertiesAuthType.BiometricStrong);
        }
        else
        {
             // For older versions, -1 means effectively "any biometric"
             builder.SetUserAuthenticationValidityDurationSeconds(-1);
        }

        keyGenerator.Init(builder.Build());
        using var key = keyGenerator.GenerateKey() ?? throw Unavailable("Android konnte keinen biometrischen Schlüssel erstellen.");
    }


    private sealed class AndroidBiometricAuthCallback : AndroidX.Biometric.BiometricPrompt.AuthenticationCallback
    {
        private readonly TaskCompletionSource<BiometricAuthOutcome?> _taskCompletionSource = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private AndroidX.Biometric.BiometricPrompt? _prompt;
        private int _failedScans;

        public Task<BiometricAuthOutcome?> Task => _taskCompletionSource.Task;

        public void SetPrompt(AndroidX.Biometric.BiometricPrompt prompt)
        {
            _prompt = prompt;
        }

        public void Cancel()
        {
            // Called on the UI thread before a new prompt can start.
            if (_taskCompletionSource.TrySetResult(BiometricAuthOutcome.Cancelled))
                CancelPrompt();
        }

        private void CancelPrompt()
        {
            try { _prompt?.CancelAuthentication(); }
            catch (Exception) { Android.Util.Log.Warn(LogTag, "prompt-already-detached"); }
        }

        public override void OnAuthenticationSucceeded(AndroidX.Biometric.BiometricPrompt.AuthenticationResult result)
        {
            // IMPORTANT: If we used CryptoObject, result.CryptoObject.Cipher should be the authenticated cipher.
            // Using the existing cipher instance *should* work as it's modified in place by the authentication (unlocked).
            _taskCompletionSource.TrySetResult(null);
        }

        public override void OnAuthenticationFailed()
        {
            if (++_failedScans >= 2 && _taskCompletionSource.TrySetResult(BiometricAuthOutcome.Rejected))
                CancelPrompt();
        }

        public override void OnAuthenticationError(int errorCode, Java.Lang.ICharSequence? errString)
        {
            var outcome = errorCode switch
            {
                AndroidX.Biometric.BiometricPrompt.ErrorUserCanceled or
                AndroidX.Biometric.BiometricPrompt.ErrorNegativeButton => BiometricAuthOutcome.Cancelled,
                AndroidX.Biometric.BiometricPrompt.ErrorCanceled => BiometricAuthOutcome.Interrupted,
                AndroidX.Biometric.BiometricPrompt.ErrorTimeout => BiometricAuthOutcome.TimedOut,
                AndroidX.Biometric.BiometricPrompt.ErrorLockout or
                AndroidX.Biometric.BiometricPrompt.ErrorLockoutPermanent => BiometricAuthOutcome.LockedOut,
                _ => BiometricAuthOutcome.Unavailable
            };
            if (outcome != BiometricAuthOutcome.Cancelled)
                Android.Util.Log.Warn(LogTag, $"prompt-error-{errorCode}");
            _taskCompletionSource.TrySetResult(_failedScans > 0 ? BiometricAuthOutcome.Rejected : outcome);
        }
    }
#elif WINDOWS
    private const string WindowsKeyName = "PasswordPhraseProducerBiometricKey_V2";
    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try 
        {
            var output = await global::Windows.Security.Credentials.UI.UserConsentVerifier.CheckAvailabilityAsync();
            return output == global::Windows.Security.Credentials.UI.UserConsentVerifierAvailability.Available;
        }
        catch (Exception)
        {
            // If the API is not available or throws, assume biometrics are not available.
            return false;
        }
    }

    public async Task<bool> AuthenticateAsync(string reason, CancellationToken cancellationToken = default)
    {
        return await RequestWindowsVerificationAsync(reason, cancellationToken).ConfigureAwait(false) is null;
    }

    private static async Task<BiometricAuthOutcome?> RequestWindowsVerificationAsync(
        string reason, CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = await global::Windows.Security.Credentials.UI.UserConsentVerifier.RequestVerificationAsync(reason);
            cancellationToken.ThrowIfCancellationRequested();
            return result switch
            {
                global::Windows.Security.Credentials.UI.UserConsentVerificationResult.Verified => null,
                global::Windows.Security.Credentials.UI.UserConsentVerificationResult.RetriesExhausted => BiometricAuthOutcome.Rejected,
                global::Windows.Security.Credentials.UI.UserConsentVerificationResult.Canceled => BiometricAuthOutcome.Cancelled,
                _ => BiometricAuthOutcome.Unavailable
            };
        }
        catch (OperationCanceledException) { return BiometricAuthOutcome.Cancelled; }
        catch
        {
            return BiometricAuthOutcome.Unavailable;
        }
    }

    public async Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default)
    {
        var outcome = await RequestWindowsVerificationAsync("Biometrie einrichten", cancellationToken).ConfigureAwait(false);
        if (outcome is not null)
            throw new BiometricAuthenticationException(outcome.Value, "Windows Hello wurde abgebrochen oder ist fehlgeschlagen.");
        EnsureKeyExists(createIfMissing: true);
        cancellationToken.ThrowIfCancellationRequested();
        return WindowsBiometricCipher.Encrypt(WindowsKeyName, data);
    }

    public async Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default)
    {
        WindowsBiometricCipher.ValidateCiphertext(data);
        var outcome = await RequestWindowsVerificationAsync("Tresor entsperren", cancellationToken).ConfigureAwait(false);
        if (outcome is not null)
            throw new BiometricAuthenticationException(outcome.Value, "Windows Hello wurde abgebrochen oder ist fehlgeschlagen.");
        EnsureKeyExists(createIfMissing: false);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return WindowsBiometricCipher.Decrypt(WindowsKeyName, data);
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            // If user cancels or authentication fails, CNG throws a CryptographicException.
            throw new BiometricAuthenticationException(BiometricAuthOutcome.Unavailable,
                $"Biometric decryption failed: {ex.GetType().Name}.");
        }
    }

    private void EnsureKeyExists(bool createIfMissing)
    {
        if (System.Security.Cryptography.CngKey.Exists(WindowsKeyName, System.Security.Cryptography.CngProvider.MicrosoftSoftwareKeyStorageProvider))
        {
            using var existing = System.Security.Cryptography.CngKey.Open(WindowsKeyName, System.Security.Cryptography.CngProvider.MicrosoftSoftwareKeyStorageProvider);
            if (existing.UIPolicy?.ProtectionLevel != System.Security.Cryptography.CngUIProtectionLevels.ForceHighProtection)
                throw new BiometricAuthenticationException(BiometricAuthOutcome.Unavailable,
                    "Der biometrische Schlüssel hat keine erzwungene Geräteauthentifizierung.");
            return;
        }

        if (!createIfMissing)
            throw new BiometricAuthenticationException(BiometricAuthOutcome.Unavailable,
                "Der biometrische Geräteschlüssel fehlt.");
        
        // Create new
        var keyCreationParams = new System.Security.Cryptography.CngKeyCreationParameters
        {
            Provider = System.Security.Cryptography.CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyUsage = System.Security.Cryptography.CngKeyUsages.AllUsages,
            // ForceHighProtection means: "The user is prompted for a password or consent UI when the key is used."
            UIPolicy = new System.Security.Cryptography.CngUIPolicy(
                System.Security.Cryptography.CngUIProtectionLevels.ForceHighProtection, 
                "Zugriff auf Passwort-Tresor", 
                "Verwenden Sie Windows Hello (PIN/Biometrie) oder Ihr Passwort, um den Tresor zu entschlüsseln.", 
                null)
        };
        
        using var key = WindowsBiometricCipher.CreateKey(WindowsKeyName, keyCreationParams);
    }

#else
    // A prompt alone does not protect key material. Until this platform has a
    // hardware/Keychain bound encryption implementation, biometric unlock is disabled.
    public Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);
    public Task<bool> AuthenticateAsync(string reason, CancellationToken cancellationToken = default) => Task.FromResult(false);
    public Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Biometric key protection is unavailable on this platform.");
    public Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Biometric key protection is unavailable on this platform.");
#endif
}
