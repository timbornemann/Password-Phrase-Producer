using Android.Security.Keystore;
using AndroidX.Fragment.App;
using Javax.Crypto;
using Javax.Crypto.Spec;

namespace Password_Phrase_Producer.Services.Security;

public sealed partial class AutofillAccessService
{
    public Task ConfigureAsync(FragmentActivity activity, Func<ProtectedAccess, int, Task<string?>> password,
        CancellationToken ct) => ConfigureAsync(new AndroidAutofillCipher(activity), password, ct);

    public Task<AutofillAccess> OpenAsync(FragmentActivity activity, bool includeAuthenticator,
        Func<ProtectedAccess, int, Task<string?>> password, CancellationToken ct, bool passwordOnly = false) =>
        OpenAsync(new AndroidAutofillCipher(activity), includeAuthenticator, password, ct, passwordOnly);
}

// A distinct alias allows revocation without touching ordinary vault biometrics.
internal sealed class AndroidAutofillCipher(FragmentActivity activity) : IAutofillCipher
{
    private const string Alias = "PasswordPhraseProducer.Autofill.v1";
    private const string Provider = "AndroidKeyStore";
    private const int NonceLength = 12;

    private static Java.Security.KeyStore Store()
    {
        var store = Java.Security.KeyStore.GetInstance(Provider) ?? throw Unavailable();
        store.Load(null);
        return store;
    }

    private static InvalidOperationException Unavailable() =>
        new("Android kann den biometrischen Schlüssel für Autofill nicht verwenden.");

    internal static void RemoveKey()
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(36)) return;
        try
        {
            using var store = Store();
            if (store.ContainsAlias(Alias)) store.DeleteEntry(Alias);
        }
        catch (Exception) { /* A missing keystore must not prevent ordinary password changes. */ }
    }

    internal static bool IsUsable(byte[] ciphertext, bool probe)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(36) || ciphertext.Length != AutofillAccessService.EnrollmentLength)
            return false;
        try
        {
            using var store = Store();
            if (!store.ContainsAlias(Alias)) return false;
            if (!probe) return true;
            // ContainsAlias can remain true after enrollment changes. Android
            // reports permanent invalidation on Cipher.Init, before a prompt.
            using var key = store.GetKey(Alias, null);
            if (key is null) return false;
            using var cipher = NewCipher();
            using var parameters = new GCMParameterSpec(128, ciphertext[..NonceLength]);
            cipher.Init(CipherMode.DecryptMode, key, parameters);
            return true;
        }
        catch (KeyPermanentlyInvalidatedException) { RemoveKey(); return false; }
        catch { return false; }
    }

    private static Cipher NewCipher()
        => Cipher.GetInstance("AES/GCM/NoPadding") ?? throw Unavailable();

    private async Task ConfirmAsync(Cipher cipher, string reason, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (activity.IsFinishing || activity.IsDestroyed) throw new OperationCanceledException();
        var outcome = await BiometricAuthenticationService.AuthenticateInternalAsync(reason, cipher, ct, activity)
            .ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        if (outcome == BiometricAuthOutcome.Cancelled)
            throw new BiometricAuthenticationException(BiometricAuthOutcome.Cancelled, "Biometrie abgebrochen.");
        if (outcome.HasValue)
            throw new BiometricAuthenticationException(outcome.Value, "Biometrische Bestätigung fehlgeschlagen.");
    }

    public async Task<byte[]> EncryptAsync(byte[] plaintext, CancellationToken token)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(36)) throw Unavailable();
        try
        {
            using var generator = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, Provider) ?? throw Unavailable();
            using var builder = new KeyGenParameterSpec.Builder(Alias, KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt);
            builder.SetKeySize(256);
            builder.SetBlockModes(KeyProperties.BlockModeGcm);
            builder.SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone);
            builder.SetUserAuthenticationRequired(true);
            builder.SetUserAuthenticationParameters(0, (int)KeyPropertiesAuthType.BiometricStrong);
            builder.SetInvalidatedByBiometricEnrollment(true);
            builder.SetUnlockedDeviceRequired(true);
            generator.Init(builder.Build());
            using var key = generator.GenerateKey() ?? throw Unavailable();
            using var cipher = NewCipher();
            cipher.Init(CipherMode.EncryptMode, key);
            await ConfirmAsync(cipher, "Biometrie für Autofill einrichten", token).ConfigureAwait(false);
            var iv = cipher.GetIV();
            if (iv is not { Length: NonceLength }) throw Unavailable();
            var encrypted = cipher.DoFinal(plaintext) ?? throw Unavailable();
            return [.. iv, .. encrypted];
        }
        catch (BiometricAuthenticationException ex) when (ex.Outcome == BiometricAuthOutcome.Cancelled)
        {
            throw new OperationCanceledException();
        }
        catch (Java.Lang.Exception) { throw Unavailable(); }
    }

    public async Task<byte[]> DecryptAsync(byte[] ciphertext, CancellationToken token)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(36) || ciphertext.Length <= NonceLength + 16) throw Unavailable();
        try
        {
            using var store = Store();
            using var key = store.GetKey(Alias, null) ?? throw Unavailable();
            using var cipher = NewCipher();
            using var spec = new GCMParameterSpec(128, ciphertext[..NonceLength]);
            cipher.Init(CipherMode.DecryptMode, key, spec);
            await ConfirmAsync(cipher, "Autofill freigeben", token).ConfigureAwait(false);
            return cipher.DoFinal(ciphertext[NonceLength..]) ?? throw Unavailable();
        }
        catch (KeyPermanentlyInvalidatedException)
        {
            RemoveKey();
            throw Unavailable();
        }
    }
}
