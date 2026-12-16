using PasswordPhraseProducer.Updates;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Password_Phrase_Producer.Services.Security;

public interface IAppLockService
{
    bool IsUnlocked { get; }
    event Action? Locked;
    Task<bool> IsConfiguredAsync();
    Task<bool> UnlockAsync(string password);
    Task<bool> VerifyPasswordAsync(string password);
    Task<bool> UnlockWithBiometricsAsync();
    Task SetupAsync(string password, bool enableBiometrics);
    Task ChangePasswordAsync(string currentPassword, string newPassword);
    void Lock();
    byte[] GetMasterKey(); // Throws if locked
    Task EnableBiometricsAsync(bool enable);
    Task<bool> IsBiometricConfiguredAsync();
    byte[] EncryptWithMasterKey(byte[] data);
    byte[] DecryptWithMasterKey(byte[] data);
}

public class AppLockService : IAppLockService
{
    internal const string AppLockStorageKey = "AppLockMetadata_V1";
    private const int AuthTagLength = 16;
    private const int KeySize = 32; // 256 bits
    private const int NonceSize = 12; // 96 bits
    private const int NewPbkdf2Iterations = 600_000;

    private readonly IBiometricAuthenticationService _biometricService;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly object _keyStateLock = new();
    private readonly SemaphoreSlim _operations = new(1, 1);
    private CancellationTokenSource? _activePrompt;
    private byte[]? _masterKey;
    private long _lockGeneration;
    private AppLockMetadata? _cachedMetadata;

    public bool IsUnlocked { get { lock (_keyStateLock) return _masterKey != null; } }
    public event Action? Locked;
    internal event Action? CredentialsChanging;

    public AppLockService(IBiometricAuthenticationService biometricService, IUnlockAttemptGate? attemptGate = null)
    {
        _biometricService = biometricService;
        _attemptGate = attemptGate ?? new UnlockAttemptGate(new SecureUnlockAttemptStore());
        _attemptGate.LockedOut += access => { if (access == ProtectedAccess.App) Lock(); };
    }

    private long LockGeneration { get { lock (_keyStateLock) return _lockGeneration; } }

    // Keep setup, password rewrapping, verifier repair and biometric enrollment
    // from replacing each other's metadata. Lock() must never wait for an OS prompt.
    private async Task RunExclusiveAsync(Func<long, Task> action)
    {
        var generation = LockGeneration;
        await _operations.WaitAsync().ConfigureAwait(false);
        try
        {
            ThrowIfLockedSince(generation);
            await action(generation).ConfigureAwait(false);
        }
        finally { _operations.Release(); }
    }

    private void ThrowIfLockedSince(long generation)
    {
        if (LockGeneration != generation)
            throw new OperationCanceledException("Die App wurde zwischenzeitlich gesperrt.");
    }

    public async Task<bool> IsConfiguredAsync()
    {
        if (_cachedMetadata != null) return true;
        await _operations.WaitAsync().ConfigureAwait(false);
        try
        {
            return _cachedMetadata != null ||
                   await SecureStorage.Default.GetAsync(AppLockStorageKey).ConfigureAwait(false) is not null;
        }
        finally { _operations.Release(); }
    }

    public Task InitializeAsync() => RunExclusiveAsync(_ => LoadMetadataIfNeededAsync());

    private async Task<bool> RunCheckAsync(bool biometric, Func<long, Task<bool>> check)
    {
        var accepted = false;
        try
        {
            await RunExclusiveAsync(async generation =>
            {
                async Task<bool> VerifyAsync()
                {
                    // A check can wait behind another attempt or a secure-storage write.
                    // Cancel stale requests inside the gate so it returns the reservation.
                    ThrowIfLockedSince(generation);
                    var valid = await check(generation).ConfigureAwait(false);
                    ThrowIfLockedSince(generation);
                    return valid;
                }

                accepted = await (biometric
                    ? _attemptGate.RunBiometricAsync(ProtectedAccess.App, VerifyAsync)
                    : _attemptGate.RunPasswordAsync(ProtectedAccess.App, VerifyAsync)).ConfigureAwait(false);
                ThrowIfLockedSince(generation);
            }).ConfigureAwait(false);
            return accepted;
        }
        catch (OperationCanceledException) { return false; }
    }

    public Task<bool> UnlockAsync(string password) =>
        RunCheckAsync(false, generation => UnlockCoreAsync(password, generation));

    private async Task<bool> UnlockCoreAsync(string password, long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            await LoadMetadataIfNeededAsync().ConfigureAwait(false);
            if (_cachedMetadata == null) return false;

            var salt = Convert.FromBase64String(_cachedMetadata.Salt);
            var iterations = _cachedMetadata.Iterations;
            if (salt.Length != 16 || iterations is < 10_000 or > 1_000_000) return false;

            var kek = DeriveKeyBytes(password, salt, iterations);
            try
            {
                var actualVerifier = CreateVerifier(kek);
                var expectedVerifier = Convert.FromBase64String(_cachedMetadata.Verifier);
                if (!CryptographicOperations.FixedTimeEquals(actualVerifier, expectedVerifier))
                    return false;

                var encryptedMek = Convert.FromBase64String(_cachedMetadata.EncryptedMasterKey);

                var masterKey = DecryptAesGcm(encryptedMek, kek);
                if (masterKey.Length != KeySize)
                {
                    CryptographicOperations.ZeroMemory(masterKey);
                    return false;
                }

                // The authenticated password wrapper is authoritative. Repair a
                // missing or damaged biometric verifier after successful decryption.
                if (!MatchesMasterKeyVerifier(masterKey) || string.IsNullOrEmpty(_cachedMetadata.MasterKeyVerifier))
                {
                    var previousVerifier = _cachedMetadata.MasterKeyVerifier;
                    var verifier = Convert.ToBase64String(CreateVerifier(masterKey));
                    _cachedMetadata.MasterKeyVerifier = verifier;
                    try
                    {
                        await SecureStorage.Default.SetAsync(AppLockStorageKey, JsonSerializer.Serialize(_cachedMetadata))
                            .ConfigureAwait(false);
                    }
                    catch
                    {
                        _cachedMetadata.MasterKeyVerifier = previousVerifier;
                    }
                }
                lock (_keyStateLock)
                {
                    if (_lockGeneration != generation)
                    {
                        CryptographicOperations.ZeroMemory(masterKey);
                        return false;
                    }
                    if (_masterKey is not null) CryptographicOperations.ZeroMemory(_masterKey);
                    _masterKey = masterKey;
                    return true;
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public Task<bool> VerifyPasswordAsync(string password) =>
        RunCheckAsync(false, _ => VerifyPasswordCoreAsync(password));

    private async Task<bool> VerifyPasswordCoreAsync(string password)
    {
        await LoadMetadataIfNeededAsync().ConfigureAwait(false);
        var key = UnwrapPassword(_cachedMetadata, password);
        if (key is null) return false;
        CryptographicOperations.ZeroMemory(key);
        return true;
    }

    // The caller must go through the shared attempt gate before using this result.
    internal static byte[]? UnwrapForAutofill(string metadata, string password)
        => UnwrapPassword(JsonSerializer.Deserialize<AppLockMetadata>(metadata), password);

    internal static bool HasBiometricWrapper(string metadata)
        => JsonSerializer.Deserialize<AppLockMetadata>(metadata) is
            { BiometricEncryptedMasterKey.Length: > 0, MasterKeyVerifier.Length: > 0 };

    private static byte[]? UnwrapPassword(AppLockMetadata? metadata, string password)
    {
        if (metadata is null || string.IsNullOrWhiteSpace(password)) return null;
        byte[]? kek = null;
        try
        {
            var salt = Convert.FromBase64String(metadata.Salt);
            var expectedVerifier = Convert.FromBase64String(metadata.Verifier);
            if (salt.Length != 16 || expectedVerifier.Length != 32 ||
                metadata.Iterations is < 10_000 or > 1_000_000) return null;

            kek = DeriveKeyBytes(password, salt, metadata.Iterations);
            var actualVerifier = CreateVerifier(kek);
            if (!CryptographicOperations.FixedTimeEquals(actualVerifier, expectedVerifier)) return null;

            var key = DecryptAesGcm(Convert.FromBase64String(metadata.EncryptedMasterKey), kek);
            if (key.Length == KeySize) return key;
            CryptographicOperations.ZeroMemory(key);
            return null;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or InvalidDataException or ArgumentException)
        {
            return null;
        }
        finally
        {
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
        }
    }

    public Task<bool> UnlockWithBiometricsAsync() =>
        RunCheckAsync(true, UnlockWithBiometricsCoreAsync);

    private async Task<byte[]> RunPromptAsync(long generation, Func<CancellationToken, Task<byte[]>> prompt)
    {
        using var cancellation = new CancellationTokenSource();
        lock (_keyStateLock)
        {
            ThrowIfLockedSince(generation);
            _activePrompt = cancellation;
        }
        try { return await prompt(cancellation.Token).ConfigureAwait(false); }
        finally
        {
            lock (_keyStateLock) _activePrompt = null;
        }
    }

    private async Task<bool> UnlockWithBiometricsCoreAsync(long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            await LoadMetadataIfNeededAsync().ConfigureAwait(false);
            if (_cachedMetadata == null || string.IsNullOrEmpty(_cachedMetadata.BiometricEncryptedMasterKey))
            {
                return false;
            }

            try
            {
                var encryptedMek = Convert.FromBase64String(_cachedMetadata.BiometricEncryptedMasterKey);
                var masterKey = await RunPromptAsync(generation, token =>
                    _biometricService.DecryptAsync(encryptedMek, token)).ConfigureAwait(false);
                if (masterKey.Length != KeySize || string.IsNullOrEmpty(_cachedMetadata.MasterKeyVerifier) ||
                    !MatchesMasterKeyVerifier(masterKey))
                {
                    CryptographicOperations.ZeroMemory(masterKey);
                    return false;
                }
                lock (_keyStateLock)
                {
                    if (_lockGeneration != generation)
                    {
                        CryptographicOperations.ZeroMemory(masterKey);
                        return false;
                    }
                    if (_masterKey is not null) CryptographicOperations.ZeroMemory(_masterKey);
                    _masterKey = masterKey;
                    return true;
                }
            }
            catch (BiometricAuthenticationException)
            {
                throw;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
                // User cancelled or failed bio
            }
            catch
            {
                return false;
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public Task SetupAsync(string password, bool enableBiometrics) =>
        RunExclusiveAsync(generation => SetupCoreAsync(password, enableBiometrics, generation));

    private async Task SetupCoreAsync(string password, bool enableBiometrics, long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            await LoadMetadataIfNeededAsync().ConfigureAwait(false);
            if (_cachedMetadata is not null)
                throw new InvalidOperationException("App lock is already configured.");
            NewPasswordPolicy.Validate(password, nameof(password));

            // Generate new Master Encryption Key (MEK)
            var mek = RandomNumberGenerator.GetBytes(KeySize);

            // Generate Salt
            var salt = RandomNumberGenerator.GetBytes(16);
            var iterations = NewPbkdf2Iterations;

            // Derive KEK (Key Encryption Key)
            var kek = DeriveKeyBytes(password, salt, iterations);
            try
            {
                var verifier = CreateVerifier(kek);
                var encryptedMek = EncryptAesGcm(mek, kek);
                var metadata = new AppLockMetadata
                {
                    Salt = Convert.ToBase64String(salt),
                    Iterations = iterations,
                    Verifier = Convert.ToBase64String(verifier),
                    EncryptedMasterKey = Convert.ToBase64String(encryptedMek),
                    MasterKeyVerifier = Convert.ToBase64String(CreateVerifier(mek)),
                    BiometricEncryptedMasterKey = null
                };

                ThrowIfLockedSince(generation);
                CredentialsChanging?.Invoke();
                await SecureStorage.Default.SetAsync(AppLockStorageKey, JsonSerializer.Serialize(metadata)).ConfigureAwait(false);
                await _attemptGate.ResetAsync(ProtectedAccess.App).ConfigureAwait(false);
                _cachedMetadata = metadata;
                lock (_keyStateLock)
                {
                    if (_lockGeneration != generation)
                        throw new OperationCanceledException("Die App wurde während der Einrichtung gesperrt.");
                    _masterKey = mek;
                }
                if (enableBiometrics)
                {
                    try { await EnableBiometricsCoreAsync(true, generation).ConfigureAwait(false); }
                    catch
                    {
                        // Password protection was already committed. Biometrics are optional.
                    }
                    ThrowIfLockedSince(generation);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
                if (!ReferenceEquals(_masterKey, mek)) CryptographicOperations.ZeroMemory(mek);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public Task ChangePasswordAsync(string currentPassword, string newPassword) =>
        RunExclusiveAsync(generation => ChangePasswordCoreAsync(currentPassword, newPassword, generation));

    private async Task ChangePasswordCoreAsync(string currentPassword, string newPassword, long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(currentPassword);
            NewPasswordPolicy.Validate(newPassword, nameof(newPassword));
            await LoadMetadataIfNeededAsync().ConfigureAwait(false);
            if (_cachedMetadata is null)
                throw new InvalidOperationException("App lock is not configured.");

            if (!await _attemptGate.RunPasswordAsync(ProtectedAccess.App, async () =>
            {
                ThrowIfLockedSince(generation);
                var valid = await VerifyPasswordCoreAsync(currentPassword).ConfigureAwait(false);
                ThrowIfLockedSince(generation);
                return valid;
            }).ConfigureAwait(false))
                throw new UnauthorizedAccessException("Current password incorrect or temporarily locked.");

            var oldSalt = Convert.FromBase64String(_cachedMetadata.Salt);
            if (oldSalt.Length != 16 || _cachedMetadata.Iterations is < 10_000 or > 1_000_000)
                throw new InvalidDataException("Ungültige App-Schlüsselableitung.");
            var oldKek = DeriveKeyBytes(currentPassword, oldSalt, _cachedMetadata.Iterations);
            byte[]? verifiedMasterKey = null;
            try
            {
                var expectedVerifier = Convert.FromBase64String(_cachedMetadata.Verifier);
                var actualVerifier = CreateVerifier(oldKek);
                if (!CryptographicOperations.FixedTimeEquals(actualVerifier, expectedVerifier))
                    throw new UnauthorizedAccessException("Current password incorrect.");

                var oldEncryptedMek = Convert.FromBase64String(_cachedMetadata.EncryptedMasterKey);
                verifiedMasterKey = DecryptAesGcm(oldEncryptedMek, oldKek);
                lock (_keyStateLock)
                {
                    ThrowIfLockedSince(generation);
                    if (verifiedMasterKey.Length != KeySize ||
                        _masterKey is not null && !CryptographicOperations.FixedTimeEquals(_masterKey, verifiedMasterKey))
                        throw new InvalidDataException("Der aktive App-Schlüssel stimmt nicht mit dem Passwortschutz überein.");
                }
            }
            catch
            {
                if (verifiedMasterKey is not null) CryptographicOperations.ZeroMemory(verifiedMasterKey);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(oldKek);
            }

            try
            {
                // Always rewrap the MEK authenticated by the old password.
                var salt = RandomNumberGenerator.GetBytes(16);
                var iterations = NewPbkdf2Iterations;
                var kek = DeriveKeyBytes(newPassword, salt, iterations);
                try
                {
                    var verifier = CreateVerifier(kek);
                    var encryptedMek = EncryptAesGcm(verifiedMasterKey!, kek);
                    var newMetadata = new AppLockMetadata
                    {
                        Salt = Convert.ToBase64String(salt),
                        Iterations = iterations,
                        Verifier = Convert.ToBase64String(verifier),
                        EncryptedMasterKey = Convert.ToBase64String(encryptedMek),
                        MasterKeyVerifier = Convert.ToBase64String(CreateVerifier(verifiedMasterKey!)),
                        BiometricEncryptedMasterKey = _cachedMetadata?.BiometricEncryptedMasterKey
                    };

                    ThrowIfLockedSince(generation);
                    CredentialsChanging?.Invoke();
                    await SecureStorage.Default.SetAsync(AppLockStorageKey, JsonSerializer.Serialize(newMetadata)).ConfigureAwait(false);
                    _cachedMetadata = newMetadata;
                    lock (_keyStateLock)
                    {
                        if (_masterKey is null && _lockGeneration == generation)
                        {
                            _masterKey = verifiedMasterKey;
                            verifiedMasterKey = null;
                        }
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(kek);
                }
            }
            finally
            {
                if (verifiedMasterKey is not null) CryptographicOperations.ZeroMemory(verifiedMasterKey);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public Task EnableBiometricsAsync(bool enable) =>
        RunExclusiveAsync(generation => EnableBiometricsCoreAsync(enable, generation));

    private async Task EnableBiometricsCoreAsync(bool enable, long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!IsUnlocked || _masterKey == null) throw new InvalidOperationException("Must be unlocked.");

            if (_cachedMetadata == null) await LoadMetadataIfNeededAsync();
            if (_cachedMetadata == null) throw new InvalidOperationException("No metadata found.");

            var updatedMetadata = new AppLockMetadata
            {
                Salt = _cachedMetadata.Salt,
                Iterations = _cachedMetadata.Iterations,
                Verifier = _cachedMetadata.Verifier,
                EncryptedMasterKey = _cachedMetadata.EncryptedMasterKey,
                MasterKeyVerifier = _cachedMetadata.MasterKeyVerifier,
                BiometricEncryptedMasterKey = _cachedMetadata.BiometricEncryptedMasterKey
            };

            if (enable)
            {
                var masterKey = GetMasterKey();
                try
                {
                    var bioEncryptedMek = await RunPromptAsync(generation, token =>
                        _biometricService.EncryptAsync(masterKey, token)).ConfigureAwait(false);
                    lock (_keyStateLock)
                    {
                        if (_lockGeneration != generation || _masterKey is null ||
                            !CryptographicOperations.FixedTimeEquals(_masterKey, masterKey))
                            throw new OperationCanceledException("Die App wurde während der Biometrie-Einrichtung gesperrt.");
                    }
                    updatedMetadata.MasterKeyVerifier = Convert.ToBase64String(CreateVerifier(masterKey));
                    updatedMetadata.BiometricEncryptedMasterKey = Convert.ToBase64String(bioEncryptedMek);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(masterKey);
                }
            }
            else
            {
                updatedMetadata.BiometricEncryptedMasterKey = null;
            }

            var json = JsonSerializer.Serialize(updatedMetadata);
            ThrowIfLockedSince(generation);
            CredentialsChanging?.Invoke();
            await SecureStorage.Default.SetAsync(AppLockStorageKey, json).ConfigureAwait(false);
            _cachedMetadata = updatedMetadata;
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task<bool> IsBiometricConfiguredAsync()
    {
        if (_cachedMetadata is null) await InitializeAsync().ConfigureAwait(false);
        return !string.IsNullOrEmpty(_cachedMetadata?.BiometricEncryptedMasterKey);
    }

    public void Lock()
    {
        CancellationTokenSource? prompt;
        lock (_keyStateLock)
        {
            _lockGeneration++;
            prompt = _activePrompt;
            if (_masterKey != null)
            {
                CryptographicOperations.ZeroMemory(_masterKey);
                _masterKey = null;
            }
        }
        try { prompt?.Cancel(); }
        catch (ObjectDisposedException) { /* The prompt just completed. */ }
        catch (AggregateException) { /* A platform callback failed. The session is already invalid. */ }
        Locked?.Invoke();
    }

    public byte[] GetMasterKey()
    {
        lock (_keyStateLock)
        {
            if (_masterKey == null) throw new InvalidOperationException("App is locked.");
            return _masterKey.ToArray();
        }
    }

    private async Task LoadMetadataIfNeededAsync()
    {
        if (_cachedMetadata != null) return;

        var json = await SecureStorage.Default.GetAsync(AppLockStorageKey).ConfigureAwait(false);
        if (json is not null)
        {
            _cachedMetadata = JsonSerializer.Deserialize<AppLockMetadata>(json)
                ?? throw new InvalidDataException("Der gespeicherte App-Passwortschutz ist beschädigt.");
#if IOS || MACCATALYST
            // Older versions stored the raw master key as the "biometric ciphertext".
            if (_cachedMetadata?.BiometricEncryptedMasterKey is not null)
            {
                _cachedMetadata.BiometricEncryptedMasterKey = null;
                await SecureStorage.Default.SetAsync(AppLockStorageKey, JsonSerializer.Serialize(_cachedMetadata))
                    .ConfigureAwait(false);
            }
#endif
        }
    }

    private static Rfc2898DeriveBytes DeriveKey(string password, byte[] salt, int iterations)
    {
        return new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
    }

    private static byte[] DeriveKeyBytes(string password, byte[] salt, int iterations)
    {
        using var kdf = DeriveKey(password, salt, iterations);
        return kdf.GetBytes(KeySize);
    }

    private static byte[] CreateVerifier(byte[] key)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(key);
    }

    private bool MatchesMasterKeyVerifier(byte[] masterKey)
    {
        if (string.IsNullOrEmpty(_cachedMetadata?.MasterKeyVerifier)) return true;
        try
        {
            var expected = Convert.FromBase64String(_cachedMetadata.MasterKeyVerifier);
            return expected.Length == 32 &&
                   CryptographicOperations.FixedTimeEquals(expected, CreateVerifier(masterKey));
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static byte[] EncryptAesGcm(byte[] plaintext, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[AuthTagLength];

        using var aes = new AesGcm(key, AuthTagLength);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);

        // Format: Nonce + Tag + Ciphertext
        var result = new byte[NonceSize + AuthTagLength + plaintext.Length];
        System.Buffer.BlockCopy(nonce, 0, result, 0, NonceSize);
        System.Buffer.BlockCopy(tag, 0, result, NonceSize, AuthTagLength);
        System.Buffer.BlockCopy(ciphertext, 0, result, NonceSize + AuthTagLength, ciphertext.Length);

        return result;
    }

    private static byte[] DecryptAesGcm(byte[] data, byte[] key)
    {
        // Format: Nonce + Tag + Ciphertext
        if (data.Length < NonceSize + AuthTagLength) throw new ArgumentException("Invalid data");

        var nonce = new byte[NonceSize];
        var tag = new byte[AuthTagLength];
        var cipherLength = data.Length - NonceSize - AuthTagLength;
        var ciphertext = new byte[cipherLength];

        System.Buffer.BlockCopy(data, 0, nonce, 0, NonceSize);
        System.Buffer.BlockCopy(data, NonceSize, tag, 0, AuthTagLength);
        System.Buffer.BlockCopy(data, NonceSize + AuthTagLength, ciphertext, 0, cipherLength);

        var plaintext = new byte[cipherLength];
        try
        {
            using var aes = new AesGcm(key, AuthTagLength);
            aes.Decrypt(nonce, ciphertext, tag, plaintext);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    public byte[] EncryptWithMasterKey(byte[] data)
    {
        var key = GetMasterKey();
        try { return EncryptAesGcm(data, key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public byte[] DecryptWithMasterKey(byte[] data)
    {
        var key = GetMasterKey();
        try { return DecryptAesGcm(data, key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private class AppLockMetadata
    {
        public string Salt { get; set; } = ""; // Base64
        public int Iterations { get; set; }
        public string Verifier { get; set; } = ""; // Base64 (Hash of KEK)
        public string EncryptedMasterKey { get; set; } = ""; // Base64 (MEK encrypted with KEK)
        public string? MasterKeyVerifier { get; set; } // SHA-256 of random MEK; checks biometric output
        public string? BiometricEncryptedMasterKey { get; set; } // Base64 (MEK encrypted with Bio)
    }
}
