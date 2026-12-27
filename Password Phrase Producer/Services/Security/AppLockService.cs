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
    Task<BiometricAuthOutcome?> UnlockWithBiometricsDetailedAsync();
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
    private const string InvalidMetadata = "Der gespeicherte App-Passwortschutz ist beschädigt.";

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

    private async Task<bool> RunCheckAsync(bool biometric, Func<long, Task<byte[]?>> check, bool unlock = true)
    {
        var accepted = false;
        byte[]? candidate = null;
        try
        {
            await RunExclusiveAsync(async generation =>
            {
                async Task<bool> VerifyAsync()
                {
                    // A check can wait behind another attempt or a secure-storage write.
                    // Cancel stale requests inside the gate so it returns the reservation.
                    ThrowIfLockedSince(generation);
                    candidate = await check(generation).ConfigureAwait(false);
                    ThrowIfLockedSince(generation);
                    return candidate is not null;
                }

                accepted = await (biometric
                    ? _attemptGate.RunBiometricAsync(ProtectedAccess.App, VerifyAsync)
                    : _attemptGate.RunPasswordAsync(ProtectedAccess.App, VerifyAsync)).ConfigureAwait(false);
                ThrowIfLockedSince(generation);
                // The gate still has to persist its decision after verification.
                // Never expose a session while that write is outstanding.
                if (accepted && unlock && candidate is not null)
                {
                    PublishMasterKey(candidate, generation);
                    candidate = null;
                }
            }).ConfigureAwait(false);
            return accepted;
        }
        catch (OperationCanceledException) when (!biometric) { return false; }
        finally
        {
            if (candidate is not null) CryptographicOperations.ZeroMemory(candidate);
        }
    }

    public Task<bool> UnlockAsync(string password) =>
        RunCheckAsync(false, generation => UnlockCoreAsync(password, generation));

    private async Task<byte[]?> UnlockCoreAsync(string password, long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        byte[]? masterKey = null;
        try
        {
            await LoadMetadataIfNeededAsync().ConfigureAwait(false);
            var metadata = _cachedMetadata ?? throw new InvalidDataException(InvalidMetadata);
            masterKey = await Task.Run(() => UnwrapPassword(metadata, password)).ConfigureAwait(false);
            ThrowIfLockedSince(generation);
            if (masterKey is null) return null;

            // Only a successfully authenticated password wrapper can repair
            // a missing or damaged biometric verifier.
            var expected = ReadFixedBytes(metadata.MasterKeyVerifier, KeySize);
            var actual = CreateVerifier(masterKey);
            if (expected is null || !CryptographicOperations.FixedTimeEquals(expected, actual))
            {
                var previousVerifier = metadata.MasterKeyVerifier;
                metadata.MasterKeyVerifier = Convert.ToBase64String(actual);
                try
                {
                    await SecureStorage.Default.SetAsync(AppLockStorageKey, JsonSerializer.Serialize(metadata))
                        .ConfigureAwait(false);
                }
                catch
                {
                    metadata.MasterKeyVerifier = previousVerifier;
                }
            }
            return masterKey;
        }
        catch
        {
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
            dataOperation.Failed();
            throw;
        }
    }

    private void PublishMasterKey(byte[] masterKey, long generation)
    {
        lock (_keyStateLock)
        {
            ThrowIfLockedSince(generation);
            if (_masterKey is not null) CryptographicOperations.ZeroMemory(_masterKey);
            _masterKey = masterKey;
        }
    }

    public Task<bool> VerifyPasswordAsync(string password) =>
        RunCheckAsync(false, _ => ReadPasswordKeyAsync(password), unlock: false);

    private async Task<byte[]?> ReadPasswordKeyAsync(string password)
    {
        await LoadMetadataIfNeededAsync().ConfigureAwait(false);
        var metadata = _cachedMetadata ?? throw new InvalidDataException(InvalidMetadata);
        return await Task.Run(() => UnwrapPassword(metadata, password)).ConfigureAwait(false);
    }

    private async Task<bool> VerifyPasswordCoreAsync(string password)
    {
        var key = await ReadPasswordKeyAsync(password).ConfigureAwait(false);
        if (key is null) return false;
        CryptographicOperations.ZeroMemory(key);
        return true;
    }

    // The caller must go through the shared attempt gate before using this result.
    internal static byte[]? UnwrapForAutofill(string metadata, string password)
        => UnwrapPassword(DeserializeMetadata(metadata), password);

    internal static bool HasBiometricWrapper(string metadata)
        => JsonSerializer.Deserialize<AppLockMetadata>(metadata) is
            { BiometricEncryptedMasterKey.Length: > 0, MasterKeyVerifier.Length: > 0 };

    private static byte[]? ReadFixedBytes(string? value, int size)
    {
        if (string.IsNullOrEmpty(value)) return null;
        var bytes = new byte[size];
        return Convert.TryFromBase64String(value, bytes, out var written) && written == size ? bytes : null;
    }

    private static byte[]? UnwrapPassword(AppLockMetadata metadata, string password)
    {
        // A false result spends an attempt. Reject unreadable data before
        // comparing the password so the gate can return its reservation.
        var salt = ReadFixedBytes(metadata.Salt, 16);
        var expectedVerifier = ReadFixedBytes(metadata.Verifier, KeySize);
        var encryptedKey = ReadFixedBytes(metadata.EncryptedMasterKey, NonceSize + AuthTagLength + KeySize);
        if (salt is null || expectedVerifier is null || encryptedKey is null ||
            metadata.Iterations is < 10_000 or > 1_000_000)
            throw new InvalidDataException(InvalidMetadata);

        if (string.IsNullOrWhiteSpace(password)) return null;
        var kek = DeriveKeyBytes(password, salt, metadata.Iterations);
        try
        {
            var actualVerifier = CreateVerifier(kek);
            if (!CryptographicOperations.FixedTimeEquals(actualVerifier, expectedVerifier)) return null;
            return DecryptAesGcm(encryptedKey, kek);
        }
        catch (CryptographicException)
        {
            throw new InvalidDataException(InvalidMetadata);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public async Task<bool> UnlockWithBiometricsAsync() =>
        await UnlockWithBiometricsDetailedAsync().ConfigureAwait(false) is null;

    public async Task<BiometricAuthOutcome?> UnlockWithBiometricsDetailedAsync()
    {
        // The gate can decline without starting verification. Keep the outcome
        // local so another request cannot overwrite it while the gate is saving.
        var outcome = BiometricAuthOutcome.LockedOut;
        try
        {
            var unlocked = await RunCheckAsync(true, async generation =>
            {
                outcome = BiometricAuthOutcome.Unavailable;
                try
                {
                    return await UnlockWithBiometricsCoreAsync(generation).ConfigureAwait(false);
                }
                catch (BiometricAuthenticationException ex)
                {
                    outcome = ex.Outcome;
                    throw;
                }
                catch (OperationCanceledException)
                {
                    outcome = BiometricAuthOutcome.Cancelled;
                    throw;
                }
            }).ConfigureAwait(false);
            return unlocked ? null : outcome;
        }
        catch (OperationCanceledException) { return BiometricAuthOutcome.Cancelled; }
    }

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

    private async Task<byte[]?> UnlockWithBiometricsCoreAsync(long generation)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        byte[]? masterKey = null;
        try
        {
            await LoadMetadataIfNeededAsync().ConfigureAwait(false);
            var metadata = _cachedMetadata ?? throw new InvalidDataException(InvalidMetadata);
            var verifier = ReadFixedBytes(metadata.MasterKeyVerifier, KeySize);
            if (verifier is null || string.IsNullOrWhiteSpace(metadata.BiometricEncryptedMasterKey))
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Die gespeicherten Biometriedaten sind unvollständig.");

            byte[] encryptedMek;
            try
            {
                encryptedMek = Convert.FromBase64String(metadata.BiometricEncryptedMasterKey);
            }
            catch (FormatException)
            {
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der gespeicherte Biometrieschlüssel ist beschädigt.");
            }

            masterKey = await RunPromptAsync(generation, token =>
                _biometricService.DecryptAsync(encryptedMek, token)).ConfigureAwait(false);
            ThrowIfLockedSince(generation);
            if (masterKey.Length != KeySize ||
                !CryptographicOperations.FixedTimeEquals(verifier, CreateVerifier(masterKey)))
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der biometrisch entschlüsselte Schlüssel passt nicht zum App-Schlüssel.");

            return masterKey;
        }
        catch
        {
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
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
            _cachedMetadata = DeserializeMetadata(json);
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

    private static AppLockMetadata DeserializeMetadata(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<AppLockMetadata>(json) ?? throw new InvalidDataException(InvalidMetadata);
        }
        catch (JsonException)
        {
            throw new InvalidDataException(InvalidMetadata);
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
