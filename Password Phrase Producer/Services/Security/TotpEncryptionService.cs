using PasswordPhraseProducer.Updates;
using Password_Phrase_Producer.Services.DeviceSync;
using System.IO;
using System.Security.Cryptography;
using Microsoft.Maui.Storage;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.Security;

/// <summary>
/// Standalone encryption service for TOTP data, independent of PasswordVaultService
/// </summary>
public class TotpEncryptionService
{
    internal const string KeyFileName = "totp.key";
    private const string DataFileName = "totp_data.json.enc";
    internal const string BiometricKeyStorageKey = "TotpBiometricKey_V1";
    private static readonly byte[] KeyFileHeader = { (byte)'T', (byte)'O', (byte)'T', (byte)'P', 0x01 };
    private const int NonceLength = 12;
    private const int TagLength = 16;
    // Backward compatible key name (previously "PIN")
    private const string PasswordSaltStorageKey = "TotpPasswordSalt";
    private const string PasswordVerifierStorageKey = "TotpPasswordVerifier";
    private const string PasswordIterationsStorageKey = "TotpPasswordIterations";
    private const int SaltSizeBytes = 16;
    private const int Pbkdf2Iterations = 200_000;

    private readonly ISecureFileService _secureFileService;
    private readonly IBiometricAuthenticationService _biometricService;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly string _keyFilePath;
    private readonly string _dataFilePath;
    internal Func<CancellationToken, Task>? OnOpened { get; set; }
    private readonly object _keyStateLock = new();
    private long _lockGeneration;
    private byte[]? _unlockedKey;
    private bool _isUnlocked;

    public bool IsUnlocked { get { lock (_keyStateLock) return _isUnlocked; } }
    internal ISecureFileService SecureFiles => _secureFileService;
    internal event Action? CredentialsChanging;

    /// <summary>
    /// True when a password (previously called PIN) has been configured.
    /// </summary>
    /// <summary>
    /// Checks asynchronously if a password has been configured.
    /// </summary>
    public async Task<bool> HasPasswordAsync()
    {
        // The key file is authoritative. V2 also carries its own password metadata.
        return await _secureFileService.ExistsAsync(_keyFilePath).ConfigureAwait(false);
    }

    /// <summary>
    /// True when a password (previously called PIN) has been configured.
    /// WARNING: This property performs synchronous I/O and may block the calling thread. Use HasPasswordAsync() instead where possible.
    /// </summary>
    public bool HasPassword
    {
        get
        {
            return HasPasswordAsync().GetAwaiter().GetResult();
        }
    }

    public TotpEncryptionService(ISecureFileService secureFileService, IBiometricAuthenticationService biometricService,
        IUnlockAttemptGate? attemptGate = null)
    {
        _secureFileService = secureFileService;
        _biometricService = biometricService;
        _attemptGate = attemptGate ?? new UnlockAttemptGate(new SecureUnlockAttemptStore());
        _attemptGate.LockedOut += access => { if (access == ProtectedAccess.Authenticator) Lock(); };
        _keyFilePath = Path.Combine(FileSystem.AppDataDirectory, KeyFileName);
        _dataFilePath = Path.Combine(FileSystem.AppDataDirectory, DataFileName);
    }

    public async Task<bool> HasBiometricKeyAsync()
    {
        if (!await HasPasswordAsync().ConfigureAwait(false)) return false;
        var stored = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
        if (!TotpBiometricKeyRecord.TryParse(stored, out var record) || record is null) return false;
        var keyFile = await _secureFileService.ReadAllBytesAsync(_keyFilePath).ConfigureAwait(false);
        return record.MatchesKeyFile(keyFile);
    }

    /// <summary>
    /// Set up initial password protection (first time use)
    /// </summary>
    public async Task SetupPasswordAsync(string password)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        long generation;
        lock (_keyStateLock) generation = _lockGeneration;
        try
        {
            NewPasswordPolicy.Validate(password, nameof(password));

            StartupDataGuard.RequireNewStore(_keyFilePath);
            StartupDataGuard.RequireNewStore(_dataFilePath);

            // A new store must never inherit biometric access from a deleted one.
            CredentialsChanging?.Invoke();
            SyncTransaction.AfterCommit(() => SecureStorage.Default.Remove(BiometricKeyStorageKey));

            // Generate a new master key
            var masterKey = new byte[32]; // 256-bit key
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(masterKey);
            }

            var encryptedMasterKey = TotpKeyFileFormat.Encrypt(masterKey, password);
            Directory.CreateDirectory(Path.GetDirectoryName(_keyFilePath)!);
            try
            {
                await _secureFileService.WriteAllBytesAsync(_keyFilePath, encryptedMasterKey);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(masterKey);
                throw;
            }
            lock (_keyStateLock)
            {
                if (_lockGeneration != generation)
                {
                    CryptographicOperations.ZeroMemory(masterKey);
                    throw new OperationCanceledException("Der Authenticator wurde während der Einrichtung gesperrt.");
                }
                _unlockedKey = masterKey;
                _isUnlocked = true;
            }
            await SyncTransaction.AfterCommitAsync(() => _attemptGate.ResetAsync(ProtectedAccess.Authenticator))
                .ConfigureAwait(false);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    /// <summary>
    /// Unlock with password
    /// </summary>
    public async Task<bool> UnlockWithPasswordAsync(string password)
    {
        var generation = LockGeneration;
        try
        {
            var accepted = await _attemptGate.RunPasswordAsync(ProtectedAccess.Authenticator, async () =>
            {
                // A cancelled check must return the gate's reserved attempt. False counts as a bad password.
                if (generation != LockGeneration) throw new OperationCanceledException();
                var valid = await UnlockWithPasswordCoreAsync(password, generation).ConfigureAwait(false);
                if (generation != LockGeneration) throw new OperationCanceledException();
                return valid;
            }).ConfigureAwait(false);
            if (accepted && generation == LockGeneration) await MaintainSnapshotAsync(default).ConfigureAwait(false);
            return accepted && generation == LockGeneration;
        }
        catch (OperationCanceledException) when (generation != LockGeneration)
        {
            return false;
        }
    }

    // The caller holds TotpService's snapshot lock. Never publish a key for a link read,
    // even briefly, and wait for the attempt counter to commit before exposing plaintext.
    internal async Task<bool> ReadSnapshotForLinkAsync(string? password, long generation,
        Func<byte[]?, byte[]?, Task<bool>> read, CancellationToken cancellationToken)
    {
        using var snapshot = new LinkSnapshot();

        void CheckRequest()
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (generation != LockGeneration) throw new OperationCanceledException();
        }

        async Task<bool> VerifyAsync()
        {
            CheckRequest();
            var valid = password is null
                ? await UnlockWithBiometricsCoreAsync(generation, cancellationToken, snapshot).ConfigureAwait(false)
                : await UnlockWithPasswordCoreAsync(password, generation, cancellationToken, snapshot).ConfigureAwait(false);
            CheckRequest(); // Cancellation must refund the gate's reserved attempt.
            return valid;
        }

        try
        {
            CheckRequest();
            var accepted = await (password is null
                ? _attemptGate.RunBiometricAsync(ProtectedAccess.Authenticator, VerifyAsync)
                : _attemptGate.RunPasswordAsync(ProtectedAccess.Authenticator, VerifyAsync)).ConfigureAwait(false);
            CheckRequest();
            return accepted && await read(snapshot.Plaintext, snapshot.Ciphertext).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (generation != LockGeneration && !cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    internal bool ReadIfCurrent(long generation, Action read, CancellationToken cancellationToken)
    {
        lock (_keyStateLock)
        {
            if (_lockGeneration != generation) return false;
            cancellationToken.ThrowIfCancellationRequested();
            read();
            return true;
        }
    }

    private sealed class LinkSnapshot : IDisposable
    {
        public byte[]? Plaintext { get; set; }
        public byte[]? Ciphertext { get; set; }
        public List<byte[]> TemporaryBuffers { get; } = [];

        public void Dispose()
        {
            if (Plaintext is not null) CryptographicOperations.ZeroMemory(Plaintext);
            if (Ciphertext is not null) CryptographicOperations.ZeroMemory(Ciphertext);
            foreach (var buffer in TemporaryBuffers) CryptographicOperations.ZeroMemory(buffer);
            TemporaryBuffers.Clear();
        }
    }

    private static async Task<byte[]?> UnwrapPasswordAsync(byte[] encryptedMasterKey, string password, LinkSnapshot? snapshot)
    {
        byte[]? decryptedKey;
        if (TotpKeyFileFormat.IsV2(encryptedMasterKey))
        {
            if (!TotpKeyFileFormat.TryDecrypt(encryptedMasterKey, password, out decryptedKey))
                return null;
        }
        else
        {
            // Read-only compatibility with key files created before V2.
            var saltBase64 = await SecureStorage.Default.GetAsync(PasswordSaltStorageKey);
            var verifierBase64 = await SecureStorage.Default.GetAsync(PasswordVerifierStorageKey);
            var iterationsStr = await SecureStorage.Default.GetAsync(PasswordIterationsStorageKey);
            if (string.IsNullOrEmpty(saltBase64) || string.IsNullOrEmpty(verifierBase64))
                return null;

            var salt = Convert.FromBase64String(saltBase64);
            snapshot?.TemporaryBuffers.Add(salt);
            var expectedVerifier = Convert.FromBase64String(verifierBase64);
            snapshot?.TemporaryBuffers.Add(expectedVerifier);
            if (salt.Length != SaltSizeBytes || expectedVerifier.Length != 32)
                return null;
            if (!int.TryParse(iterationsStr, out var iterations))
                iterations = Pbkdf2Iterations;
            if (iterations is < 10_000 or > 1_000_000)
                return null;

            var passwordDerivedKey = DeriveKeyFromPassword(password, salt, iterations);
            try
            {
                var actualVerifier = CreateVerifier(passwordDerivedKey);
                snapshot?.TemporaryBuffers.Add(actualVerifier);
                if (!CryptographicOperations.FixedTimeEquals(expectedVerifier, actualVerifier))
                    return null;
                decryptedKey = DecryptWithKey(encryptedMasterKey, passwordDerivedKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordDerivedKey);
            }
        }
        return decryptedKey;
    }

    internal async Task<byte[]?> ReadAutofillKeyAsync(byte[] appKey, string? password, byte[]? biometricKey,
        bool requireBinding, CancellationToken token)
    {
        if (!await HasPasswordAsync().ConfigureAwait(false))
            throw new InvalidOperationException("Bitte richte zuerst den Authenticator ein.");
        var file = await SecureFileService.ReadWithTemporaryKeyAsync(_keyFilePath, appKey, token).ConfigureAwait(false);
        try
        {
            var key = password is null ? biometricKey?.ToArray()
                : await UnwrapPasswordAsync(file, password, null).ConfigureAwait(false);
            if (key is null) return null;
            try
            {
                if (key.Length != 32) throw new InvalidDataException("Ungültiger Authenticator-Schlüssel.");
                if (requireBinding)
                {
                    var stored = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
                    if (!TotpBiometricKeyRecord.TryParse(stored, out var record) || record is null ||
                        !record.MatchesKeyFile(file) || !record.MatchesMasterKey(key))
                        throw new InvalidOperationException("Bitte richte die Biometrie für den Authenticator erneut ein.");
                }
                return key;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(key);
                throw;
            }
        }
        finally { CryptographicOperations.ZeroMemory(file); }
    }

    private async Task<bool> UnlockWithPasswordCoreAsync(string password, long generation,
        CancellationToken cancellationToken = default, LinkSnapshot? snapshot = null)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!await HasPasswordAsync().ConfigureAwait(false))
            {
                return false;
            }

            try
            {
                var encryptedMasterKey = await _secureFileService.ReadAllBytesAsync(_keyFilePath, cancellationToken);
                snapshot?.TemporaryBuffers.Add(encryptedMasterKey);
                var decryptedKey = await UnwrapPasswordAsync(encryptedMasterKey, password, snapshot).ConfigureAwait(false);

                if (decryptedKey is null || decryptedKey.Length != 32)
                {
                    if (decryptedKey is not null)
                        CryptographicOperations.ZeroMemory(decryptedKey);
                    return false;
                }
                try
                {
                    await VerifyDataFileAsync(decryptedKey, cancellationToken, snapshot).ConfigureAwait(false);
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(decryptedKey);
                    return false;
                }
                if (snapshot is not null)
                {
                    CryptographicOperations.ZeroMemory(decryptedKey);
                    return true;
                }
                lock (_keyStateLock)
                {
                    if (_lockGeneration != generation)
                    {
                        CryptographicOperations.ZeroMemory(decryptedKey);
                        return false;
                    }
                    if (_unlockedKey is not null) CryptographicOperations.ZeroMemory(_unlockedKey);
                    _unlockedKey = decryptedKey;
                    _isUnlocked = true;
                    return true;
                }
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

    public async Task<bool> UnlockWithBiometricsAsync(CancellationToken cancellationToken = default) =>
        await UnlockWithBiometricsDetailedAsync(cancellationToken).ConfigureAwait(false) is null;

    public async Task<BiometricAuthOutcome?> UnlockWithBiometricsDetailedAsync(CancellationToken cancellationToken = default)
    {
        var generation = LockGeneration;
        var outcome = await _attemptGate.RunBiometricDetailedAsync(ProtectedAccess.Authenticator,
            () => UnlockWithBiometricsCoreAsync(generation, cancellationToken)).ConfigureAwait(false);
        if (outcome is not null) return outcome;
        if (generation != LockGeneration) return BiometricAuthOutcome.Cancelled;
        await MaintainSnapshotAsync(cancellationToken).ConfigureAwait(false);
        return generation == LockGeneration ? null : BiometricAuthOutcome.Cancelled;
    }

    // Run after releasing the attempt gate. A scoped link read can hold the snapshot lock while waiting for it.
    private async Task MaintainSnapshotAsync(CancellationToken token)
    {
        if (OnOpened is not { } opened) return;
        try { await opened(token).ConfigureAwait(false); }
        catch
        {
            Lock();
            throw;
        }
    }

    private async Task<bool> UnlockWithBiometricsCoreAsync(long generation, CancellationToken cancellationToken,
        LinkSnapshot? snapshot = null)
    {
        void CheckRequest()
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (generation != LockGeneration) throw new OperationCanceledException();
        }

        CheckRequest();
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!await HasPasswordAsync().ConfigureAwait(false)) return false;
            var stored = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
            if (stored is null) return false;
            if (!TotpBiometricKeyRecord.TryParse(stored, out var record) || record is null)
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der gespeicherte Biometrieschlüssel ist beschädigt.");

            var keyFile = await _secureFileService.ReadAllBytesAsync(_keyFilePath, cancellationToken).ConfigureAwait(false);
            snapshot?.TemporaryBuffers.Add(keyFile);
            CheckRequest();
            if (keyFile.Length == 0) return false;
            if (!record.MatchesKeyFile(keyFile))
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der Biometrieschlüssel passt nicht mehr zur Authenticator-Schlüsseldatei.");

            byte[]? key = null;
            try
            {
                var encryptedKey = Convert.FromBase64String(record.EncryptedKey);
                snapshot?.TemporaryBuffers.Add(encryptedKey);
                key = await _biometricService.DecryptAsync(encryptedKey, cancellationToken)
                    .ConfigureAwait(false);
                CheckRequest();
                if (!record.MatchesMasterKey(key))
                    throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                        "Der biometrisch entschlüsselte Schlüssel passt nicht zum Authenticator.");
                await VerifyDataFileAsync(key, cancellationToken, snapshot).ConfigureAwait(false);
                if (snapshot is not null) return true;

                lock (_keyStateLock)
                {
                    CheckRequest();
                    if (_unlockedKey is not null) CryptographicOperations.ZeroMemory(_unlockedKey);
                    _unlockedKey = key;
                    key = null;
                    _isUnlocked = true;
                    return true;
                }
            }
            catch (BiometricAuthenticationException) when (generation != LockGeneration || cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException();
            }
            finally
            {
                if (key is not null) CryptographicOperations.ZeroMemory(key);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task SetBiometricUnlockAsync(bool enabled, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!enabled)
            {
                CredentialsChanging?.Invoke();
                SecureStorage.Default.Remove(BiometricKeyStorageKey);
                return;
            }

            if (!await _biometricService.IsAvailableAsync(cancellationToken).ConfigureAwait(false))
                throw new InvalidOperationException("Biometrische Anmeldung ist auf diesem Gerät nicht verfügbar.");

            byte[] key;
            long generation;
            lock (_keyStateLock)
            {
                if (!_isUnlocked || _unlockedKey is null)
                    throw new InvalidOperationException("Der Authenticator ist gesperrt.");
                generation = _lockGeneration;
                key = _unlockedKey.ToArray();
            }

            try
            {
                var keyFile = await _secureFileService.ReadAllBytesAsync(_keyFilePath, cancellationToken).ConfigureAwait(false);
                if (keyFile.Length == 0)
                    throw new InvalidDataException("Der Authenticator-Schlüssel fehlt.");
                cancellationToken.ThrowIfCancellationRequested();
                var encrypted = await _biometricService.EncryptAsync(key, cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                var record = TotpBiometricKeyRecord.Create(encrypted, keyFile, key);
                EnsureStillUnlocked(key, generation);
                CredentialsChanging?.Invoke();
                await SecureStorage.Default.SetAsync(BiometricKeyStorageKey, record.Serialize()).ConfigureAwait(false);
                try { EnsureStillUnlocked(key, generation); }
                catch
                {
                    SecureStorage.Default.Remove(BiometricKeyStorageKey);
                    throw;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    /// <summary>
    /// Change password
    /// </summary>
    public async Task ChangePasswordAsync(string oldPassword, string newPassword)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!await UnlockWithPasswordAsync(oldPassword))
            {
                throw new InvalidOperationException("Falsches Passwort.");
            }

            NewPasswordPolicy.Validate(newPassword, nameof(newPassword));

            var masterKey = GetUnlockedKey();
            byte[] encryptedMasterKey;
            TotpBiometricKeyRecord? biometricRecord = null;
            try
            {
                encryptedMasterKey = TotpKeyFileFormat.Encrypt(masterKey, newPassword);
                var stored = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
                if (TotpBiometricKeyRecord.TryParse(stored, out var record) && record is not null &&
                    record.MatchesMasterKey(masterKey))
                    biometricRecord = record;
            }
            finally { CryptographicOperations.ZeroMemory(masterKey); }
            CredentialsChanging?.Invoke();
            await _secureFileService.WriteAllBytesAsync(_keyFilePath, encryptedMasterKey);
            if (biometricRecord is not null)
            {
                try
                {
                    biometricRecord.RebindKeyFile(encryptedMasterKey);
                    await SecureStorage.Default.SetAsync(BiometricKeyStorageKey, biometricRecord.Serialize()).ConfigureAwait(false);
                }
                catch
                {
                    // The password change is committed; stale biometric access must fail closed.
                    SecureStorage.Default.Remove(BiometricKeyStorageKey);
                }
            }
            // Legacy metadata is no longer needed. The V2 file remains usable even
            // if the process stops before these removals finish.
            try
            {
                SecureStorage.Default.Remove(PasswordSaltStorageKey);
                SecureStorage.Default.Remove(PasswordVerifierStorageKey);
                SecureStorage.Default.Remove(PasswordIterationsStorageKey);
            }
            catch
            {
                // Cleanup failure does not invalidate the already committed V2 key file.
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    /// <summary>
    /// Lock the service
    /// </summary>
    public void Lock()
    {
        lock (_keyStateLock)
        {
            _lockGeneration++;
            if (_unlockedKey != null) CryptographicOperations.ZeroMemory(_unlockedKey);
            _unlockedKey = null;
            _isUnlocked = false;
        }
        Locked?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Locked;

    internal long LockGeneration { get { lock (_keyStateLock) return _lockGeneration; } }

    /// <summary>
    /// Reset the service by deleting all stored data and passwords
    /// </summary>
    public async Task ResetAsync()
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            // Lock first
            CredentialsChanging?.Invoke();
            Lock();

            _secureFileService.Delete(_keyFilePath);

            // Clear password preferences and metadata
            SecureStorage.Default.Remove(BiometricKeyStorageKey);
            SecureStorage.Default.Remove(PasswordSaltStorageKey);
            SecureStorage.Default.Remove(PasswordVerifierStorageKey);
            SecureStorage.Default.Remove(PasswordIterationsStorageKey);
            await _attemptGate.ResetAsync(ProtectedAccess.Authenticator).ConfigureAwait(false);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    /// <summary>
    /// Get the unlocked key for encryption/decryption
    /// </summary>
    public byte[] GetUnlockedKey()
    {
        lock (_keyStateLock)
        {
            if (!_isUnlocked || _unlockedKey == null)
                throw new InvalidOperationException("Der Authenticator ist gesperrt.");
            return _unlockedKey.ToArray();
        }
    }

    /// <summary>
    /// Encrypt data with the master key
    /// </summary>
    public byte[] Encrypt(byte[] plaintext)
    {
        var key = GetUnlockedKey();
        try { return EncryptWithKey(plaintext, key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>
    /// Decrypt data with the master key
    /// </summary>
    public byte[] Decrypt(byte[] ciphertext)
    {
        var key = GetUnlockedKey();
        try { return DecryptWithKey(ciphertext, key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private void EnsureStillUnlocked(byte[] key, long generation)
    {
        lock (_keyStateLock)
        {
            if (!_isUnlocked || _unlockedKey is null || _lockGeneration != generation ||
                !CryptographicOperations.FixedTimeEquals(_unlockedKey, key))
                throw new OperationCanceledException("Der Authenticator wurde während der Biometrie-Einrichtung gesperrt.");
        }
    }

    private async Task VerifyDataFileAsync(byte[] key, CancellationToken cancellationToken, LinkSnapshot? snapshot)
    {
        if (!SyncTransaction.Exists(_dataFilePath)) return;
        var encrypted = await SyncTransaction.ReadAsync(_dataFilePath, cancellationToken).ConfigureAwait(false);
        if (snapshot is not null) snapshot.Ciphertext = encrypted;
        byte[]? plain = DecryptWithKey(encrypted, key);
        try
        {
            if (plain.Length == 0)
                throw new InvalidDataException("Die Authenticator-Datei enthält keinen gültigen Snapshot.");
            if (snapshot is not null)
            {
                snapshot.Plaintext = plain;
                plain = null; // LinkSnapshot now owns and clears the buffer.
            }
        }
        finally
        {
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }

    #region Private Helpers

    /// <summary>
    /// Derive key from password using PBKDF2 with user-specific salt
    /// </summary>
    private static byte[] DeriveKeyFromPassword(string password, byte[] salt, int iterations = Pbkdf2Iterations)
    {
        const int keySize = 32; // 256 bits
        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
        return pbkdf2.GetBytes(keySize);
    }

    /// <summary>
    /// Create a verifier hash from a key (for password verification)
    /// </summary>
    private static byte[] CreateVerifier(byte[] key)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(key);
    }

    private static byte[] EncryptWithKey(byte[] plaintext, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[TagLength];

        using var aes = new AesGcm(key, tag.Length);
        aes.Encrypt(nonce, plaintext, cipher, tag);

        var result = new byte[KeyFileHeader.Length + nonce.Length + cipher.Length + tag.Length];
        Buffer.BlockCopy(KeyFileHeader, 0, result, 0, KeyFileHeader.Length);
        Buffer.BlockCopy(nonce, 0, result, KeyFileHeader.Length, nonce.Length);
        Buffer.BlockCopy(cipher, 0, result, KeyFileHeader.Length + nonce.Length, cipher.Length);
        Buffer.BlockCopy(tag, 0, result, KeyFileHeader.Length + nonce.Length + cipher.Length, tag.Length);

        return result;
    }

    internal static byte[] DecryptWithKey(byte[] data, byte[] key)
    {
        if (HasKeyFileHeader(data))
        {
            return DecryptWithAead(data, key);
        }

        // If no header, assume corrupt or legacy (which we no longer support)
        throw new InvalidOperationException("Veraltetes Format oder beschädigte Datei.");
    }

    private static bool HasKeyFileHeader(byte[] data)
    {
        if (data.Length < KeyFileHeader.Length)
        {
            return false;
        }

        for (var i = 0; i < KeyFileHeader.Length; i++)
        {
            if (data[i] != KeyFileHeader[i])
            {
                return false;
            }
        }

        return true;
    }

    private static byte[] DecryptWithAead(byte[] data, byte[] key)
    {
        if (data.Length < KeyFileHeader.Length + NonceLength + TagLength)
        {
            throw new InvalidOperationException("Ungültiges verschlüsseltes Format.");
        }

        var cipherLength = data.Length - KeyFileHeader.Length - NonceLength - TagLength;
        if (cipherLength < 0)
        {
            throw new InvalidOperationException("Ungültiges verschlüsseltes Format.");
        }

        var nonce = new byte[NonceLength];
        var cipher = new byte[cipherLength];
        var tag = new byte[TagLength];

        try
        {
            Buffer.BlockCopy(data, KeyFileHeader.Length, nonce, 0, nonce.Length);
            Buffer.BlockCopy(data, KeyFileHeader.Length + nonce.Length, cipher, 0, cipher.Length);
            Buffer.BlockCopy(data, KeyFileHeader.Length + nonce.Length + cipher.Length, tag, 0, tag.Length);

            var plain = new byte[cipherLength];
            try
            {
                using var aes = new AesGcm(key, tag.Length);
                aes.Decrypt(nonce, cipher, tag, plain);
                return plain;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plain);
                throw;
            }
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException("Entschlüsselung fehlgeschlagen.", ex);
        }
        finally
        {
            Array.Clear(nonce);
            Array.Clear(cipher);
            Array.Clear(tag);
        }
    }

    #endregion
}
