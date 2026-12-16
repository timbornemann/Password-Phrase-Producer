using PasswordPhraseProducer.Updates;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Storage;
using Microsoft.Maui.ApplicationModel;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.Vault;

public static class VaultMessages
{
    public const string EntriesChanged = nameof(EntriesChanged);
}

public class PasswordVaultService
{
    private const string VaultFileName = "vault.json.enc";
    internal const string PasswordSaltStorageKey = "PasswordVaultMasterPasswordSalt";
    internal const string PasswordVerifierStorageKey = "PasswordVaultMasterPasswordVerifier";
    internal const string PasswordIterationsStorageKey = "PasswordVaultMasterPasswordIterations";
    internal const string BiometricKeyStorageKey = "PasswordVaultBiometricKey_V2";

    private const int KeySizeBytes = 32;
    private const int SaltSizeBytes = 16;
    private const int Pbkdf2Iterations = 600_000;
    private const int LegacyPbkdf2Iterations = 200_000;
    private const int VaultFileFormatVersion = 2;

    private const string LastEntryCountStorageKey = "PasswordVaultLastEntryCount";

    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private readonly JsonSerializerOptions _jsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly IBiometricAuthenticationService _biometricService;
    private readonly IUnlockAttemptGate _attemptGate;
    private readonly Services.Storage.ISecureFileService _secureFileService;
    private readonly VaultMergeService _vaultMergeService;
    private readonly Services.Synchronization.ISynchronizationService _syncService;
    private readonly string _vaultFilePath;
    private readonly object _keyStateLock = new();
    private long _lockGeneration;
    private byte[]? _encryptionKey;
    private PasswordMetadata? _activePasswordMetadata;

    public PasswordVaultService(
        IBiometricAuthenticationService biometricService,
        Services.Storage.ISecureFileService secureFileService,
        VaultMergeService vaultMergeService,
        Services.Synchronization.ISynchronizationService syncService,
        IUnlockAttemptGate? attemptGate = null)
    {
        _biometricService = biometricService;
        _secureFileService = secureFileService;
        _vaultMergeService = vaultMergeService;
        _syncService = syncService;
        _attemptGate = attemptGate ?? new UnlockAttemptGate(new SecureUnlockAttemptStore());
        _attemptGate.LockedOut += access => { if (access == ProtectedAccess.PasswordVault) Lock(); };
        _vaultFilePath = Path.Combine(FileSystem.AppDataDirectory, VaultFileName);
    }

    public bool IsUnlocked { get { lock (_keyStateLock) return _encryptionKey is not null; } }

    public event EventHandler? Locked;
    internal event Action? CredentialsChanging;
    internal event Action<IList<PasswordVaultEntry>>? SnapshotSaved;

    public async Task<bool> HasMasterPasswordAsync(CancellationToken cancellationToken = default)
    {
        var metadata = await GetPasswordMetadataAsync(cancellationToken).ConfigureAwait(false);
        return !string.IsNullOrEmpty(metadata.Salt);
    }

    public async Task<bool> HasBiometricKeyAsync(CancellationToken cancellationToken = default)
    {
        var stored = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(stored))
        {
            return true;
        }
        return false;
    }

    public void Lock()
    {
        lock (_keyStateLock)
        {
            _lockGeneration++;
            if (_encryptionKey is not null) CryptographicOperations.ZeroMemory(_encryptionKey);
            _encryptionKey = null;
            _activePasswordMetadata = null;
        }
        Locked?.Invoke(this, EventArgs.Empty);
    }

    public async Task SetMasterPasswordAsync(string password, bool enableBiometrics, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        long generation;
        lock (_keyStateLock) generation = _lockGeneration;
        try
        {
            NewPasswordPolicy.Validate(password, nameof(password));

            StartupDataGuard.RequireNewStore(_vaultFilePath);
            CredentialsChanging?.Invoke();

            var salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
            var key = DeriveKey(password, salt, Pbkdf2Iterations);
            var verifier = CreateVerifier(key);

            await SecureStorage.Default.SetAsync(PasswordSaltStorageKey, Convert.ToBase64String(salt)).ConfigureAwait(false);
            await SecureStorage.Default.SetAsync(PasswordVerifierStorageKey, Convert.ToBase64String(verifier)).ConfigureAwait(false);
            await SetStoredPbkdf2IterationsAsync(Pbkdf2Iterations).ConfigureAwait(false);

            lock (_keyStateLock)
            {
                if (_lockGeneration != generation)
                {
                    CryptographicOperations.ZeroMemory(key);
                    throw new OperationCanceledException("Der Tresor wurde während der Einrichtung gesperrt.");
                }
                _encryptionKey = key;
                _activePasswordMetadata = new PasswordMetadata(Convert.ToBase64String(salt), Convert.ToBase64String(verifier), Pbkdf2Iterations);
            }
            UpdateStoredEntryCount(0);
            await _attemptGate.ResetAsync(ProtectedAccess.PasswordVault).ConfigureAwait(false);

            if (enableBiometrics)
            {
                 await SetBiometricUnlockAsync(true, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                SecureStorage.Default.Remove(BiometricKeyStorageKey);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public Task<bool> UnlockAsync(string password, CancellationToken cancellationToken = default)
        => RunPasswordUnlockAsync(password, syncAfterUnlock: true, cancellationToken);

    public Task<bool> UnlockWithoutSyncAsync(string password, CancellationToken cancellationToken = default)
        => RunPasswordUnlockAsync(password, syncAfterUnlock: false, cancellationToken);

    private long LockGeneration { get { lock (_keyStateLock) return _lockGeneration; } }

    private async Task<bool> RunPasswordUnlockAsync(string password, bool syncAfterUnlock, CancellationToken cancellationToken)
    {
        var generation = LockGeneration;
        cancellationToken.ThrowIfCancellationRequested();
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            var accepted = await _attemptGate.RunPasswordAsync(ProtectedAccess.PasswordVault, async () =>
            {
                // Checks can wait behind earlier attempts. Cancel inside the gate to refund the reservation.
                cancellationToken.ThrowIfCancellationRequested();
                if (generation != LockGeneration) throw new OperationCanceledException();
                var valid = await UnlockInternalAsync(password, syncAfterUnlock, generation, cancellationToken).ConfigureAwait(false);
                if (generation != LockGeneration) throw new OperationCanceledException();
                if (!valid) cancellationToken.ThrowIfCancellationRequested();
                return valid;
            }).ConfigureAwait(false);
            return accepted && generation == LockGeneration;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && generation != LockGeneration)
        {
            return false;
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private async Task<bool> UnlockInternalAsync(string password, bool syncAfterUnlock, long generation,
        CancellationToken cancellationToken)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        byte[]? key = null;
        var acceptedKey = false;
        try
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(password);

            var storedMetadata = await GetPasswordMetadataAsync(cancellationToken).ConfigureAwait(false);
            var vaultFile = await ReadVaultFileAsync(cancellationToken).ConfigureAwait(false);
            var fileMetadata = !string.IsNullOrWhiteSpace(vaultFile.PasswordSalt) &&
                               !string.IsNullOrWhiteSpace(vaultFile.PasswordVerifier)
                ? new PasswordMetadata(vaultFile.PasswordSalt, vaultFile.PasswordVerifier,
                    vaultFile.Pbkdf2Iterations.GetValueOrDefault(LegacyPbkdf2Iterations))
                : null;

            key = DeriveVerifiedKey(password, storedMetadata, fileMetadata, vaultFile, out var selectedMetadata);

            if (key is null || selectedMetadata is null) return false;
            cancellationToken.ThrowIfCancellationRequested();
            if (generation != LockGeneration) return false;

            // The file and OS secure store can be out of step after an interrupted rotation.
            // Repair the self-contained file first; it remains recoverable if this process stops.
            if (vaultFile.RawContent.Length > 0 && fileMetadata != selectedMetadata)
            {
                var repaired = await CreateVaultFileContentAsync(vaultFile.Cipher, cancellationToken, selectedMetadata)
                    .ConfigureAwait(false);
                await WriteVaultFileInternalAsync(repaired.RawContent, cancellationToken).ConfigureAwait(false);
            }
            if (storedMetadata != selectedMetadata)
            {
                CredentialsChanging?.Invoke();
                await SecureStorage.Default.SetAsync(PasswordSaltStorageKey, selectedMetadata.Salt!).ConfigureAwait(false);
                await SecureStorage.Default.SetAsync(PasswordVerifierStorageKey, selectedMetadata.Verifier!).ConfigureAwait(false);
                await SetStoredPbkdf2IterationsAsync(selectedMetadata.Iterations).ConfigureAwait(false);
                SecureStorage.Default.Remove(BiometricKeyStorageKey);
            }

            lock (_keyStateLock)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_lockGeneration != generation) return false;
                if (_encryptionKey is not null) CryptographicOperations.ZeroMemory(_encryptionKey);
                _encryptionKey = key;
                key = null;
                acceptedKey = true;
                _activePasswordMetadata = selectedMetadata;
            }

            if (syncAfterUnlock && await _syncService.IsConfiguredAsync().ConfigureAwait(false))
            {
                await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                    var isReadOnlySync = await IsReadOnlySyncAsync().ConfigureAwait(false);
                    if (isReadOnlySync)
                    {
                        await MergeFromSyncReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await _syncService.SyncPasswordVaultAsync(entries, cancellationToken).ConfigureAwait(false);
                    }
                    Preferences.Set("PasswordVaultLastSync", DateTime.Now);
                    await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false); // Save merged changes
                }
                catch (Exception)
                {
                    // Sync failed (e.g. network issue), but we should still allow unlock with local data
                    // Ideally log this or show toast? For now, we swallow to not block access.
                    // Could call MessagingCenter to warn user.
                }
                finally
                {
                    _syncLock.Release();
                }
                MessagingCenter.Send(this, VaultMessages.EntriesChanged);
            }

            cancellationToken.ThrowIfCancellationRequested();
            return true;
        }
        catch
        {
            if (acceptedKey) Lock();
            dataOperation.Failed();
            throw;
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    public async Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, bool enableBiometrics, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        long generation;
        lock (_keyStateLock) generation = _lockGeneration;
        try
        {
            EnsureUnlocked();
            if (!await _attemptGate.RunPasswordAsync(ProtectedAccess.PasswordVault, () =>
                {
                    try { VerifyCurrentMasterPassword(currentPassword); return Task.FromResult(true); }
                    catch (UnauthorizedAccessException) { return Task.FromResult(false); }
                }).ConfigureAwait(false))
                throw new UnauthorizedAccessException("Das aktuelle Master-Passwort ist falsch oder der Tresor ist gesperrt.");
            NewPasswordPolicy.Validate(newPassword, nameof(newPassword));

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);

                var newSalt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
                byte[]? newKey = DeriveKey(newPassword, newSalt, Pbkdf2Iterations);
                var newVerifier = CreateVerifier(newKey);
                var newMetadata = new PasswordMetadata(Convert.ToBase64String(newSalt), Convert.ToBase64String(newVerifier), Pbkdf2Iterations);

                try
                {
                    CredentialsChanging?.Invoke();
                    await SaveEntriesInternalAsync(entries, cancellationToken, newMetadata, newKey)
                        .ConfigureAwait(false);
                    lock (_keyStateLock)
                    {
                        if (_lockGeneration == generation && _encryptionKey is not null)
                        {
                            CryptographicOperations.ZeroMemory(_encryptionKey);
                            _encryptionKey = newKey;
                            _activePasswordMetadata = newMetadata;
                            newKey = null;
                        }
                    }

                    await SecureStorage.Default.SetAsync(PasswordSaltStorageKey, Convert.ToBase64String(newSalt)).ConfigureAwait(false);
                    await SecureStorage.Default.SetAsync(PasswordVerifierStorageKey, Convert.ToBase64String(newVerifier)).ConfigureAwait(false);
                    await SetStoredPbkdf2IterationsAsync(Pbkdf2Iterations).ConfigureAwait(false);

                    if (enableBiometrics && IsUnlocked)
                        await SetBiometricUnlockAsync(true, cancellationToken).ConfigureAwait(false);
                    else
                        SecureStorage.Default.Remove(BiometricKeyStorageKey);
                }
                finally
                {
                    if (newKey is not null) CryptographicOperations.ZeroMemory(newKey);
                }
            }
            finally
            {
                _syncLock.Release();
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public Task<bool> TryUnlockWithStoredKeyAsync(CancellationToken cancellationToken = default) =>
        TryUnlockWithStoredKeyAsync(syncAfterUnlock: true, cancellationToken);

    public Task<bool> TryUnlockWithStoredKeyWithoutSyncAsync(CancellationToken cancellationToken = default) =>
        TryUnlockWithStoredKeyAsync(syncAfterUnlock: false, cancellationToken);

    private Task<bool> TryUnlockWithStoredKeyAsync(bool syncAfterUnlock, CancellationToken cancellationToken)
    {
        long generation;
        lock (_keyStateLock) generation = _lockGeneration;
        return _attemptGate.RunBiometricAsync(ProtectedAccess.PasswordVault,
            () => TryUnlockWithStoredKeyCoreAsync(generation, syncAfterUnlock, cancellationToken));
    }

    private async Task<bool> TryUnlockWithStoredKeyCoreAsync(long generation, bool syncAfterUnlock, CancellationToken cancellationToken)
    {
        lock (_keyStateLock)
            if (_lockGeneration != generation || cancellationToken.IsCancellationRequested) return false;
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            var storedKeyBase64 = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
            var metadata = await GetPasswordMetadataAsync(cancellationToken).ConfigureAwait(false);

            if (string.IsNullOrEmpty(storedKeyBase64) || string.IsNullOrEmpty(metadata.Verifier))
            {
                return false;
            }

            byte[]? key = null;
            var acceptedKey = false;
            try
            {
                var encryptedKey = Convert.FromBase64String(storedKeyBase64);
                key = await _biometricService.DecryptAsync(encryptedKey, cancellationToken).ConfigureAwait(false);
                if (cancellationToken.IsCancellationRequested) return false;

                var expectedVerifier = Convert.FromBase64String(metadata.Verifier);
                var actualVerifier = CreateVerifier(key);

                if (!CryptographicOperations.FixedTimeEquals(expectedVerifier, actualVerifier))
                {
                    CredentialsChanging?.Invoke();
                    SecureStorage.Default.Remove(BiometricKeyStorageKey);
                    return false;
                }

                var vaultFile = await ReadVaultFileAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    if (vaultFile.Cipher.Length > 0)
                        Array.Clear(DecryptWithKey(vaultFile.Cipher, key));
                }
                catch (CryptographicException)
                {
                    CredentialsChanging?.Invoke();
                    SecureStorage.Default.Remove(BiometricKeyStorageKey);
                    return false;
                }
                if (vaultFile.RawContent.Length > 0 &&
                    (vaultFile.PasswordSalt != metadata.Salt || vaultFile.PasswordVerifier != metadata.Verifier ||
                     vaultFile.Pbkdf2Iterations != metadata.Iterations))
                {
                    var repaired = await CreateVaultFileContentAsync(vaultFile.Cipher, cancellationToken, metadata)
                        .ConfigureAwait(false);
                    await WriteVaultFileInternalAsync(repaired.RawContent, cancellationToken).ConfigureAwait(false);
                }

                lock (_keyStateLock)
                {
                    if (_lockGeneration != generation || cancellationToken.IsCancellationRequested)
                    {
                        return false;
                    }
                    if (_encryptionKey is not null) CryptographicOperations.ZeroMemory(_encryptionKey);
                    _encryptionKey = key;
                    key = null;
                    acceptedKey = true;
                    _activePasswordMetadata = metadata;
                }

                if (syncAfterUnlock && await _syncService.IsConfiguredAsync().ConfigureAwait(false))
                {
                    await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                    try
                    {
                        var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                        var isReadOnlySync = await IsReadOnlySyncAsync().ConfigureAwait(false);
                        if (isReadOnlySync)
                        {
                            await MergeFromSyncReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                        }
                        else
                        {
                            await _syncService.SyncPasswordVaultAsync(entries, cancellationToken).ConfigureAwait(false);
                        }
                        Preferences.Set("PasswordVaultLastSync", DateTime.Now);
                        await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        // Log sync error but don't fail unlock
                        System.Diagnostics.Debug.WriteLine($"Sync failed on unlock: {ex}");
                    }
                    finally
                    {
                        _syncLock.Release();
                    }
                    MessagingCenter.Send(this, VaultMessages.EntriesChanged);
                }

                return true;
            }
            catch (UnauthorizedAccessException)
            {
                if (acceptedKey) Lock();
                throw;
            }
            catch (Exception)
            {
                if (acceptedKey) Lock();
                 return false;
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
        long generation;
        lock (_keyStateLock) generation = _lockGeneration;
        try
        {
            if (!IsUnlocked)
            {
                throw new InvalidOperationException("Der Passwort Tresor ist gesperrt.");
            }

            CredentialsChanging?.Invoke();
            if (enabled)
            {
                var key = GetUnlockedKey();
                try
                {
                    var encrypted = await _biometricService.EncryptAsync(key, cancellationToken).ConfigureAwait(false);
                    bool stillActive;
                    lock (_keyStateLock)
                        stillActive = _lockGeneration == generation && _encryptionKey is not null &&
                                      CryptographicOperations.FixedTimeEquals(_encryptionKey, key);
                    if (!stillActive)
                    {
                        SecureStorage.Default.Remove(BiometricKeyStorageKey);
                        throw new OperationCanceledException("Der Tresor wurde während der Biometrie-Einrichtung gesperrt.");
                    }
                    await SecureStorage.Default.SetAsync(BiometricKeyStorageKey, Convert.ToBase64String(encrypted)).ConfigureAwait(false);
                    lock (_keyStateLock)
                        stillActive = _lockGeneration == generation && _encryptionKey is not null &&
                                      CryptographicOperations.FixedTimeEquals(_encryptionKey, key);
                    if (!stillActive)
                    {
                        SecureStorage.Default.Remove(BiometricKeyStorageKey);
                        throw new OperationCanceledException("Der Tresor wurde während der Biometrie-Einrichtung gesperrt.");
                    }
                }
                catch
                {
                     SecureStorage.Default.Remove(BiometricKeyStorageKey);
                     throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
            else
            {
                SecureStorage.Default.Remove(BiometricKeyStorageKey);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task<IReadOnlyList<PasswordVaultEntry>> GetEntriesAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            EnsureUnlocked();
            long generation;
            lock (_keyStateLock) generation = _lockGeneration;

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                if (entries.Any(e => !e.IsDeleted && e.AuthenticatorEntryId.HasValue))
                    entries = await RemoveDeletedAuthenticatorLinksAsync(entries, generation, cancellationToken).ConfigureAwait(false);
                var visibleEntries = entries
                    .Where(e => !e.IsDeleted) // Filter out soft-deleted items
                    .OrderBy(e => e.DisplayCategory, StringComparer.CurrentCultureIgnoreCase)
                    .ThenBy(e => e.Label, StringComparer.CurrentCultureIgnoreCase)
                    .ToList();
                lock (_keyStateLock)
                    return _lockGeneration == generation && _encryptionKey is not null
                        ? visibleEntries : Array.Empty<PasswordVaultEntry>();
            }
            finally
            {
                _syncLock.Release();
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    // Keep password data inside the vault while validating an approval request.
    internal async Task<bool> HasAuthenticatorLinkAsync(Guid passwordId, Guid accountId, CancellationToken token)
    {
        var entries = await GetEntriesAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return entries.Any(p => p.Id == passwordId && p.AuthenticatorEntryId == accountId);
    }

    // Called under _syncLock. A missing or locked Authenticator is never evidence of deletion.
    private async Task<List<PasswordVaultEntry>> RemoveDeletedAuthenticatorLinksAsync(
        List<PasswordVaultEntry> entries, long generation, CancellationToken cancellationToken)
    {
        var saving = false;
        try
        {
            var directory = Path.GetDirectoryName(_vaultFilePath)!;
            var deleted = await TotpDeletionIndex.ReadCurrentAsync(_secureFileService, directory, cancellationToken)
                .ConfigureAwait(false);
            if (deleted is null || generation != LockGeneration) return entries;
            var candidates = entries.Where(e => !e.IsDeleted && e.AuthenticatorEntryId is Guid id && deleted.ContainsKey(id))
                .Select(e => (e.Id, e.AuthenticatorEntryId)).ToHashSet();
            if (candidates.Count == 0) return entries;

            var refreshed = new List<PasswordVaultEntry>(entries);
            var hasSync = await _syncService.HasConfigurationAsync().ConfigureAwait(false);
            var readOnly = false;
            if (hasSync)
            {
                // Postpone an automatic edit while offline rather than superseding a newer assignment.
                if (!await _syncService.IsConfiguredAsync().ConfigureAwait(false)) return entries;
                readOnly = await IsReadOnlySyncAsync().ConfigureAwait(false);
                await MergeFromSyncReadOnlyAsync(refreshed, cancellationToken).ConfigureAwait(false);
                var current = await TotpDeletionIndex.ReadCurrentAsync(_secureFileService, directory, cancellationToken)
                    .ConfigureAwait(false);
                if (current is null) return entries;
                candidates.RemoveWhere(pair => pair.AuthenticatorEntryId is not Guid id ||
                    !current.TryGetValue(id, out var revision) || revision != deleted[id]);
            }

            var changed = false;
            for (var i = 0; i < refreshed.Count; i++)
            {
                var entry = refreshed[i];
                if (entry.IsDeleted || !candidates.Contains((entry.Id, entry.AuthenticatorEntryId))) continue;
                var edit = entry.Clone();
                edit.AuthenticatorEntryId = null;
                edit.BackupCodeUsageBaseModifiedAt = null;
                if (!string.IsNullOrEmpty(edit.Password))
                    edit.PasswordChangedAt = PasswordAgePolicy.LastKnownChange(entry);
                edit.ModifiedAt = VaultMergeService.NextRevision(entry.ModifiedAt);
                refreshed[i] = edit;
                changed = true;
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (generation != LockGeneration) return entries;
            saving = true;
            if (changed)
                await SaveChangesAsync(refreshed, hasSync, readOnly, cancellationToken).ConfigureAwait(false);
            else if (hasSync && !Services.Synchronization.PasswordEntrySetComparer.AreEquivalent(entries, refreshed))
                await SaveEntriesInternalAsync(refreshed, cancellationToken).ConfigureAwait(false);
            return refreshed;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Authenticator-Verknüpfungen: {ex.GetType().Name}");
            // A save may already have committed locally before the provider failed.
            if (saving && generation == LockGeneration)
                return await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
            return entries;
        }
    }

    public Task<PasswordVaultEntry> AddOrUpdateEntryAsync(PasswordVaultEntry entry, CancellationToken cancellationToken = default,
        DateTimeOffset? expectedModifiedAt = null, bool confirmPasswordChange = false)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return MutateEntryAsync(entry.Id, expectedModifiedAt, current =>
        {
            // The editor can explicitly confirm a change while saving. Validate the original
            // passwords first, then promote under the same revision check and persistence lock.
            if (current is not null && ((!string.IsNullOrEmpty(current.Password) && entry.Password != current.Password) || entry.PreviousPassword != current.PreviousPassword))
                throw new InvalidOperationException("Bitte übernimm das neue Passwort mit der Bestätigung des Passwortwechsels.");
            return confirmPasswordChange
                ? PasswordChangeWorkflow.Apply(entry, PasswordChangeAction.Confirm)
                : entry.Clone();
        }, cancellationToken);
    }

    public Task<PasswordVaultEntry> ApplyPasswordChangeAsync(Guid id, DateTimeOffset expectedModifiedAt,
        PasswordChangeAction action, CancellationToken cancellationToken = default)
        => MutateEntryAsync(id, expectedModifiedAt, current =>
            PasswordChangeWorkflow.Apply(current ?? throw new VaultEntryConflictException(), action), cancellationToken);

    public Task<PasswordVaultEntry> SetBackupCodeUsedAsync(PasswordVaultEntry snapshot,
        int index, bool used, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if ((uint)index >= (uint)snapshot.BackupCodes.Length) throw new VaultEntryConflictException();
        var expectedCode = snapshot.BackupCodes[index];
        var expectedList = snapshot.BackupCodesReplacedAt;
        var expectedUse = snapshot.BackupCodeUses.ElementAtOrDefault(index);
        return MutateEntryAsync(snapshot.Id, snapshot.ModifiedAt, current =>
        {
            // Independent merges can produce the same timestamp for different lists.
            if (current is null || current.BackupCodesReplacedAt != expectedList ||
                current.BackupCodes.ElementAtOrDefault(index) != expectedCode ||
                current.BackupCodeUses.ElementAtOrDefault(index) != expectedUse)
                throw new VaultEntryConflictException();
            var edit = current.Clone();
            edit.SetBackupCodeUsed(index, used);
            return edit;
        }, cancellationToken, usageOnly: true);
    }

    private async Task<PasswordVaultEntry> MutateEntryAsync(Guid id, DateTimeOffset? expectedModifiedAt,
        Func<PasswordVaultEntry?, PasswordVaultEntry> mutate, CancellationToken cancellationToken, bool usageOnly = false)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            EnsureUnlocked();

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var isSyncConfigured = await _syncService.IsConfiguredAsync().ConfigureAwait(false);
                var isReadOnlySync = isSyncConfigured && await IsReadOnlySyncAsync().ConfigureAwait(false);
                // Read the latest remote revision before checking the editor's snapshot.
                if (isSyncConfigured)
                {
                    try
                    {
                        await MergeFromSyncReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception ex) when (ex is System.Net.Http.HttpRequestException or IOException)
                    {
                        // Offline edits remain possible; the encrypted local snapshot is authoritative until sync resumes.
                    }
                }
                var existingIndex = entries.FindIndex(e => e.Id == id);
                var current = existingIndex >= 0 ? entries[existingIndex] : null;
                PasswordVaultEntry entry;
                try
                {
                    PasswordChangeWorkflow.RequireRevision(current, expectedModifiedAt);
                    EnsureUnlocked();
                    entry = mutate(current);
                }
                catch (VaultEntryConflictException)
                {
                    await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);
                    MessagingCenter.Send(this, VaultMessages.EntriesChanged);
                    throw;
                }
                if (!usageOnly) entry.BackupCodeUsageBaseModifiedAt = null;
                entry.SetBackupCodes(entry.BackupCodes, replaceAll: false);
                if (entry.Id == Guid.Empty)
                {
                    entry.Id = Guid.NewGuid();
                }

                var now = DateTimeOffset.UtcNow;
                // Metadata edits and pending changes must not make an old active
                // password look new. Preserve the legacy lower bound on first edit.
                entry.PasswordChangedAt = string.IsNullOrEmpty(entry.Password) ? null
                    : current is null || !string.Equals(entry.Password, current.Password, StringComparison.Ordinal)
                        ? now : PasswordAgePolicy.LastKnownChange(current) ?? now;
                entry.ModifiedAt = VaultMergeService.NextRevision(current?.ModifiedAt ?? default);
                AutofillAssignments.SaveEdit(entry, current);
                // Changing targets alone must not roll back an offline password edit or deletion.
                if (current is not null && !AutofillAssignments.Equivalent(entry, current) &&
                    Synchronization.PasswordEntrySetComparer.SameEditableContent(entry, current))
                    entry.BackupCodeUsageBaseModifiedAt = current.BackupCodeUsageBaseModifiedAt ?? current.ModifiedAt;
                entry.IsDeleted = false; // Ensure it's not marked as deleted if we update/add it

                if (existingIndex >= 0)
                {
                    entries[existingIndex] = entry.Clone();
                }
                else
                {
                    entries.Add(entry.Clone());
                }

                await SaveChangesAsync(entries, isSyncConfigured, isReadOnlySync, cancellationToken).ConfigureAwait(false);
                var saved = entries.FirstOrDefault(e => e.Id == entry.Id && !e.IsDeleted);
                MessagingCenter.Send(this, VaultMessages.EntriesChanged);
                if (saved is null || saved.ModifiedAt != entry.ModifiedAt)
                    throw new VaultEntryConflictException();
                return saved.Clone();
            }
            finally
            {
                _syncLock.Release();
            }

        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task DeleteEntryAsync(Guid entryId, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            EnsureUnlocked();

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var entry = entries.FirstOrDefault(e => e.Id == entryId);
                var isSyncConfigured = await _syncService.IsConfiguredAsync().ConfigureAwait(false);
                var isReadOnlySync = isSyncConfigured && await IsReadOnlySyncAsync().ConfigureAwait(false);

                if (isReadOnlySync)
                {
                    await MergeFromSyncReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                    entry = entries.FirstOrDefault(e => e.Id == entryId);
                }

                if (entry != null)
                {
                    entry.IsDeleted = true;
                    entry.BackupCodes = [];
                    entry.BackupCodeUses = [];
                    entry.BackupCodesReplacedAt = null;
                    entry.BackupCodesModifiedAt = null;
                    entry.BackupCodeUsageBaseModifiedAt = null;
                    entry.AuthenticatorEntryId = null;
                    entry.AdditionalWebsites = [];
                    entry.AndroidApps = [];
                    entry.AutofillChanges.Clear();
                    entry.ModifiedAt = VaultMergeService.NextRevision(entry.ModifiedAt);
                    await SaveChangesAsync(entries, isSyncConfigured, isReadOnlySync, cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                _syncLock.Release();
            }

            MessagingCenter.Send(this, VaultMessages.EntriesChanged);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private async Task SaveChangesAsync(List<PasswordVaultEntry> entries, bool isSyncConfigured,
        bool isReadOnlySync, CancellationToken cancellationToken)
    {
        // Commit locally before attempting an upload, including deletions.
        await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);
        if (!isSyncConfigured) return;
        if (!isReadOnlySync)
        {
            try
            {
                await _syncService.SyncPasswordVaultAsync(entries, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                MainThread.BeginInvokeOnMainThread(async () =>
                {
                    if (Application.Current?.MainPage is Page page)
                        await page.DisplayAlert("Synchronisation", $"Lokal gespeichert. Die Synchronisation ist fehlgeschlagen: {ex.Message}", "OK");
                });
                return;
            }

            // The sync provider may have merged additional remote entries.
            await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);
        }
        Preferences.Set("PasswordVaultLastSync", DateTime.Now);
    }

    public async Task SyncNowAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!IsUnlocked) return;

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                if (await _syncService.HasConfigurationAsync().ConfigureAwait(false))
                {
                    var isReadOnlySync = await IsReadOnlySyncAsync().ConfigureAwait(false);
                    if (isReadOnlySync)
                    {
                        await MergeFromSyncReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await _syncService.SyncPasswordVaultAsync(entries, cancellationToken).ConfigureAwait(false);
                    }
                    Preferences.Set("PasswordVaultLastSync", DateTime.Now);
                    await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                _syncLock.Release();
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task LoadFromSyncAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!IsUnlocked) return;

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (!await _syncService.HasConfigurationAsync().ConfigureAwait(false))
                {
                    return;
                }

                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var result = await _syncService.GetMergedPasswordVaultReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                entries.Clear();
                foreach (var entry in result.MergedEntries)
                {
                    entries.Add(entry);
                }

                Preferences.Set("PasswordVaultLastSync", DateTime.Now);
                await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _syncLock.Release();
            }

            MessagingCenter.Send(this, VaultMessages.EntriesChanged);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private async Task<bool> IsReadOnlySyncAsync()
    {
        var mode = await _syncService.GetAccessModeAsync().ConfigureAwait(false);
        return mode == Services.Synchronization.SyncAccessMode.ReadMerge;
    }

    private async Task MergeFromSyncReadOnlyAsync(IList<PasswordVaultEntry> entries, CancellationToken cancellationToken)
    {
        var result = await _syncService.GetMergedPasswordVaultReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
        entries.Clear();
        foreach (var mergedEntry in result.MergedEntries)
        {
            entries.Add(mergedEntry);
        }
    }

    public async Task<byte[]> ExportWithFilePasswordAsync(string filePassword, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            NewPasswordPolicy.Validate(filePassword, nameof(filePassword));
            EnsureUnlocked();

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var ordered = entries
                    .OrderBy(e => e.DisplayCategory, StringComparer.CurrentCultureIgnoreCase)
                    .ThenBy(e => e.Label, StringComparer.CurrentCultureIgnoreCase)
                    .Select(PasswordVaultEntryDto.FromModel)
                    .ToList();

                var snapshot = new PasswordVaultSnapshotDto
                {
                    Entries = ordered,
                    ExportedAt = DateTimeOffset.UtcNow
                };

                var plainBytes = PasswordVaultSnapshotCodec.Write(snapshot, _jsonOptions);

                try
                {
                    var salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
                    var key = DeriveKey(filePassword, salt, Pbkdf2Iterations);
                    try
                    {
                        var encrypted = EncryptWithKey(plainBytes, key);
                        var verifier = CreateVerifier(key);

                        var exportDto = new PortableBackupDto
                        {
                            Salt = Convert.ToBase64String(salt),
                            Verifier = Convert.ToBase64String(verifier),
                            Iterations = Pbkdf2Iterations,
                            CipherText = Convert.ToBase64String(encrypted),
                            CreatedAt = DateTimeOffset.UtcNow
                        };

                        return JsonSerializer.SerializeToUtf8Bytes(exportDto, _jsonOptions);
                    }
                    finally
                    {
                        Array.Clear(key);
                    }
                }
                finally
                {
                    Array.Clear(plainBytes);
                }
            }
            finally
            {
                _syncLock.Release();
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task ImportWithFilePasswordAsync(Stream stream, string filePassword, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            ArgumentNullException.ThrowIfNull(stream);
            ArgumentException.ThrowIfNullOrWhiteSpace(filePassword);
            EnsureUnlocked();

            var json = await BackupInput.ReadJsonAsync(stream, cancellationToken).ConfigureAwait(false);
            var dto = JsonSerializer.Deserialize<PortableBackupDto>(json, _jsonOptions)
                      ?? throw new InvalidOperationException("Ungültiges Export-Format.");

            var validated = BackupInput.Validate(dto);
            var key = DeriveKey(filePassword, validated.Salt, dto.Iterations);
            byte[] plainBytes;
            try
            {
                var actualVerifier = CreateVerifier(key);
                if (!CryptographicOperations.FixedTimeEquals(validated.Verifier, actualVerifier))
                    throw new InvalidOperationException("Falsches Datei-Passwort.");
                plainBytes = DecryptWithKey(validated.Cipher, key);
            }
            finally
            {
                Array.Clear(key);
                Array.Clear(validated.Cipher);
            }

            try
            {
                var snapshot = PasswordVaultSnapshotCodec.Read(plainBytes, _jsonOptions)
                              ?? throw new InvalidOperationException("Ungültiges Snapshot-Format.");

                if (snapshot.Entries is null)
                {
                    return;
                }

                var entries = snapshot.Entries.Select(e => e.ToModel()).ToList();

                await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    var existingEntries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                    var result = _vaultMergeService.MergeEntries(existingEntries, entries);
                    await SaveEntriesInternalAsync(result.MergedEntries, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    _syncLock.Release();
                }

                Lock();
                MessagingCenter.Send(this, VaultMessages.EntriesChanged);
            }
            finally
            {
                Array.Clear(plainBytes);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private async Task<List<PasswordVaultEntry>> LoadEntriesInternalAsync(CancellationToken cancellationToken)
    {
        var vaultFile = await ReadVaultFileAsync(cancellationToken).ConfigureAwait(false);
        if (vaultFile.Cipher.Length == 0)
        {
            UpdateStoredEntryCount(0);
            return new List<PasswordVaultEntry>();
        }

        var decryptedBytes = await DecryptAsync(vaultFile.Cipher, cancellationToken).ConfigureAwait(false);
        try
        {
            if (decryptedBytes.Length == 0)
            {
                throw new InvalidDataException("Die Tresor-Datei enthält keinen gültigen Snapshot.");
            }

            var snapshot = PasswordVaultSnapshotCodec.Read(decryptedBytes, _jsonOptions);

            if (snapshot?.Entries is null)
            {
                throw new InvalidDataException("Die Tresor-Datei enthält keine Einträge-Liste.");
            }

            var entries = snapshot.Entries
                .Select(dto => dto.ToModel())
                .ToList();

            UpdateStoredEntryCount(entries.Count);
            return entries;
        }
        catch (Exception ex) when (ex is JsonException || ex is NotSupportedException)
        {
             throw new InvalidDataException("Die Tresor-Datei ist beschädigt oder hat ein ungültiges Format.", ex);
        }
        finally
        {
            Array.Clear(decryptedBytes);
        }
    }

    private async Task SaveEntriesInternalAsync(IList<PasswordVaultEntry> entries, CancellationToken cancellationToken,
        PasswordMetadata? metadataOverride = null, byte[]? encryptionKeyOverride = null)
    {
        var ordered = entries
            .OrderBy(e => e.DisplayCategory, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(e => e.Label, StringComparer.CurrentCultureIgnoreCase)
            .Select(PasswordVaultEntryDto.FromModel)
            .ToList();

        var snapshot = new PasswordVaultSnapshotDto
        {
            Entries = ordered,
            ExportedAt = DateTimeOffset.UtcNow
        };

        var plainBytes = PasswordVaultSnapshotCodec.Write(snapshot, _jsonOptions);
        try
        {
            var encrypted = encryptionKeyOverride is null
                ? await EncryptAsync(plainBytes, cancellationToken).ConfigureAwait(false)
                : EncryptWithKey(plainBytes, encryptionKeyOverride);
            var vaultFile = await CreateVaultFileContentAsync(encrypted, cancellationToken, metadataOverride).ConfigureAwait(false);

            await WriteVaultFileInternalAsync(vaultFile.RawContent, cancellationToken).ConfigureAwait(false);
            try { SnapshotSaved?.Invoke(entries); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"Tresor-Benachrichtigung: {ex.GetType().Name}"); }
            UpdateStoredEntryCount(ordered.Count);
        }
        finally
        {
            Array.Clear(plainBytes);
        }
    }

    private Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken)
    {
        var key = GetUnlockedKey();
        try { return Task.FromResult(EncryptWithKey(data, key)); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken)
    {
        var key = GetUnlockedKey();
        try { return Task.FromResult(DecryptWithKey(data, key)); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private async Task<byte[]> ReadEncryptedFileAsync(CancellationToken cancellationToken)
    {
        var vaultFile = await ReadVaultFileAsync(cancellationToken).ConfigureAwait(false);
        if (vaultFile.RawContent.Length == 0)
        {
            return Array.Empty<byte>();
        }

        if (!string.IsNullOrWhiteSpace(vaultFile.PasswordSalt) && !string.IsNullOrWhiteSpace(vaultFile.PasswordVerifier))
        {
            return vaultFile.RawContent;
        }

        var salt = await SecureStorage.Default.GetAsync(PasswordSaltStorageKey).ConfigureAwait(false);
        var verifier = await SecureStorage.Default.GetAsync(PasswordVerifierStorageKey).ConfigureAwait(false);

        if (string.IsNullOrEmpty(salt) || string.IsNullOrEmpty(verifier))
        {
            return vaultFile.RawContent;
        }

        var updatedContent = await CreateVaultFileContentAsync(vaultFile.Cipher, cancellationToken).ConfigureAwait(false);
        await WriteVaultFileInternalAsync(updatedContent.RawContent, cancellationToken).ConfigureAwait(false);
        return updatedContent.RawContent;
    }

    private async Task<VaultFileContent> ReadVaultFileAsync(CancellationToken cancellationToken)
    {
        if (!await _secureFileService.ExistsAsync(_vaultFilePath))
        {
            return VaultFileContent.Empty;
        }

        var rawContent = await _secureFileService.ReadAllBytesAsync(_vaultFilePath, cancellationToken).ConfigureAwait(false);
        if (rawContent.Length == 0)
            throw new InvalidDataException("Die vorhandene Tresor-Datei ist leer.");
        return ParseVaultFile(rawContent);
    }

    private VaultFileContent ParseVaultFile(byte[] rawContent)
    {
        if (rawContent.Length == 0)
        {
            return VaultFileContent.Empty;
        }

        try
        {
            var json = Encoding.UTF8.GetString(rawContent);
            if (!string.IsNullOrWhiteSpace(json) && json.TrimStart().StartsWith("{", StringComparison.Ordinal))
            {
                var dto = JsonSerializer.Deserialize<EncryptedVaultFileDto>(json, _jsonOptions);
                if (dto is not null && !string.IsNullOrWhiteSpace(dto.CipherText))
                {
                    if (dto.Version is not (1 or 2))
                        throw new InvalidDataException("Dieser Passwort-Tresor benötigt eine neuere App-Version.");
                    var cipher = Convert.FromBase64String(dto.CipherText);
                    return new VaultFileContent(cipher, dto.PasswordSalt, dto.PasswordVerifier, dto.Pbkdf2Iterations, rawContent);
                }

                throw new InvalidDataException("Die Tresor-Datei enthält keinen Chiffretext.");
            }
        }
        catch (DecoderFallbackException)
        {
        }
        catch (JsonException)
        {
        }
        catch (FormatException)
        {
        }

        return new VaultFileContent(rawContent, null, null, null, rawContent);
    }

    private Task<VaultFileContent> CreateVaultFileContentAsync(byte[] cipher, CancellationToken cancellationToken,
        PasswordMetadata? metadataOverride = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var metadata = metadataOverride ?? _activePasswordMetadata
            ?? throw new InvalidOperationException("Der Tresor muss vor dem Speichern entsperrt sein.");

        var dto = new EncryptedVaultFileDto
        {
            Version = VaultFileFormatVersion,
            CipherText = Convert.ToBase64String(cipher),
            PasswordSalt = metadata.Salt,
            PasswordVerifier = metadata.Verifier,
            Pbkdf2Iterations = metadata.Iterations
        };

        var rawContent = JsonSerializer.SerializeToUtf8Bytes(dto, _jsonOptions);
        return Task.FromResult(new VaultFileContent(cipher, metadata.Salt, metadata.Verifier, metadata.Iterations, rawContent));
    }

    private async Task WriteVaultFileInternalAsync(byte[] rawContent, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_vaultFilePath)!);
        await _secureFileService.WriteAllBytesAsync(_vaultFilePath, rawContent, cancellationToken).ConfigureAwait(false);
    }

    private async Task<int?> TryGetEntryCountAsync(VaultFileContent content, CancellationToken cancellationToken)
    {
        if (content.Cipher.Length == 0)
        {
            UpdateStoredEntryCount(0);
            return 0;
        }

        byte[]? decrypted = null;
        try
        {
            decrypted = await DecryptAsync(content.Cipher, cancellationToken).ConfigureAwait(false);
            if (decrypted.Length == 0)
            {
                UpdateStoredEntryCount(0);
                return 0;
            }

            var snapshot = PasswordVaultSnapshotCodec.Read(decrypted, _jsonOptions);
            var count = snapshot?.Entries?.Count ?? 0;
            UpdateStoredEntryCount(count);
            return count;
        }
        catch (InvalidOperationException)
        {
            return GetStoredEntryCount();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return GetStoredEntryCount();
        }
        finally
        {
            if (decrypted is not null)
            {
                Array.Clear(decrypted);
            }
        }
    }

    private void UpdateStoredEntryCount(int count)
    {
        Preferences.Default.Set(LastEntryCountStorageKey, Math.Max(0, count));
    }

    private int? GetStoredEntryCount()
    {
        var stored = Preferences.Default.Get(LastEntryCountStorageKey, -1);
        return stored >= 0 ? stored : null;
    }

    private void ClearStoredEntryCount()
    {
        Preferences.Default.Remove(LastEntryCountStorageKey);
    }

    private async Task<PasswordMetadata> GetPasswordMetadataAsync(CancellationToken cancellationToken)
    {
        var salt = await SecureStorage.Default.GetAsync(PasswordSaltStorageKey).ConfigureAwait(false);
        var verifier = await SecureStorage.Default.GetAsync(PasswordVerifierStorageKey).ConfigureAwait(false);
        var iterations = await GetStoredPbkdf2IterationsAsync().ConfigureAwait(false);

        if (!string.IsNullOrEmpty(salt) && !string.IsNullOrEmpty(verifier))
        {
            return new PasswordMetadata(salt, verifier, iterations);
        }

        var vaultFile = await ReadVaultFileAsync(cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(vaultFile.PasswordSalt) && !string.IsNullOrWhiteSpace(vaultFile.PasswordVerifier))
        {
            var vaultIterations = vaultFile.Pbkdf2Iterations.HasValue && vaultFile.Pbkdf2Iterations.Value > 0
                ? vaultFile.Pbkdf2Iterations.Value
                : LegacyPbkdf2Iterations;
            return new PasswordMetadata(vaultFile.PasswordSalt, vaultFile.PasswordVerifier, vaultIterations);
        }

        StartupDataGuard.RequireNewStore(_vaultFilePath);
        return new PasswordMetadata(null, null, iterations);
    }

    private static byte[]? DeriveVerifiedKey(string password, PasswordMetadata storedMetadata,
        PasswordMetadata? fileMetadata, VaultFileContent vaultFile, out PasswordMetadata? selectedMetadata)
    {
        byte[]? key = null;
        selectedMetadata = null;
        foreach (var candidate in new[] { storedMetadata, fileMetadata }.OfType<PasswordMetadata>().Distinct())
        {
            if (string.IsNullOrEmpty(candidate.Salt) || string.IsNullOrEmpty(candidate.Verifier)) continue;
            byte[] candidateSalt;
            byte[] expectedVerifier;
            try
            {
                candidateSalt = Convert.FromBase64String(candidate.Salt);
                expectedVerifier = Convert.FromBase64String(candidate.Verifier);
            }
            catch (FormatException) { continue; }
            if (candidateSalt.Length != SaltSizeBytes || expectedVerifier.Length != 32 ||
                candidate.Iterations is < 10_000 or > 1_000_000) continue;

            var candidateKey = DeriveKey(password, candidateSalt, candidate.Iterations);
            var verifier = CreateVerifier(candidateKey);
            if (CryptographicOperations.FixedTimeEquals(verifier, expectedVerifier))
            {
                try
                {
                    // The verifier alone is insufficient when a password rotation was interrupted.
                    if (vaultFile.Cipher.Length > 0)
                        Array.Clear(DecryptWithKey(vaultFile.Cipher, candidateKey));
                    key = candidateKey;
                    selectedMetadata = candidate;
                    break;
                }
                catch (CryptographicException) { }
            }
            Array.Clear(candidateKey);
        }
        return key;
    }

    internal async Task<byte[]?> VerifyForAutofillAsync(byte[] appKey, string password, CancellationToken token)
    {
        var vault = await ReadAutofillFileAsync(appKey, token).ConfigureAwait(false);
        var stored = new PasswordMetadata(
            await SecureStorage.Default.GetAsync(PasswordSaltStorageKey).ConfigureAwait(false),
            await SecureStorage.Default.GetAsync(PasswordVerifierStorageKey).ConfigureAwait(false),
            await GetStoredPbkdf2IterationsAsync().ConfigureAwait(false));
        var file = new PasswordMetadata(vault.PasswordSalt, vault.PasswordVerifier,
            vault.Pbkdf2Iterations.GetValueOrDefault(LegacyPbkdf2Iterations));
        if (string.IsNullOrEmpty(stored.Salt) && string.IsNullOrEmpty(file.Salt))
            throw new InvalidOperationException("Bitte richte zuerst den Passworttresor ein.");
        return DeriveVerifiedKey(password, stored, file, vault, out _);
    }

    private async Task<VaultFileContent> ReadAutofillFileAsync(byte[] appKey, CancellationToken token)
    {
        if (!File.Exists(_vaultFilePath)) return VaultFileContent.Empty;
        var raw = await SecureFileService.ReadWithTemporaryKeyAsync(_vaultFilePath, appKey, token).ConfigureAwait(false);
        if (raw.Length == 0) throw new InvalidDataException("Leere Tresordatei.");
        return ParseVaultFile(raw);
    }

    internal async Task<List<PasswordVaultEntry>> ReadForAutofillAsync(byte[] appKey, byte[] key, CancellationToken token)
    {
        await _syncLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            var file = await ReadAutofillFileAsync(appKey, token).ConfigureAwait(false);
            if (file.Cipher.Length == 0) return [];
            var plaintext = DecryptWithKey(file.Cipher, key);
            try
            {
                var entries = PasswordVaultSnapshotCodec.Read(plaintext, _jsonOptions).Entries;
                var results = new List<PasswordVaultEntry>();
                foreach (var dto in entries.Where(e => !e.IsDeleted))
                {
                    // Autofill never exposes notes, backup codes or password history.
                    dto.PendingPassword = dto.PreviousPassword = dto.Notes = dto.FreeText = string.Empty;
                    dto.BackupCodes = [];
                    dto.BackupCodeUses = [];
                    results.Add(dto.ToModel());
                }
                return results;
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { _syncLock.Release(); }
    }

    private sealed record PasswordMetadata(string? Salt, string? Verifier, int Iterations);

    private async Task UpdatePasswordMetadataAsync(VaultFileContent content)
    {
        if (string.IsNullOrWhiteSpace(content.PasswordSalt) || string.IsNullOrWhiteSpace(content.PasswordVerifier))
        {
            return;
        }

        CredentialsChanging?.Invoke();
        await SecureStorage.Default.SetAsync(PasswordSaltStorageKey, content.PasswordSalt).ConfigureAwait(false);
        await SecureStorage.Default.SetAsync(PasswordVerifierStorageKey, content.PasswordVerifier).ConfigureAwait(false);
        var iterations = content.Pbkdf2Iterations.HasValue && content.Pbkdf2Iterations.Value > 0
            ? content.Pbkdf2Iterations.Value
            : LegacyPbkdf2Iterations;
        await SetStoredPbkdf2IterationsAsync(iterations).ConfigureAwait(false);
        SecureStorage.Default.Remove(BiometricKeyStorageKey);
    }

    private sealed record VaultFileContent(byte[] Cipher, string? PasswordSalt, string? PasswordVerifier, int? Pbkdf2Iterations, byte[] RawContent)
    {
        public static VaultFileContent Empty { get; } = new(Array.Empty<byte>(), null, null, null, Array.Empty<byte>());
    }

    internal byte[] GetUnlockedKey()
    {
        lock (_keyStateLock)
        {
            if (_encryptionKey is null)
                throw new InvalidOperationException("Der Passwort Tresor ist gesperrt.");
            return _encryptionKey.ToArray();
        }
    }

    private void EnsureUnlocked()
    {
        if (!IsUnlocked)
        {
            throw new InvalidOperationException("Der Passwort Tresor ist gesperrt.");
        }
    }

    private async Task<int> GetStoredPbkdf2IterationsAsync()
    {
        var storedValue = await SecureStorage.Default.GetAsync(PasswordIterationsStorageKey).ConfigureAwait(false);
        if (int.TryParse(storedValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var iterations) &&
            iterations is >= 10_000 and <= 1_000_000)
        {
            return iterations;
        }

        return LegacyPbkdf2Iterations;
    }

    private static Task SetStoredPbkdf2IterationsAsync(int iterations)
    {
        var effective = iterations is >= 10_000 and <= 1_000_000 ? iterations : LegacyPbkdf2Iterations;
        return SecureStorage.Default.SetAsync(PasswordIterationsStorageKey, effective.ToString(CultureInfo.InvariantCulture));
    }

    private void VerifyCurrentMasterPassword(string currentPassword)
    {
        if (string.IsNullOrWhiteSpace(currentPassword))
            throw new UnauthorizedAccessException("Das aktuelle Master-Passwort ist erforderlich.");

        PasswordMetadata metadata;
        lock (_keyStateLock)
            metadata = _activePasswordMetadata ?? throw new InvalidOperationException("Der Tresor ist gesperrt.");
        var salt = Convert.FromBase64String(metadata.Salt ?? string.Empty);
        if (salt.Length != SaltSizeBytes || metadata.Iterations is < 10_000 or > 1_000_000)
            throw new InvalidDataException("Ungültige Passwort-Metadaten.");

        var derived = DeriveKey(currentPassword, salt, metadata.Iterations);
        try
        {
            lock (_keyStateLock)
            {
                if (_encryptionKey is null || !CryptographicOperations.FixedTimeEquals(_encryptionKey, derived))
                    throw new UnauthorizedAccessException("Das aktuelle Master-Passwort ist falsch.");
            }
        }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    private static byte[] DeriveKey(string password, byte[] salt, int iterations)
    {
        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
        return pbkdf2.GetBytes(KeySizeBytes);
    }

    private static byte[] CreateVerifier(byte[] key)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(key);
    }

    internal static byte[] EncryptWithKey(byte[] data, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[data.Length];
        var tag = new byte[16];

        using var aes = new AesGcm(key, tag.Length);
        aes.Encrypt(nonce, data, cipher, tag);

        var result = new byte[nonce.Length + cipher.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, result, 0, nonce.Length);
        Buffer.BlockCopy(cipher, 0, result, nonce.Length, cipher.Length);
        Buffer.BlockCopy(tag, 0, result, nonce.Length + cipher.Length, tag.Length);
        return result;
    }

    internal static byte[] DecryptWithKey(byte[] data, byte[] key)
    {
        const int nonceLength = 12;
        const int tagLength = 16;

        if (data.Length < nonceLength + tagLength)
        {
            throw new InvalidDataException("Der Chiffretext der Tresor-Datei ist unvollständig.");
        }

        var cipherLength = data.Length - nonceLength - tagLength;
        if (cipherLength < 0)
        {
            throw new InvalidOperationException("Ungültiges verschlüsseltes Format.");
        }

        var nonce = new byte[nonceLength];
        var cipher = new byte[cipherLength];
        var tag = new byte[tagLength];

        Buffer.BlockCopy(data, 0, nonce, 0, nonceLength);
        Buffer.BlockCopy(data, nonceLength, cipher, 0, cipherLength);
        Buffer.BlockCopy(data, nonceLength + cipherLength, tag, 0, tagLength);

        var plain = new byte[cipherLength];
        try
        {
            using var aes = new AesGcm(key, tagLength);
            aes.Decrypt(nonce, cipher, tag, plain);
            return plain;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plain);
            throw;
        }
    }

    public async Task<MergeResult<PasswordVaultEntry>> MergeEntriesAsync(
        IList<PasswordVaultEntry> incomingEntries,
        CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            EnsureUnlocked();

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var existingEntries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var result = _vaultMergeService.MergeEntries(existingEntries, incomingEntries);

                await SaveEntriesInternalAsync(result.MergedEntries, cancellationToken).ConfigureAwait(false);
                return result;
            }
            finally
            {
                _syncLock.Release();
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task RestoreBackupWithMergeAsync(Stream backupStream, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            ArgumentNullException.ThrowIfNull(backupStream);
            EnsureUnlocked();

            var json = await BackupInput.ReadJsonAsync(backupStream, cancellationToken).ConfigureAwait(false);
            var dto = JsonSerializer.Deserialize<PasswordVaultBackupDto>(json, _jsonOptions)
                      ?? throw new InvalidOperationException("Ungültiges Backup-Format.");

            var cipher = Convert.FromBase64String(dto.CipherText);
            byte[] decryptedBytes;
            try
            {
                decryptedBytes = await DecryptAsync(cipher, cancellationToken).ConfigureAwait(false);
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException("Die Sicherung lässt sich mit dem Tresorschlüssel nicht entschlüsseln.", ex);
            }

            List<PasswordVaultEntry> incomingEntries;
            try
            {
                var snapshot = PasswordVaultSnapshotCodec.Read(decryptedBytes, _jsonOptions);
                incomingEntries = snapshot.Entries.Select(e => e.ToModel()).ToList();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(decryptedBytes);
            }

            await MergeEntriesAsync(incomingEntries, cancellationToken).ConfigureAwait(false);

            MessagingCenter.Send(this, VaultMessages.EntriesChanged);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task ResetVaultAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                CredentialsChanging?.Invoke();
                Lock();

                if (await _secureFileService.ExistsAsync(_vaultFilePath))
                {
                    _secureFileService.Delete(_vaultFilePath);
                }

                SecureStorage.Default.Remove(PasswordSaltStorageKey);
                SecureStorage.Default.Remove(PasswordVerifierStorageKey);
                SecureStorage.Default.Remove(PasswordIterationsStorageKey);
                SecureStorage.Default.Remove(BiometricKeyStorageKey);

                ClearStoredEntryCount();
                await _attemptGate.ResetAsync(ProtectedAccess.PasswordVault).ConfigureAwait(false);
            }
            finally
            {
                _syncLock.Release();
            }

            MessagingCenter.Send(this, VaultMessages.EntriesChanged);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }
}
