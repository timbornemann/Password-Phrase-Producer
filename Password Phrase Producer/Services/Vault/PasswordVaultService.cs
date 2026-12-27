using PasswordPhraseProducer.Updates;
using Password_Phrase_Producer.Services.DeviceSync;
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

public class PasswordVaultService : ISyncVault
{
    private const VaultKind Kind = VaultKind.Password;
    private readonly VaultStateStore _states;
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
    private readonly string _vaultFilePath;
    private readonly object _keyStateLock = new();
    private long _lockGeneration;
    private byte[]? _encryptionKey;
    private string? _rejectedBiometricWrapper;
    private PasswordMetadata? _activePasswordMetadata;

    public PasswordVaultService(
        IBiometricAuthenticationService biometricService,
        Services.Storage.ISecureFileService secureFileService,
        VaultMergeService vaultMergeService,
        IUnlockAttemptGate? attemptGate = null)
    {
        _biometricService = biometricService;
        _secureFileService = secureFileService;
        _vaultMergeService = vaultMergeService;
        _attemptGate = attemptGate ?? new UnlockAttemptGate(new SecureUnlockAttemptStore());
        _attemptGate.LockedOut += access => { if (access == ProtectedAccess.PasswordVault) Lock(); };
        _vaultFilePath = Path.Combine(FileSystem.AppDataDirectory, VaultFileName);
        _states = new(Kind, _syncLock, () => LockGeneration, EnsureUnlocked, LoadStateInternalAsync,
            (state, token) => WriteStateInternalAsync(state, token), () => MessagingCenter.Send(this, VaultMessages.EntriesChanged));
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
        lock (_keyStateLock)
            return !string.IsNullOrEmpty(stored) && stored != _rejectedBiometricWrapper;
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

            await SyncTransaction.AfterCommitAsync(async () =>
            {
                await SecureStorage.Default.SetAsync(PasswordSaltStorageKey, Convert.ToBase64String(salt)).ConfigureAwait(false);
                await SecureStorage.Default.SetAsync(PasswordVerifierStorageKey, Convert.ToBase64String(verifier)).ConfigureAwait(false);
                await SetStoredPbkdf2IterationsAsync(Pbkdf2Iterations).ConfigureAwait(false);
            }).ConfigureAwait(false);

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
            await SyncTransaction.AfterCommitAsync(async () =>
            {
                UpdateStoredEntryCount(0);
                await _attemptGate.ResetAsync(ProtectedAccess.PasswordVault).ConfigureAwait(false);
                SecureStorage.Default.Remove(BiometricKeyStorageKey);
                if (enableBiometrics)
                    await SetBiometricUnlockAsync(true, cancellationToken).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private long LockGeneration { get { lock (_keyStateLock) return _lockGeneration; } }

    public async Task<bool> UnlockAsync(string password, CancellationToken cancellationToken = default)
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
                var valid = await UnlockInternalAsync(password, generation, cancellationToken).ConfigureAwait(false);
                if (generation != LockGeneration) throw new OperationCanceledException();
                if (!valid) cancellationToken.ThrowIfCancellationRequested();
                return valid;
            }).ConfigureAwait(false);
            return await CompleteUnlockAsync(accepted, generation, cancellationToken).ConfigureAwait(false);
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

    private async Task<bool> UnlockInternalAsync(string password, long generation,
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);

                var newSalt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
                byte[]? newKey = DeriveKey(newPassword, newSalt, Pbkdf2Iterations);
                var newVerifier = CreateVerifier(newKey);
                var newMetadata = new PasswordMetadata(Convert.ToBase64String(newSalt), Convert.ToBase64String(newVerifier), Pbkdf2Iterations);

                try
                {
                    CredentialsChanging?.Invoke();
                    await WriteStateInternalAsync(state, cancellationToken, newMetadata, newKey)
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

                    // The previous wrapper belongs to a different master key.
                    SecureStorage.Default.Remove(BiometricKeyStorageKey);
                    if (enableBiometrics && IsUnlocked)
                        await SetBiometricUnlockAsync(true, cancellationToken).ConfigureAwait(false);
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

    public async Task<bool> TryUnlockWithStoredKeyAsync(CancellationToken cancellationToken = default) =>
        await TryUnlockWithStoredKeyDetailedAsync(cancellationToken).ConfigureAwait(false) is null;

    public async Task<BiometricAuthOutcome?> TryUnlockWithStoredKeyDetailedAsync(CancellationToken cancellationToken = default)
    {
        var generation = LockGeneration;
        var outcome = await _attemptGate.RunBiometricDetailedAsync(ProtectedAccess.PasswordVault,
            () => TryUnlockWithStoredKeyCoreAsync(generation, cancellationToken)).ConfigureAwait(false);
        if (outcome is not null) return outcome;
        return await CompleteUnlockAsync(true, generation, cancellationToken).ConfigureAwait(false)
            ? null : BiometricAuthOutcome.Cancelled;
    }

    // Reset takes the editor lock before the attempt gate. Release the gate before migrating the snapshot.
    private async Task<bool> CompleteUnlockAsync(bool accepted, long generation, CancellationToken token)
    {
        if (!accepted || generation != LockGeneration) return false;
        try
        {
            await _states.GetStateAsync(token).ConfigureAwait(false);
            return generation == LockGeneration;
        }
        catch (Exception) when (generation != LockGeneration) { return false; }
        catch
        {
            Lock();
            throw;
        }
    }

    private async Task<bool> TryUnlockWithStoredKeyCoreAsync(long generation, CancellationToken cancellationToken)
    {
        void CheckRequest()
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (generation != LockGeneration) throw new OperationCanceledException();
        }

        CheckRequest();
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        byte[]? key = null;
        try
        {
            var stored = await SecureStorage.Default.GetAsync(BiometricKeyStorageKey).ConfigureAwait(false);
            if (stored is null) return false;
            lock (_keyStateLock)
                if (stored == _rejectedBiometricWrapper)
                    throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                        "Der Biometrieschlüssel passt nicht zum Tresor.");
            byte[] encryptedKey;
            try { encryptedKey = Convert.FromBase64String(stored); }
            catch (FormatException)
            {
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der gespeicherte Biometrieschlüssel ist beschädigt.");
            }
            if (encryptedKey.Length < KeySizeBytes)
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der gespeicherte Biometrieschlüssel ist unvollständig.");

            var metadata = await GetPasswordMetadataAsync(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(metadata.Verifier)) return false;
            var expectedVerifier = Convert.FromBase64String(metadata.Verifier);
            if (expectedVerifier.Length != KeySizeBytes) return false;
            CheckRequest();
            key = await _biometricService.DecryptAsync(encryptedKey, cancellationToken).ConfigureAwait(false);
            CheckRequest();

            if (key.Length != KeySizeBytes || !CryptographicOperations.FixedTimeEquals(expectedVerifier, CreateVerifier(key)))
            {
                // Stop offering this exact wrapper for the current session.
                // A failed read or an interrupted prompt must never erase it.
                lock (_keyStateLock)
                {
                    CheckRequest();
                    _rejectedBiometricWrapper = stored;
                }
                CredentialsChanging?.Invoke();
                throw new BiometricAuthenticationException(BiometricAuthOutcome.RequiresEnrollment,
                    "Der biometrisch entschlüsselte Schlüssel passt nicht zum Tresor.");
            }

            // A read or authentication failure after the verifier matched can
            // also indicate a damaged file. Keep the existing wrapper intact.
            var vaultFile = await ReadVaultFileAsync(cancellationToken).ConfigureAwait(false);
            if (vaultFile.Cipher.Length > 0)
                Array.Clear(DecryptWithKey(vaultFile.Cipher, key));
            if (vaultFile.RawContent.Length > 0 &&
                (vaultFile.PasswordSalt != metadata.Salt || vaultFile.PasswordVerifier != metadata.Verifier ||
                 vaultFile.Pbkdf2Iterations != metadata.Iterations))
            {
                CheckRequest();
                var repaired = await CreateVaultFileContentAsync(vaultFile.Cipher, cancellationToken, metadata)
                    .ConfigureAwait(false);
                await WriteVaultFileInternalAsync(repaired.RawContent, cancellationToken).ConfigureAwait(false);
            }

            lock (_keyStateLock)
            {
                CheckRequest();
                if (_encryptionKey is not null) CryptographicOperations.ZeroMemory(_encryptionKey);
                _encryptionKey = key;
                key = null;
                _activePasswordMetadata = metadata;
            }
            return true;
        }
        catch (BiometricAuthenticationException) when (generation != LockGeneration || cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException();
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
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

            if (enabled)
            {
                var key = GetUnlockedKey();
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var encrypted = await _biometricService.EncryptAsync(key, cancellationToken).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    if (encrypted.Length < KeySizeBytes)
                        throw new InvalidDataException("Der neue Biometrieschlüssel ist unvollständig.");
                    bool stillActive;
                    lock (_keyStateLock)
                        stillActive = _lockGeneration == generation && _encryptionKey is not null &&
                                      CryptographicOperations.FixedTimeEquals(_encryptionKey, key);
                    if (!stillActive)
                        throw new OperationCanceledException("Der Tresor wurde während der Biometrie-Einrichtung gesperrt.");
                    CredentialsChanging?.Invoke();
                    await SecureStorage.Default.SetAsync(BiometricKeyStorageKey, Convert.ToBase64String(encrypted)).ConfigureAwait(false);
                    lock (_keyStateLock)
                    {
                        stillActive = _lockGeneration == generation && _encryptionKey is not null &&
                                      CryptographicOperations.FixedTimeEquals(_encryptionKey, key);
                        if (stillActive) _rejectedBiometricWrapper = null;
                    }
                    if (!stillActive)
                    {
                        SecureStorage.Default.Remove(BiometricKeyStorageKey);
                        throw new OperationCanceledException("Der Tresor wurde während der Biometrie-Einrichtung gesperrt.");
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
            else
            {
                CredentialsChanging?.Invoke();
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var entries = Materialize(state);
                if (entries.Any(e => !e.IsDeleted && e.AuthenticatorEntryId.HasValue))
                    entries = await RemoveDeletedAuthenticatorLinksAsync(state, entries, generation, cancellationToken).ConfigureAwait(false);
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
        VaultState state, List<PasswordVaultEntry> entries, long generation, CancellationToken cancellationToken)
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
                await SaveEntriesInternalAsync(state, refreshed, cancellationToken).ConfigureAwait(false);
            return refreshed;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Authenticator-Verknüpfungen: {ex.GetType().Name}");
            if (saving && generation == LockGeneration)
                return Materialize(await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false));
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var entries = Materialize(state);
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

                await SaveEntriesInternalAsync(state, entries, cancellationToken).ConfigureAwait(false);
                var saved = state.Items[entry.Id].Password?.ToModel();
                MessagingCenter.Send(this, VaultMessages.EntriesChanged);
                if (saved is null)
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var entries = Materialize(state);
                var entry = entries.FirstOrDefault(e => e.Id == entryId);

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
                    await SaveEntriesInternalAsync(state, entries, cancellationToken).ConfigureAwait(false);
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var plainBytes = VaultStateCodec.Write(state);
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
            var legacySource = SHA256.HashData(validated.Cipher);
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
                var incoming = VaultStateCodec.Read(plainBytes, Kind, out _, legacySource: legacySource);
                await _states.ImportAsync(incoming, cancellationToken).ConfigureAwait(false);
                Lock();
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

    public Task<VaultState> GetStateAsync(CancellationToken token) => _states.GetStateAsync(token);

    public Task SaveStateAsync(VaultState state, string expectedFingerprint, CancellationToken token) =>
        _states.SaveStateAsync(state, expectedFingerprint, token);

    private static List<PasswordVaultEntry> Materialize(VaultState state) =>
        state.Passwords().Select(entry => entry.ToModel()).ToList();

    // Caller holds the editor lock. Preserve the entire state even when there are no active entries.
    private async Task<VaultState> LoadStateInternalAsync(CancellationToken token, bool maintain = true)
    {
        EnsureUnlocked();
        var generation = LockGeneration;
        var file = await ReadVaultFileAsync(token).ConfigureAwait(false);
        if (file.Cipher.Length == 0) return new VaultState { Kind = Kind };

        var bytes = await DecryptAsync(file.Cipher, token).ConfigureAwait(false);
        try
        {
            var state = VaultStateCodec.Read(bytes, Kind, out var migrated);
            if (generation != LockGeneration) throw new OperationCanceledException("Der Tresor wurde gesperrt.");
            // Never change a fingerprint while doing the compare-and-swap check.
            if (maintain && (state.Prune(DateTimeOffset.UtcNow) || migrated))
                await WriteStateInternalAsync(state, token).ConfigureAwait(false);
            return state;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private Task SaveEntriesInternalAsync(VaultState state, IList<PasswordVaultEntry> entries, CancellationToken token)
    {
        state.UpdatePasswords(entries.Select(PasswordVaultEntryDto.FromModel));
        return WriteStateInternalAsync(state, token);
    }

    private async Task WriteStateInternalAsync(VaultState state, CancellationToken cancellationToken,
        PasswordMetadata? metadataOverride = null, byte[]? encryptionKeyOverride = null)
    {
        EnsureUnlocked();
        var generation = LockGeneration;
        var plainBytes = VaultStateCodec.Write(state);
        try
        {
            var encrypted = encryptionKeyOverride is null
                ? await EncryptAsync(plainBytes, cancellationToken).ConfigureAwait(false)
                : EncryptWithKey(plainBytes, encryptionKeyOverride);
            var vaultFile = await CreateVaultFileContentAsync(encrypted, cancellationToken, metadataOverride).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (generation != LockGeneration) throw new OperationCanceledException("Der Tresor wurde gesperrt.");
            await WriteVaultFileInternalAsync(vaultFile.RawContent, cancellationToken).ConfigureAwait(false);
            SyncTransaction.AfterCommit(() =>
            {
                var entries = Materialize(state);
                try { SnapshotSaved?.Invoke(entries); }
                catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"Tresor-Benachrichtigung: {ex.GetType().Name}"); }
                UpdateStoredEntryCount(entries.Count(e => !e.IsDeleted));
            });
        }
        finally { CryptographicOperations.ZeroMemory(plainBytes); }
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

            var state = VaultStateCodec.Read(decrypted, Kind);
            var count = state.Items.Values.Count(e => !e.IsDeleted);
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
        if (!SyncTransaction.Exists(_vaultFilePath)) return VaultFileContent.Empty;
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
                using var document = JsonDocument.Parse(plaintext);
                var entries = VaultStateCodec.IsCurrent(document.RootElement, Kind)
                    ? VaultStateCodec.CurrentItems(document.RootElement, Kind)
                        .Where(x => x.Value.ValueKind != JsonValueKind.Null)
                        .Select(x => x.Value.Deserialize<PasswordVaultEntryDto>(_jsonOptions) ?? throw new InvalidDataException())
                    : PasswordVaultSnapshotCodec.Read(plaintext, _jsonOptions).Entries;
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var existingEntries = Materialize(state);
                var result = _vaultMergeService.MergeEntries(existingEntries, incomingEntries);

                await SaveEntriesInternalAsync(state, result.MergedEntries, cancellationToken).ConfigureAwait(false);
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

            VaultState incoming;
            try { incoming = VaultStateCodec.Read(decryptedBytes, Kind); }
            finally { CryptographicOperations.ZeroMemory(decryptedBytes); }

            await _states.ImportAsync(incoming, cancellationToken).ConfigureAwait(false);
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
