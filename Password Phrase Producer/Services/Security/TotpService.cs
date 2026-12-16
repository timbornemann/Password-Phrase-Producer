using PasswordPhraseProducer.Updates;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using OtpNet;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security.Otp;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Storage;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;

namespace Password_Phrase_Producer.Services.Security;

public class TotpService
{
    private const string TotpFileName = "totp_data.json.enc";
    private readonly string _totpFilePath;
    private readonly TotpEncryptionService _encryptionService;
    private readonly Services.Vault.VaultMergeService _vaultMergeService;
    private readonly ISynchronizationService _syncService;
    private readonly JsonSerializerOptions _jsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private readonly SemaphoreSlim _syncLock = new(1, 1);

    public event EventHandler? EntriesChanged;
    // Called synchronously under _syncLock. Observers must not retain or modify these entries.
    internal event Action<IReadOnlyList<TotpEntry>>? SnapshotSaved;

    public bool IsUnlocked => _encryptionService.IsUnlocked;
    public bool HasPassword => _encryptionService.HasPassword;


    public TotpService(
        TotpEncryptionService encryptionService,
        Services.Vault.VaultMergeService vaultMergeService,
        ISynchronizationService syncService)
    {
        _encryptionService = encryptionService;
        _vaultMergeService = vaultMergeService;
        _syncService = syncService;
        _totpFilePath = Path.Combine(FileSystem.AppDataDirectory, TotpFileName);
    }

    private void EnsureUnlocked()
    {
        if (!_encryptionService.IsUnlocked)
        {
            throw new InvalidOperationException("Der Authenticator ist gesperrt.");
        }
    }

    internal async Task<bool> ReadForLinkAsync(string? password, Action<IReadOnlyList<TotpEntry>> read,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(read);
        var generation = _encryptionService.LockGeneration;
        using var operation = AppDataOperations.Shared.BeginOperation();
        await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await _encryptionService.ReadSnapshotForLinkAsync(password, generation,
                (plaintext, ciphertext) => ReadScopedEntriesAsync(plaintext, ciphertext, generation, read, cancellationToken),
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _syncLock.Release();
        }
    }

    // Autofill holds no regular session. Read only the current authenticated snapshot,
    // without updating the deletion index, synchronizing or exposing unrelated secrets.
    internal async Task<List<TotpEntry>> ReadForAutofillAsync(byte[] key, HashSet<Guid> linked, CancellationToken token)
    {
        await _syncLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_totpFilePath) || linked.Count == 0) return [];
            var ciphertext = await File.ReadAllBytesAsync(_totpFilePath, token).ConfigureAwait(false);
            var plaintext = TotpEncryptionService.DecryptWithKey(ciphertext, key);
            try
            {
                using var secrets = new ScopedSecrets();
                var options = new JsonSerializerOptions(_jsonOptions) { Converters = { secrets } };
                using var document = JsonDocument.Parse(plaintext);
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("entries", out var entries) ||
                    entries.ValueKind != JsonValueKind.Array)
                    throw new InvalidDataException("Ungültige Authenticator-Datei.");
                // Identify duplicates before filtering. A deleted or broken copy
                // makes its ID ambiguous even when another copy is valid.
                var candidates = new Dictionary<Guid, JsonElement>();
                foreach (var entry in entries.EnumerateArray())
                {
                    if (entry.ValueKind != JsonValueKind.Object || !entry.TryGetProperty("id", out var identifier) ||
                        identifier.ValueKind != JsonValueKind.String || !identifier.TryGetGuid(out var id) ||
                        id == Guid.Empty || !linked.Contains(id)) continue;
                    if (!candidates.TryAdd(id, entry)) candidates[id] = default;
                }
                var result = new List<TotpEntry>();
                foreach (var entry in candidates.Values)
                {
                    token.ThrowIfCancellationRequested();
                    if (entry.ValueKind == JsonValueKind.Undefined) continue;
                    try
                    {
                        if (entry.Deserialize<TotpEntryDto>(options) is { IsDeleted: false } dto)
                            result.Add(dto.ToModel());
                    }
                    catch (Exception ex) when (ex is JsonException or InvalidDataException or FormatException)
                    {
                        // Keep incomplete legacy entries out of Autofill without
                        // denying access to unrelated valid accounts.
                    }
                }
                // Transfer a private copy to the short-lived autofill result.
                foreach (var item in result) item.Secret = item.Secret!.ToArray();
                return result;
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { _syncLock.Release(); }
    }

    private async Task<bool> ReadScopedEntriesAsync(byte[]? plaintext, byte[]? ciphertext, long generation,
        Action<IReadOnlyList<TotpEntry>> read, CancellationToken cancellationToken)
    {
        using var secrets = new ScopedSecrets();
        var entries = new List<TotpEntry>();
        try
        {
            if (plaintext is not null)
            {
                var options = new JsonSerializerOptions(_jsonOptions) { Converters = { secrets } };
                var snapshot = JsonSerializer.Deserialize<TotpSnapshotDto>(plaintext, options)
                    ?? throw new InvalidDataException("Die Authenticator-Datei enthält keinen gültigen Snapshot.");
                foreach (var dto in snapshot.Entries)
                    entries.Add(dto.ToModel(allowIncompleteLocalEntry: true));
                snapshot.Entries.Clear();
            }
            cancellationToken.ThrowIfCancellationRequested();
            if (generation != _encryptionService.LockGeneration) return false;
            if (ciphertext is not null && entries.Any(entry => entry.IsDeleted))
                await TotpDeletionIndex.UpdateAsync(_encryptionService.SecureFiles, entries, ciphertext).ConfigureAwait(false);

            return _encryptionService.ReadIfCurrent(generation, () => read(entries.AsReadOnly()), cancellationToken);
        }
        finally
        {
            foreach (var entry in entries)
            {
                entry.Secret = null;
                entry.Id = Guid.Empty;
                entry.Issuer = entry.AccountName = entry.Category = string.Empty;
                entry.Algorithm = default;
                entry.Digits = entry.Period = 0;
                entry.ModifiedAt = default;
                entry.IsDeleted = false;
            }
            entries.Clear();
        }
    }

    // Track at decode time so an invalid later JSON field cannot strand previously decoded secrets.
    private sealed class ScopedSecrets : JsonConverter<byte[]>, IDisposable
    {
        private readonly List<byte[]> _buffers = [];

        public override byte[] Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var bytes = reader.GetBytesFromBase64();
            _buffers.Add(bytes);
            return bytes;
        }

        public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
            => throw new NotSupportedException();

        public void Dispose()
        {
            foreach (var bytes in _buffers) CryptographicOperations.ZeroMemory(bytes);
            _buffers.Clear();
        }
    }

    public async Task<List<TotpEntry>> GetEntriesAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!_encryptionService.IsUnlocked)
            {
                 return new List<TotpEntry>();
            }
            var generation = _encryptionService.LockGeneration;

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                if (!_encryptionService.IsUnlocked || generation != _encryptionService.LockGeneration)
                {
                    foreach (var entry in entries)
                    {
                        if (entry.Secret is { } secret) CryptographicOperations.ZeroMemory(secret);
                        entry.Secret = null;
                    }
                    return new List<TotpEntry>();
                }
                foreach (var entry in entries.Where(e => e.IsDeleted))
                {
                    if (entry.Secret is { } secret) CryptographicOperations.ZeroMemory(secret);
                    entry.Secret = null;
                }
                return entries.Where(e => !e.IsDeleted).ToList();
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

    public Task AddOrUpdateEntryAsync(TotpEntry entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return SaveEntryChangeAsync(entries =>
        {
            var existing = entries.FirstOrDefault(e => e.Id == entry.Id);
            if (existing is not null)
                return existing.UpdateMetadata(entry.Issuer, entry.AccountName, entry.Category);

            entry.ModifiedAt = DateTimeOffset.UtcNow;
            entry.IsDeleted = false;
            entries.Add(entry);
            return true;
        }, cancellationToken);
    }

    public Task UpdateEntryMetadataAsync(Guid entryId, string issuer, string accountName, string category,
        CancellationToken cancellationToken = default)
        => SaveEntryChangeAsync(entries =>
        {
            // Only the stored entry owns the secret. The editor never passes OTP material back.
            var entry = entries.FirstOrDefault(e => e.Id == entryId)
                ?? throw new InvalidOperationException("Der Authenticator-Eintrag ist nicht mehr vorhanden.");
            return entry.UpdateMetadata(issuer, accountName, category);
        }, cancellationToken);

    public Task DeleteEntryAsync(Guid entryId, CancellationToken cancellationToken = default)
        => SaveEntryChangeAsync(entries => entries.FirstOrDefault(e => e.Id == entryId)?.MarkDeleted() == true,
            cancellationToken);

    private async Task SaveEntryChangeAsync(Func<List<TotpEntry>, bool> mutate, CancellationToken cancellationToken)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            EnsureUnlocked();
            if (await MutateEntriesAsync(mutate, cancellationToken).ConfigureAwait(false))
                EntriesChanged?.Invoke(this, EventArgs.Empty);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    /// <summary>
    /// Imports scanned accounts (otpauth:// or Google Authenticator export) in one step, so a
    /// large export is saved and synchronized only once. Accounts that already exist with the
    /// same secret and settings are skipped, unsupported ones (HOTP, MD5) are only counted.
    /// </summary>
    public async Task<TotpImportResult> ImportAccountsAsync(IEnumerable<OtpAccount> accounts,
        CancellationToken cancellationToken = default, string? category = null)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            ArgumentNullException.ThrowIfNull(accounts);
            EnsureUnlocked();

            var accountList = accounts.ToList();
            var unsupported = accountList.Count(a => !a.IsSupported);
            var importCategory = category?.Trim() ?? string.Empty;
            var candidates = accountList.Where(a => a.IsSupported).Select(a => ToTotpEntry(a, importCategory)).ToList();
            var added = new List<TotpEntry>();
            var duplicates = 0;

            if (candidates.Count > 0)
            {
                await MutateEntriesAsync(entries =>
                {
                    var existing = entries.Where(e => !e.IsDeleted).ToList();
                    foreach (var candidate in candidates)
                    {
                        if (existing.Any(e => GeneratesSameCodes(e, candidate)))
                        {
                            duplicates++;
                            continue;
                        }

                        candidate.ModifiedAt = DateTimeOffset.UtcNow;
                        entries.Add(candidate);
                        existing.Add(candidate);
                        added.Add(candidate);
                    }

                    return added.Count > 0;
                }, cancellationToken).ConfigureAwait(false);
            }

            if (added.Count > 0)
            {
                EntriesChanged?.Invoke(this, EventArgs.Empty);
            }

            return new TotpImportResult(added, duplicates, unsupported);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private static TotpEntry ToTotpEntry(OtpAccount account, string category) => new()
    {
        Issuer = account.Issuer,
        AccountName = string.IsNullOrWhiteSpace(account.AccountName) ? "Unbenannt" : account.AccountName,
        Category = category,
        Secret = account.Secret,
        Algorithm = account.Algorithm switch
        {
            OtpHashAlgorithm.Sha256 => TotpAlgorithm.Sha256,
            OtpHashAlgorithm.Sha512 => TotpAlgorithm.Sha512,
            _ => TotpAlgorithm.Sha1
        },
        Digits = account.Digits,
        Period = account.Period
    };

    private static bool GeneratesSameCodes(TotpEntry a, TotpEntry b)
        => a.Algorithm == b.Algorithm
           && a.Digits == b.Digits
           && a.Period == b.Period
           && a.Secret is not null
           && b.Secret is not null
           && a.Secret.AsSpan().SequenceEqual(b.Secret);

    /// <summary>
    /// Saves local edits before contacting the sync provider, so a failed remote sync
    /// cannot discard a newly created authenticator entry.
    /// </summary>
    private async Task<bool> MutateEntriesAsync(Func<List<TotpEntry>, bool> mutate, CancellationToken cancellationToken)
    {
        var generation = _encryptionService.LockGeneration;
        await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
            if (!_encryptionService.IsUnlocked || generation != _encryptionService.LockGeneration)
                throw new InvalidOperationException("Der Authenticator wurde gesperrt.");
            if (!mutate(entries))
            {
                return false;
            }

            await SaveEntriesInternalAsync(entries, cancellationToken).ConfigureAwait(false);

            var isSyncConfigured = await _syncService.HasConfigurationAsync().ConfigureAwait(false);
            if (isSyncConfigured)
            {
                try
                {
                    var result = await (await IsReadOnlySyncAsync().ConfigureAwait(false)
                        ? _syncService.GetMergedAuthenticatorReadOnlyAsync(entries, cancellationToken)
                        : _syncService.GetMergedAuthenticatorAsync(entries, cancellationToken)).ConfigureAwait(false);

                    if (!TotpEntrySetComparer.AreEquivalent(entries, result.MergedEntries))
                        await SaveEntriesInternalAsync(result.MergedEntries, cancellationToken).ConfigureAwait(false);

                    Preferences.Set("AuthenticatorLastSync", DateTime.Now);
                }
                catch (Exception ex)
                {
                    if (ex is OperationCanceledException) throw;
                    MainThread.BeginInvokeOnMainThread(async () =>
                    {
                        if (Application.Current?.MainPage is Page page)
                            await page.DisplayAlert("Synchronisation", $"Der Eintrag wurde lokal gespeichert. Die Synchronisation ist fehlgeschlagen: {ex.Message}", "OK");
                    });
                }
            }

            return true;
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public TotpCode? GenerateCode(TotpEntry entry)
    {
        if (!_encryptionService.IsUnlocked || entry.Secret == null || entry.Secret.Length == 0)
        {
            return null;
        }

        try
        {
            var mode = entry.Algorithm switch
            {
                TotpAlgorithm.Sha256 => OtpHashMode.Sha256,
                TotpAlgorithm.Sha512 => OtpHashMode.Sha512,
                _ => OtpHashMode.Sha1
            };

            var totp = new Totp(entry.Secret, step: entry.Period, mode: mode, totpSize: entry.Digits);
            var now = DateTime.UtcNow;
            var code = totp.ComputeTotp(now);
            var remaining = totp.RemainingSeconds(now);

            return new TotpCode(code, remaining, entry.Period);
        }
        catch
        {
            return null;
        }
    }

    private async Task<List<TotpEntry>> LoadEntriesInternalAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_totpFilePath))
        {
            return new List<TotpEntry>();
        }

        var encryptedBytes = await File.ReadAllBytesAsync(_totpFilePath, cancellationToken).ConfigureAwait(false);
        if (encryptedBytes.Length == 0)
        {
            throw new InvalidDataException("Die vorhandene Authenticator-Datei ist leer.");
        }

        byte[]? decryptedBytes = null;
        try
        {
            decryptedBytes = _encryptionService.Decrypt(encryptedBytes);

            if (decryptedBytes.Length == 0)
            {
                throw new InvalidDataException("Die Authenticator-Datei enthält keinen gültigen Snapshot.");
            }

            try
            {
                var snapshot = JsonSerializer.Deserialize<TotpSnapshotDto>(decryptedBytes, _jsonOptions);
                if (snapshot?.Entries is null)
                    throw new InvalidDataException("Die Authenticator-Datei enthält keine Einträge-Liste.");
                return snapshot.Entries.Select(e => e.ToModel(allowIncompleteLocalEntry: true)).ToList();
            }
            catch (Exception ex)
            {
                 throw new InvalidDataException("Die Authenticator-Datei ist beschädigt.", ex);
            }
        }
        catch (Exception ex) when (ex is not InvalidDataException)
        {
            // Decryption failed (or File read error handled above)
            throw new InvalidDataException("Fehler beim Entschlüsseln oder Lesen der Authenticator-Daten.", ex);
        }
        finally
        {
            if (decryptedBytes is not null)
            {
                // Sensible Daten aus dem Speicher löschen
                Array.Clear(decryptedBytes);
            }
        }
    }

    private async Task SaveEntriesInternalAsync(List<TotpEntry> entries, CancellationToken cancellationToken)
    {
        var dtos = entries.Select(TotpEntryDto.FromModel).ToList();
        var snapshot = new TotpSnapshotDto
        {
            Entries = dtos,
            ExportedAt = DateTimeOffset.UtcNow
        };

        var bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, _jsonOptions);
        byte[] encryptedBytes;
        try
        {
            encryptedBytes = _encryptionService.Encrypt(bytes);

            Directory.CreateDirectory(Path.GetDirectoryName(_totpFilePath)!);
            await AtomicFile.WriteAsync(_totpFilePath, encryptedBytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Plain-Text JSON-Bytes aus dem Speicher löschen
            Array.Clear(bytes);
        }
        SnapshotSaved?.Invoke(entries.AsReadOnly());
        await TotpDeletionIndex.UpdateAsync(_encryptionService.SecureFiles, entries, encryptedBytes).ConfigureAwait(false);
    }

    /// <summary>
    /// Exports TOTP entries encrypted with a file password, similar to vault exports.
    /// </summary>
    public async Task<byte[]> ExportWithFilePasswordAsync(string filePassword, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            NewPasswordPolicy.Validate(filePassword, nameof(filePassword));
            EnsureUnlocked();

            const int SaltSizeBytes = 16;
            const int Pbkdf2Iterations = 600_000;

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // 1. Klardaten auslesen
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var dtos = entries.Select(TotpEntryDto.FromModel).ToList();

                var snapshot = new TotpSnapshotDto
                {
                    Entries = dtos,
                    ExportedAt = DateTimeOffset.UtcNow
                };

                var plainBytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, _jsonOptions);

                try
                {
                    // 2. Mit Datei-Passwort verschlüsseln (neue Salt/Key für Export)
                    var salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
                    var key = DeriveKey(filePassword, salt, Pbkdf2Iterations);
                    try
                    {
                        var encrypted = EncryptWithKey(plainBytes, key);
                        var verifier = CreateVerifier(key);

                        // 3. Format: { salt, verifier, iterations, cipherText }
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
                    // Plain-Text Daten aus dem Speicher löschen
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

    private static byte[] DeriveKey(string password, byte[] salt, int iterations)
    {
        const int KeySizeBytes = 32;
        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
        return pbkdf2.GetBytes(KeySizeBytes);
    }

    private static byte[] CreateVerifier(byte[] key)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(key);
    }

    public async Task ImportWithFilePasswordAsync(Stream stream, string filePassword, CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            ArgumentNullException.ThrowIfNull(stream);
            ArgumentException.ThrowIfNullOrWhiteSpace(filePassword);
            EnsureUnlocked();

            // 1. Datei lesen und parsen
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
                // 3. Klardaten in Tresor einfügen
                var snapshot = JsonSerializer.Deserialize<TotpSnapshotDto>(plainBytes, _jsonOptions)
                              ?? throw new InvalidOperationException("Ungültiges Snapshot-Format.");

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

                EntriesChanged?.Invoke(this, EventArgs.Empty);
            }
            finally
            {
                // Plain-Text Daten aus dem Speicher löschen
                Array.Clear(plainBytes);
            }
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    private static byte[] DecryptWithKey(byte[] data, byte[] key)
    {
        const int nonceLength = 12;
        const int tagLength = 16;

        if (data.Length < nonceLength + tagLength)
        {
            throw new InvalidDataException("Der Chiffretext der Authenticator-Sicherung ist unvollständig.");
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
        using var aes = new AesGcm(key, tagLength);
        aes.Decrypt(nonce, cipher, tag, plain);
        return plain;
    }

    private static byte[] EncryptWithKey(byte[] data, byte[] key)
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

    public async Task<List<TotpEntry>> GetEntriesForExportAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            EnsureUnlocked();

            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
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

    public async Task<Services.Vault.MergeResult<TotpEntry>> MergeEntriesAsync(
        IList<TotpEntry> incomingEntries,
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
            var backup = JsonSerializer.Deserialize<Models.AuthenticatorBackupDto>(json, _jsonOptions)
                         ?? throw new InvalidOperationException("Ungültiges Backup-Format.");

            var incomingEntries = backup.Entries.Select(dto => dto.ToModel()).ToList();
            await MergeEntriesAsync(incomingEntries, cancellationToken).ConfigureAwait(false);

            EntriesChanged?.Invoke(this, EventArgs.Empty);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }

    public async Task SyncAfterUnlockAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!await _syncService.HasConfigurationAsync().ConfigureAwait(false)) return;

            EnsureUnlocked();
            var changed = false;
            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var result = await (await IsReadOnlySyncAsync().ConfigureAwait(false)
                    ? _syncService.GetMergedAuthenticatorReadOnlyAsync(entries, cancellationToken)
                    : _syncService.GetMergedAuthenticatorAsync(entries, cancellationToken)).ConfigureAwait(false);
                changed = !TotpEntrySetComparer.AreEquivalent(entries, result.MergedEntries);
                if (changed)
                    await SaveEntriesInternalAsync(result.MergedEntries, cancellationToken).ConfigureAwait(false);
                Preferences.Set("AuthenticatorLastSync", DateTime.Now);
            }
            finally
            {
                _syncLock.Release();
            }
            if (changed) EntriesChanged?.Invoke(this, EventArgs.Empty);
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
        return mode == SyncAccessMode.ReadMerge;
    }

    public async Task LoadFromSyncAsync(CancellationToken cancellationToken = default)
    {
        using var dataOperation = AppDataOperations.Shared.BeginOperation();
        try
        {
            if (!await _syncService.HasConfigurationAsync().ConfigureAwait(false)) return;

            EnsureUnlocked();
            var changed = false;
            await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var entries = await LoadEntriesInternalAsync(cancellationToken).ConfigureAwait(false);
                var result = await _syncService.GetMergedAuthenticatorReadOnlyAsync(entries, cancellationToken).ConfigureAwait(false);
                changed = !TotpEntrySetComparer.AreEquivalent(entries, result.MergedEntries);
                if (changed)
                    await SaveEntriesInternalAsync(result.MergedEntries, cancellationToken).ConfigureAwait(false);
                Preferences.Set("AuthenticatorLastSync", DateTime.Now);
            }
            finally
            {
                _syncLock.Release();
            }

            if (changed) EntriesChanged?.Invoke(this, EventArgs.Empty);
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
                // Delete TOTP data file
                if (File.Exists(_totpFilePath))
                {
                    File.Delete(_totpFilePath);
                }

                // Reset encryption service (clears password and key file)
                await _encryptionService.ResetAsync().ConfigureAwait(false);
                TotpDeletionIndex.Clear(_encryptionService.SecureFiles);
                SnapshotSaved?.Invoke([]);
            }
            finally
            {
                _syncLock.Release();
            }

            EntriesChanged?.Invoke(this, EventArgs.Empty);
        }
        catch
        {
            dataOperation.Failed();
            throw;
        }
    }
}

public record TotpCode(string Code, int RemainingSeconds, int Period);

public sealed record TotpImportResult(IReadOnlyList<TotpEntry> Added, int Duplicates, int Unsupported);
