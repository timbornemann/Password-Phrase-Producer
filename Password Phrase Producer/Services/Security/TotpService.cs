using PasswordPhraseProducer.Updates;
using Password_Phrase_Producer.Services.DeviceSync;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using OtpNet;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security.Otp;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.Security;

public class TotpService : ISyncVault
{
    private const VaultKind Kind = VaultKind.Authenticator;
    private readonly VaultStateStore _states;
    private const string TotpFileName = "totp_data.json.enc";
    private readonly string _totpFilePath;
    private readonly TotpEncryptionService _encryptionService;
    private readonly Services.Vault.VaultMergeService _vaultMergeService;
    private readonly JsonSerializerOptions _jsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private readonly SemaphoreSlim _syncLock = new(1, 1);

    public event EventHandler? EntriesChanged;
    // Observers run after the write commits and must not retain or modify these entries.
    internal event Action<IReadOnlyList<TotpEntry>>? SnapshotSaved;

    public bool IsUnlocked => _encryptionService.IsUnlocked;
    public bool HasPassword => _encryptionService.HasPassword;


    public TotpService(
        TotpEncryptionService encryptionService,
        Services.Vault.VaultMergeService vaultMergeService)
    {
        _encryptionService = encryptionService;
        _vaultMergeService = vaultMergeService;
        _totpFilePath = Path.Combine(FileSystem.AppDataDirectory, TotpFileName);
        _states = new(Kind, _syncLock, () => _encryptionService.LockGeneration, EnsureUnlocked,
            LoadStateInternalAsync, WriteStateInternalAsync, () => EntriesChanged?.Invoke(this, EventArgs.Empty));
        _encryptionService.OnOpened = token => _states.GetStateAsync(token);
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
            if (!SyncTransaction.Exists(_totpFilePath) || linked.Count == 0) return [];
            var ciphertext = await SyncTransaction.ReadAsync(_totpFilePath, token).ConfigureAwait(false);
            var plaintext = TotpEncryptionService.DecryptWithKey(ciphertext, key);
            try
            {
                using var secrets = new ScopedSecrets();
                var options = new JsonSerializerOptions(_jsonOptions) { Converters = { secrets } };
                using var document = JsonDocument.Parse(plaintext);
                var root = document.RootElement;
                var candidates = new Dictionary<Guid, JsonElement>();
                if (VaultStateCodec.IsCurrent(root, Kind))
                {
                    foreach (var (id, value, _) in VaultStateCodec.CurrentItems(root, Kind))
                        if (linked.Contains(id) && value.ValueKind != JsonValueKind.Null)
                            candidates.Add(id, value);
                }
                else
                {
                    if (root.GetProperty("entries").ValueKind != JsonValueKind.Array)
                        throw new InvalidDataException("Ungültige Authenticator-Datei.");
                    // Duplicate IDs, including a deleted or broken copy, are ambiguous.
                    foreach (var entry in root.GetProperty("entries").EnumerateArray())
                    {
                        if (entry.ValueKind != JsonValueKind.Object || !entry.TryGetProperty("id", out var identifier) ||
                            identifier.ValueKind != JsonValueKind.String || !identifier.TryGetGuid(out var id) ||
                            id == Guid.Empty || !linked.Contains(id)) continue;
                        if (!candidates.TryAdd(id, entry)) candidates[id] = default;
                    }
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
                using var document = JsonDocument.Parse(plaintext);
                var root = document.RootElement;
                if (VaultStateCodec.IsCurrent(root, Kind))
                {
                    foreach (var (id, value, modified) in VaultStateCodec.CurrentItems(root, Kind))
                    {
                        if (value.ValueKind == JsonValueKind.Null)
                            entries.Add(new TotpEntry { Id = id, IsDeleted = true, ModifiedAt = modified });
                        else
                            entries.Add((value.Deserialize<TotpEntryDto>(options) ?? throw new InvalidDataException())
                                .ToModel(allowIncompleteLocalEntry: true));
                    }
                }
                else
                {
                    var snapshot = root.Deserialize<TotpSnapshotDto>(options)
                        ?? throw new InvalidDataException("Die Authenticator-Datei enthält keinen gültigen Snapshot.");
                    foreach (var dto in snapshot.Entries)
                        entries.Add(dto.ToModel(allowIncompleteLocalEntry: true));
                }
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var entries = Materialize(state);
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
    /// large export is saved only once. Accounts that already exist with the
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

    private async Task<bool> MutateEntriesAsync(Func<List<TotpEntry>, bool> mutate, CancellationToken cancellationToken)
    {
        var generation = _encryptionService.LockGeneration;
        await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
            var entries = Materialize(state);
            if (!_encryptionService.IsUnlocked || generation != _encryptionService.LockGeneration)
                throw new InvalidOperationException("Der Authenticator wurde gesperrt.");
            if (!mutate(entries))
            {
                return false;
            }

            await SaveEntriesInternalAsync(state, entries, cancellationToken).ConfigureAwait(false);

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

    public Task<VaultState> GetStateAsync(CancellationToken token) => _states.GetStateAsync(token);

    public Task SaveStateAsync(VaultState state, string expectedFingerprint, CancellationToken token) =>
        _states.SaveStateAsync(state, expectedFingerprint, token);

    private static List<TotpEntry> Materialize(VaultState state) =>
        state.Totps().Select(dto => dto.ToModel(allowIncompleteLocalEntry: true)).ToList();

    private async Task<VaultState> LoadStateInternalAsync(CancellationToken token, bool maintain = true)
    {
        EnsureUnlocked();
        var generation = _encryptionService.LockGeneration;
        if (!SyncTransaction.Exists(_totpFilePath)) return new VaultState { Kind = Kind };
        var encrypted = await SyncTransaction.ReadAsync(_totpFilePath, token).ConfigureAwait(false);
        if (encrypted.Length == 0) throw new InvalidDataException("Die vorhandene Authenticator-Datei ist leer.");
        byte[] bytes;
        try { bytes = _encryptionService.Decrypt(encrypted); }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException("Die Authenticator-Datei lässt sich nicht entschlüsseln.", ex);
        }
        try
        {
            var state = VaultStateCodec.Read(bytes, Kind, out var migrated, allowIncompleteTotp: true);
            if (generation != _encryptionService.LockGeneration) throw new OperationCanceledException();
            if (maintain && (state.Prune(DateTimeOffset.UtcNow) || migrated))
                await WriteStateInternalAsync(state, token).ConfigureAwait(false);
            return state;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private Task SaveEntriesInternalAsync(VaultState state, List<TotpEntry> entries, CancellationToken token)
    {
        state.UpdateTotp(entries.Select(TotpEntryDto.FromModel));
        return WriteStateInternalAsync(state, token);
    }

    private async Task WriteStateInternalAsync(VaultState state, CancellationToken token)
    {
        EnsureUnlocked();
        var generation = _encryptionService.LockGeneration;
        var bytes = VaultStateCodec.Write(state, allowIncompleteTotp: true);
        byte[] encrypted;
        try { encrypted = _encryptionService.Encrypt(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        token.ThrowIfCancellationRequested();
        if (generation != _encryptionService.LockGeneration) throw new OperationCanceledException();
        Directory.CreateDirectory(Path.GetDirectoryName(_totpFilePath)!);
        await SyncTransaction.WriteAsync(_totpFilePath, encrypted, token).ConfigureAwait(false);
        var entries = Materialize(state);
        await TotpDeletionIndex.UpdateAsync(_encryptionService.SecureFiles, entries, encrypted).ConfigureAwait(false);
        SyncTransaction.AfterCommit(() =>
        {
            try { SnapshotSaved?.Invoke(entries.AsReadOnly()); }
            finally
            {
                foreach (var entry in entries)
                    if (entry.Secret != null) CryptographicOperations.ZeroMemory(entry.Secret);
            }
        });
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
                var state = await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false);
                var plainBytes = VaultStateCodec.Write(state);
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
                return Materialize(await LoadStateInternalAsync(cancellationToken).ConfigureAwait(false));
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
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("entries", out var items) ||
                items.ValueKind != JsonValueKind.Array || root.EnumerateObject().Select(x => x.Name).Distinct().Count() != root.EnumerateObject().Count())
                throw new InvalidDataException("Ungültige Authenticator-Sicherung.");

            var backup = root.Deserialize<AuthenticatorBackupDto>(new JsonSerializerOptions(_jsonOptions)
            {
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
            });
            if (backup is not { Version: 1, Entries: not null } || backup.Entries.Any(e => e == null))
                throw new InvalidDataException("Die Authenticator-Sicherung hat ein unbekanntes Format.");
            foreach (var entry in backup.Entries) _ = entry.ToModel();
            var incoming = VaultState.FromTotp(backup.Entries);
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
                // Delete TOTP data file
                if (SyncTransaction.Exists(_totpFilePath))
                {
                    SyncTransaction.Delete(_totpFilePath);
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
