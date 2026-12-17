using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.DeviceSync;

internal static class DeviceBackup
{
    private const int Iterations = 600_000;
    private static readonly JsonSerializerOptions Legacy = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };
    private sealed record Envelope(int Version, byte[] Salt, byte[] Vaults, byte[] History);
    private static InvalidDataException Invalid() => new("Das Gesamtbackup ist unvollständig, beschädigt oder nicht unterstützt.");

    internal static byte[] Export(DeviceSnapshot snapshot, string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        if (snapshot.Vaults.Count == 0) throw new InvalidOperationException("Es ist noch kein Tresor eingerichtet.");
        snapshot.Validate();
        var now = DateTimeOffset.UtcNow;
        foreach (var state in snapshot.Vaults) state.Prune(now);
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
        try
        {
            var vaults = Seal(snapshot.Vaults, key, "PPP-backup-v4/vaults"u8);
            // Bind the history to this exact set of encrypted vaults, including its authentication tag.
            var history = Seal(snapshot.History, key, SHA256.HashData(vaults));
            var result = JsonSerializer.SerializeToUtf8Bytes(new Envelope(4, salt, vaults, history), Options);
            if (result.Length > BackupInput.MaxBytes)
                throw new InvalidDataException("Das Gesamtbackup überschreitet die Grenze von 128 MiB.");
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static byte[] Seal<T>(T content, byte[] key, ReadOnlySpan<byte> context)
    {
        var clear = JsonSerializer.SerializeToUtf8Bytes(content, Options);
        try
        {
            if (clear.Length > BackupInput.MaxBytes) throw Invalid();
            var bytes = new byte[clear.Length + 28];
            RandomNumberGenerator.Fill(bytes.AsSpan(0, 12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(bytes.AsSpan(0, 12), clear, bytes.AsSpan(28), bytes.AsSpan(12, 16), context);
            return bytes;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private static T Open<T>(byte[] bytes, byte[] key, ReadOnlySpan<byte> context)
    {
        if (bytes.Length <= 28) throw Invalid();
        var clear = new byte[bytes.Length - 28];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(bytes.AsSpan(0, 12), bytes.AsSpan(28), bytes.AsSpan(12, 16), clear, context);
            using var document = JsonDocument.Parse(clear);
            VaultStateCodec.RejectDuplicateProperties(document.RootElement);
            return document.RootElement.Deserialize<T>(Options) ?? throw Invalid();
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    internal static async Task<DeviceSnapshot?> ReadAsync(Stream stream, string password, Func<Task<bool>> approveV2,
        CancellationToken token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        try
        {
            var json = await BackupInput.ReadJsonAsync(stream, token).ConfigureAwait(false);
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            VaultStateCodec.RejectDuplicateProperties(root);
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("version", out var version) ||
                version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var number)) throw Invalid();
            DeviceSnapshot snapshot;
            if (number == 4)
            {
                var file = root.Deserialize<Envelope>(Options) ?? throw Invalid();
                if (file.Salt.Length != 16) throw Invalid();
                var key = Rfc2898DeriveBytes.Pbkdf2(password, file.Salt, Iterations, HashAlgorithmName.SHA256, 32);
                try
                {
                    snapshot = new()
                    {
                        History = Open<SyncHistory>(file.History, key, SHA256.HashData(file.Vaults)),
                        Vaults = Open<List<VaultState>>(file.Vaults, key, "PPP-backup-v4/vaults"u8)
                    };
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
            else
            {
                if (number is not (2 or 3)) throw Invalid();
                var old = root.Deserialize<FullBackupDto>(Legacy) ?? throw Invalid();
                if (number == 3) FullBackupIntegrity.Verify(old, password, Legacy);
                else
                {
#pragma warning disable CS0618
                    if (old.Authenticator != null || old.IntegrityMac != null || old.IntegritySalt != null ||
                        old.IntegrityIterations != null) throw Invalid();
#pragma warning restore CS0618
                    if (!await approveV2().ConfigureAwait(false)) return null;
                }
                snapshot = new();
                ImportLegacy(old.PasswordVault, VaultKind.Password);
                ImportLegacy(old.DataVault, VaultKind.Data);
                ImportLegacy(old.AuthenticatorEncrypted, VaultKind.Authenticator);

                void ImportLegacy(PortableBackupDto? section, VaultKind kind)
                {
                    if (section == null) return;
                    token.ThrowIfCancellationRequested();
                    BackupInput.VerifyDecryptable(section, password, bytes =>
                    {
                        var source = SHA256.HashData(Encoding.ASCII.GetBytes(section.CipherText));
                        var state = VaultStateCodec.Read(bytes, kind, out var migrated, legacySource: source);
                        if (!migrated) throw Invalid();
                        // The file's random ciphertext identifies this particular imported revision.
                        // Re-reading the same old file must not create another concurrent branch.
                        foreach (var item in state.Items.Values)
                        {
                            item.Revision = new Guid(HMACSHA256.HashData(source, item.Id.ToByteArray()).AsSpan(0, 16));
                            item.Origin = Guid.Empty;
                            foreach (var field in item.Fields.Keys) item.Fields[field] = item.Revision;
                        }
                        snapshot.Vaults.Add(state);
                    }, passwordVault: kind == VaultKind.Password);
                }
            }
            token.ThrowIfCancellationRequested();
            snapshot.Validate();
            if (snapshot.Vaults.Count == 0) throw Invalid();
            foreach (var state in snapshot.Vaults) state.Prune(DateTimeOffset.UtcNow);
            return snapshot;
        }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException("Falsches Datei-Passwort oder beschädigtes Gesamtbackup.", ex);
        }
        catch (JsonException ex) { throw new InvalidDataException(Invalid().Message, ex); }
    }

    internal static SyncResult Compare(DeviceSnapshot current, DeviceSnapshot imported, Guid operation,
        DateTimeOffset time, Guid device, IReadOnlyDictionary<string, MergeChoice> choices)
    {
        current.Validate();
        imported.Validate();
        var kinds = current.Vaults.Concat(imported.Vaults).Select(v => v.Kind).Distinct().ToList();
        VaultState[] Expand(DeviceSnapshot snapshot) => kinds.Select(kind =>
            snapshot.Vaults.SingleOrDefault(x => x.Kind == kind) ?? new VaultState { Kind = kind }).ToArray();
        var preview = MergeEngine.Compare(Expand(current), Expand(imported), operation, time, device, choices);
        return new SyncResult
        {
            OperationId = operation, Preview = preview,
            Target = new DeviceSnapshot { Vaults = preview.Vaults, History = SyncHistory.Merge(current.History, imported.History) }
        };
    }
}
