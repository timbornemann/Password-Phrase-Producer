using System.Text.Json;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Storage;

/// <summary>Reads legacy snapshots and writes a shape that legacy readers cannot silently truncate.</summary>
internal static class PasswordVaultSnapshotCodec
{
    // Both local snapshots and sync files must block readers that would discard a field on save.
    internal static int RequiredVersion(IEnumerable<PasswordVaultEntryDto> entries)
    {
        var version = 2;
        foreach (var entry in entries)
        {
            if (entry.IsDeleted) continue;
            if (entry.AuthenticatorEntryId is Guid id && id != Guid.Empty) return 4;
            if (entry.BackupCodes is { Length: > 0 }) version = 3;
        }
        return version;
    }

    internal static byte[] Write(PasswordVaultSnapshotDto snapshot, JsonSerializerOptions options)
        => JsonSerializer.SerializeToUtf8Bytes(new VersionedSnapshot
        {
            SchemaVersion = RequiredVersion(snapshot.Entries),
            Entries = new EntryCollection { Items = snapshot.Entries },
            ExportedAt = snapshot.ExportedAt
        }, options);

    internal static PasswordVaultSnapshotDto Read(byte[] bytes, JsonSerializerOptions options)
    {
        using var document = JsonDocument.Parse(bytes);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("entries", out var entries))
            throw new InvalidDataException("Der Passwort-Tresor enthält keinen gültigen Snapshot.");
        if (root.TryGetProperty("schemaVersion", out var version))
        {
            if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var number) || number is not (2 or 3 or 4))
                throw new InvalidDataException("Dieser Passwort-Tresor benötigt eine neuere App-Version.");
            if (entries.ValueKind != JsonValueKind.Object || !entries.TryGetProperty("items", out entries))
                throw new InvalidDataException("Ungültiger Passwort-Tresor-Snapshot.");
        }
        if (entries.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Ungültige Einträge im Passwort-Tresor.");
        var items = entries.Deserialize<List<PasswordVaultEntryDto>>(options)
                    ?? throw new InvalidDataException("Ungültige Einträge im Passwort-Tresor.");
        if (items.Any(entry => entry is null))
            throw new InvalidDataException("Der Passwort-Tresor enthält einen ungültigen Eintrag.");
        return new PasswordVaultSnapshotDto
        {
            Entries = items,
            ExportedAt = root.TryGetProperty("exportedAt", out var exported) ? exported.GetDateTimeOffset() : default
        };
    }

    private sealed class VersionedSnapshot
    {
        public int SchemaVersion { get; set; }
        public EntryCollection Entries { get; set; } = new();
        public DateTimeOffset ExportedAt { get; set; }
    }

    private sealed class EntryCollection
    {
        public IList<PasswordVaultEntryDto> Items { get; set; } = new List<PasswordVaultEntryDto>();
    }
}
