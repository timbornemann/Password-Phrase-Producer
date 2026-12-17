using System.Text.Json;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Storage;

/// <summary>Reads legacy snapshots and writes a shape that legacy readers cannot silently truncate.</summary>
internal static class PasswordVaultSnapshotCodec
{
    // Snapshots must block readers that would discard a field on save.
    internal static int RequiredVersion(IEnumerable<PasswordVaultEntryDto> entries)
    {
        var version = 2;
        foreach (var entry in entries)
        {
            if (entry.IsDeleted) continue;
            if (entry.AdditionalWebsites is { Length: > 0 } || entry.AndroidApps is { Length: > 0 } ||
                entry.AutofillChanges is { Count: > 0 })
                return 6;
            // Undo and replacement revisions matter even if all current codes appear unused.
            if (entry.BackupCodesReplacedAt.HasValue || entry.BackupCodesModifiedAt.HasValue ||
                entry.BackupCodeUsageBaseModifiedAt.HasValue ||
                entry.BackupCodeUses?.Any(use => use is not null) == true)
                version = 5;
            if (version < 4 && entry.AuthenticatorEntryId is Guid id && id != Guid.Empty) version = 4;
            else if (version < 3 && entry.BackupCodes is { Length: > 0 }) version = 3;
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
            if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var number) || number is not (2 or 3 or 4 or 5 or 6))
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
        var required = RequiredVersion(items);
        if (version.ValueKind == JsonValueKind.Number ? version.GetInt32() < required : required == 6)
            throw new InvalidDataException($"Diese Einträge benötigen das Tresorformat {required}.");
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
