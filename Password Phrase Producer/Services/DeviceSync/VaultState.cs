using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;

namespace Password_Phrase_Producer.Services.DeviceSync;

public enum VaultKind { Password, Data, Authenticator }
public enum ArchiveReason { Edited, Deleted, Merged, Restored, LegacyPassword }

public interface ISyncVault
{
    Task<VaultState> GetStateAsync(CancellationToken token);
    Task SaveStateAsync(VaultState state, string expectedFingerprint, CancellationToken token);
}

internal static class SnapshotJson
{
    internal static T Copy<T>(T source)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(source);
        try { return JsonSerializer.Deserialize<T>(bytes) ?? throw new InvalidDataException(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    // Sort object keys, including dictionaries. Array order matters for codes and their status.
    internal static string Hash<T>(T source)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(source);
        using var buffer = new MemoryStream();
        try
        {
            using var document = JsonDocument.Parse(bytes);
            using (var writer = new Utf8JsonWriter(buffer)) Write(writer, document.RootElement);
            return Convert.ToHexString(SHA256.HashData(buffer.GetBuffer().AsSpan(0, (int)buffer.Length)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        }
    }

    private static void Write(Utf8JsonWriter writer, JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            writer.WriteStartObject();
            foreach (var property in value.EnumerateObject().OrderBy(x => x.Name, StringComparer.Ordinal))
            {
                writer.WritePropertyName(property.Name);
                Write(writer, property.Value);
            }
            writer.WriteEndObject();
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            writer.WriteStartArray();
            foreach (var item in value.EnumerateArray()) Write(writer, item);
            writer.WriteEndArray();
        }
        else value.WriteTo(writer);
    }
}

public sealed class SyncItem
{
    public Guid Id { get; set; }
    public PasswordVaultEntryDto? Password { get; set; }
    public TotpEntryDto? Totp { get; set; }
    public bool IsDeleted { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
    public Guid Origin { get; set; }
    public Guid Revision { get; set; }
    public Guid? DraftId { get; set; }
    public HashSet<Guid> Ancestors { get; set; } = [];
    public Dictionary<string, Guid> Fields { get; set; } = [];

    public SyncItem Clone() => SnapshotJson.Copy(this);
    public bool ContainsRevision(Guid rev) => rev == Revision || Ancestors.Contains(rev);
    public string Fingerprint() => SnapshotJson.Hash(new
    {
        Id, Password, Totp, IsDeleted, ModifiedAt, Origin, Revision, DraftId,
        Ancestors = Ancestors.Order(), Fields
    });
}

public sealed class ArchivedEntry
{
    public Guid Id { get; set; }
    public SyncItem Item { get; set; } = new();
    public DateTimeOffset ArchivedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public Guid Origin { get; set; }
    public ArchiveReason Reason { get; set; }
    public string Fingerprint() => SnapshotJson.Hash(new { Id, ArchivedAt, ExpiresAt, Origin, Reason, Item = Item.Fingerprint() });
}

public sealed partial class VaultState
{
    public const int SchemaVersion = 7;
    [JsonPropertyName("version"), JsonRequired]
    public int Version { get; set; } = SchemaVersion;
    public VaultKind Kind { get; set; }
    [JsonRequired] public Dictionary<Guid, SyncItem> Items { get; set; } = [];
    [JsonRequired] public Dictionary<Guid, ArchivedEntry> Trash { get; set; } = [];
    [JsonRequired] public HashSet<Guid> Purged { get; set; } = [];
    [JsonRequired] public Dictionary<Guid, Guid> Aliases { get; set; } = [];
    [JsonRequired] public HashSet<Guid> DiscardedDrafts { get; set; } = [];

    public VaultState Clone() => SnapshotJson.Copy(this);
    public string Fingerprint() => SnapshotJson.Hash(new
    {
        Version, Kind, Items = Items.ToDictionary(x => x.Key, x => x.Value.Fingerprint()),
        Trash = Trash.ToDictionary(x => x.Key, x => x.Value.Fingerprint()),
        Purged = Purged.Order(), Aliases, DiscardedDrafts = DiscardedDrafts.Order()
    });

    public Guid Resolve(Guid id)
    {
        var remaining = Aliases.Count;
        while (Aliases.TryGetValue(id, out var next))
        {
            if (--remaining < 0) throw Invalid();
            id = next;
        }
        return id;
    }

    private static InvalidDataException Invalid() => new("Ungültige oder widersprüchliche Tresorfassungen.");

    public void Validate(bool allowIncompleteTotp = false)
    {
        if (Version != SchemaVersion || !Enum.IsDefined(Kind) || Items == null || Trash == null ||
            Purged == null || Aliases == null || DiscardedDrafts == null ||
            Purged.Contains(Guid.Empty) || DiscardedDrafts.Contains(Guid.Empty)) throw Invalid();
        var revisions = new HashSet<Guid>();
        foreach (var (id, item) in Items)
        {
            if (item == null || id != item.Id || Purged.Contains(item.Revision)) throw Invalid();
            Check(item);
        }
        foreach (var (id, entry) in Trash)
        {
            if (entry?.Item == null || entry.Id != id || id != entry.Item.Revision || entry.Item.IsDeleted ||
                entry.Item.DraftId != null || !Enum.IsDefined(entry.Reason) || entry.ArchivedAt == default ||
                entry.ExpiresAt <= entry.ArchivedAt || entry.ExpiresAt - entry.ArchivedAt > TimeSpan.FromDays(7) ||
                Purged.Contains(id) || !Items.ContainsKey(Resolve(entry.Item.Id))) throw Invalid();
            Check(entry.Item);
        }
        foreach (var key in Aliases.Keys)
            if (key == Guid.Empty || Items.ContainsKey(key) || !Items.ContainsKey(Resolve(key))) throw Invalid();

        void Check(SyncItem item)
        {
            if (item.Id == Guid.Empty || item.Revision == Guid.Empty || !revisions.Add(item.Revision) ||
                item.ModifiedAt == default || item.Ancestors == null || item.Fields == null ||
                item.Ancestors.Contains(item.Revision) || item.Ancestors.Contains(Guid.Empty) ||
                item.Fields.Any(p => string.IsNullOrEmpty(p.Key) || !item.ContainsRevision(p.Value)) ||
                item.DraftId == Guid.Empty || (item.DraftId.HasValue != !string.IsNullOrEmpty(item.Password?.PendingPassword)) ||
                (item.DraftId is Guid draft && DiscardedDrafts.Contains(draft))) throw Invalid();
            if (item.IsDeleted)
            {
                if (item.Password != null || item.Totp != null) throw Invalid();
            }
            else if (Kind == VaultKind.Authenticator)
            {
                if (item.Password != null || item.Totp is not { IsDeleted: false } t || t.Id != item.Id ||
                    t.ModifiedAt != item.ModifiedAt) throw Invalid();
                _ = t.ToModel(allowIncompleteTotp);
            }
            else
            {
                if (item.Totp != null || item.Password is not { IsDeleted: false } p || p.Id != item.Id ||
                    p.ModifiedAt != item.ModifiedAt || p.PreviousPassword != "" || p.Password == null ||
                    p.Label == null || p.Username == null || p.Category == null || p.PendingPassword == null ||
                    p.BackupCodes == null || p.BackupCodeUses == null || p.AuthenticatorEntryId == Guid.Empty ||
                    p.Url == null || p.FreeText == null || p.Notes == null) throw Invalid();
                if (!p.ToModel().BackupCodes.SequenceEqual(p.BackupCodes)) throw Invalid();
            }
        }
    }

    public bool Prune(DateTimeOffset now)
    {
        var expired = Trash.Where(x => x.Value.ExpiresAt <= now || Purged.Contains(x.Key)).Select(x => x.Key).ToArray();
        foreach (var id in expired) Purge(id);
        return expired.Length != 0;
    }

    public void Purge(Guid id)
    {
        if (Trash.Remove(id)) Purged.Add(id);
    }

    public void Archive(SyncItem old, ArchiveReason reason, DateTimeOffset now, Guid origin)
    {
        if (old.IsDeleted || Purged.Contains(old.Revision)) return;
        if (Trash.TryGetValue(old.Revision, out var existing) && existing.ArchivedAt <= now) return;
        var copy = old.Clone();
        if (copy.Password != null) copy.Password.PendingPassword = "";
        copy.DraftId = null;
        Trash[copy.Revision] = new ArchivedEntry
        {
            Id = copy.Revision, Item = copy, ArchivedAt = now, ExpiresAt = now.AddDays(7),
            Origin = origin, Reason = reason
        };
    }
}
