using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.DeviceSync;

/// <summary>The new shape has no legacy entries array. Old readers must fail before rewriting it.</summary>
internal static class VaultStateCodec
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    internal static byte[] Write(VaultState state, bool allowIncompleteTotp = false)
    {
        state.Validate(allowIncompleteTotp);
        return JsonSerializer.SerializeToUtf8Bytes(state, Options);
    }

    internal static VaultState Read(byte[] bytes, VaultKind expected, bool allowIncompleteTotp = false) =>
        Read(bytes, expected, out _, allowIncompleteTotp);

    internal static VaultState Read(byte[] bytes, VaultKind expected, out bool migrated,
        bool allowIncompleteTotp = false, byte[]? legacySource = null)
    {
        try
        {
            using var document = JsonDocument.Parse(bytes);
            var root = document.RootElement;
            RejectDuplicateProperties(root);
            migrated = !IsCurrent(root, expected);
            VaultState state;
            if (!migrated)
            {
                state = root.Deserialize<VaultState>(Options) ?? throw Invalid();
            }
            else if (expected == VaultKind.Authenticator)
            {
                var old = root.Deserialize<TotpSnapshotDto>(Options) ?? throw Invalid();
                for (var i = 0; i < old.Entries.Count; i++)
                {
                    if (old.Entries[i].Id == Guid.Empty) old.Entries[i].Id = MissingId(expected, i, legacySource);
                    if (!allowIncompleteTotp) _ = old.Entries[i].ToModel();
                }
                state = VaultState.FromTotp(old.Entries);
            }
            else
            {
                var old = expected == VaultKind.Password
                    ? PasswordVaultSnapshotCodec.Read(bytes, Options)
                    : root.Deserialize<PasswordVaultSnapshotDto>(Options) ?? throw Invalid();
                for (var i = 0; i < old.Entries.Count; i++)
                    if (old.Entries[i].Id == Guid.Empty) old.Entries[i].Id = MissingId(expected, i, legacySource);
                state = VaultState.FromPasswords(expected, old.Entries);
            }
            state.Validate(allowIncompleteTotp);
            return state;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or FormatException or OverflowException)
        {
            throw new InvalidDataException("Der Tresor enthält ungültige Daten.", ex);
        }
    }

    // A legacy backup's encrypted source is stable across imports. Do not derive identifiers from secrets.
    private static Guid MissingId(VaultKind kind, int index, byte[]? legacySource) =>
        legacySource is null ? Guid.NewGuid() : new Guid(HMACSHA256.HashData(legacySource,
            Encoding.ASCII.GetBytes(FormattableString.Invariant($"legacy-id/{kind}/{index}"))).AsSpan(0, 16));

    // Scoped reads inspect the live payloads only. In particular, do not decode secrets in the trash.
    internal static IEnumerable<(Guid Id, JsonElement Value, DateTimeOffset ModifiedAt)> CurrentItems(
        JsonElement root, VaultKind expected)
    {
        if (!IsCurrent(root, expected)) throw Invalid();
        var ids = new HashSet<Guid>();
        var payloadName = expected == VaultKind.Authenticator ? "totp" : "password";
        foreach (var property in root.GetProperty("items").EnumerateObject())
        {
            var item = property.Value;
            if (!Guid.TryParse(property.Name, out var id) || id == Guid.Empty || !ids.Add(id) ||
                item.GetProperty("id").GetGuid() != id) throw Invalid();
            var modified = item.GetProperty("modifiedAt").GetDateTimeOffset();
            var payload = item.GetProperty(payloadName);
            if (item.GetProperty("isDeleted").GetBoolean())
            {
                if (payload.ValueKind != JsonValueKind.Null) throw Invalid();
            }
            else if (payload.GetProperty("id").GetGuid() != id || payload.GetProperty("isDeleted").GetBoolean() ||
                     payload.GetProperty("modifiedAt").GetDateTimeOffset() != modified) throw Invalid();
            yield return (id, payload, modified);
        }
    }

    internal static bool IsCurrent(JsonElement root, VaultKind expected)
    {
        if (root.ValueKind != JsonValueKind.Object) throw Invalid();
        if (!root.TryGetProperty("version", out var version))
        {
            if (!root.TryGetProperty("entries", out var entries) ||
                root.EnumerateObject().Any(p => p.Name is not ("entries" or "exportedAt") &&
                    !(expected == VaultKind.Password && p.NameEquals("schemaVersion"))) ||
                entries.ValueKind == JsonValueKind.Object && entries.EnumerateObject().Any(p => !p.NameEquals("items")))
                throw Invalid();
            return false;
        }
        if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var number) ||
            number != VaultState.SchemaVersion || !root.TryGetProperty("kind", out var kind) ||
            kind.ValueKind != JsonValueKind.Number || !kind.TryGetInt32(out var value) || value != (int)expected ||
            root.TryGetProperty("entries", out _) || !root.TryGetProperty("items", out var items) ||
            items.ValueKind != JsonValueKind.Object) throw Invalid();
        return true;
    }

    // System.Text.Json on .NET 9 silently accepts duplicate names and keeps the last value.
    // Reject ambiguous records before a migration can persist the truncated data.
    internal static void RejectDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray()) RejectDuplicateProperties(item);
        }
        else if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw Invalid();
                RejectDuplicateProperties(property.Value);
            }
        }
    }

    private static InvalidDataException Invalid() =>
        new("Das Format wird nicht unterstützt oder die Daten gehören zu einem anderen Tresor.");
}
