using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Password_Phrase_Producer.Models;

public class PasswordVaultSnapshotDto : IJsonOnDeserialized
{
    [JsonRequired]
    public IList<PasswordVaultEntryDto> Entries { get; set; } = new List<PasswordVaultEntryDto>();

    public DateTimeOffset ExportedAt { get; set; } = DateTimeOffset.UtcNow;

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (Entries is null || Entries.Any(entry => entry is null))
            throw new JsonException("Der Tresor enthält keine gültige Einträge-Liste.");
    }
}
