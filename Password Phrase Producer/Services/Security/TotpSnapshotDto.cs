using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Password_Phrase_Producer.Services.Security;

public class TotpSnapshotDto : IJsonOnDeserialized
{
    [JsonRequired]
    public List<TotpEntryDto> Entries { get; set; } = new();
    public DateTimeOffset ExportedAt { get; set; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (Entries is null || Entries.Any(entry => entry is null))
            throw new JsonException("Der Authenticator enthält keine gültige Einträge-Liste.");
    }
}
