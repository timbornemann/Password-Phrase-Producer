using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public class TotpEntryDtoTests
{
    [Fact]
    public void LegacyBase64SecretRemainsWireCompatibleWithoutASecretStringProperty()
    {
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        const string legacyJson = """{"secret":"AQIDBA==","algorithm":"Sha1","digits":6,"period":30}""";

        var dto = JsonSerializer.Deserialize<TotpEntryDto>(legacyJson, options)!;

        Assert.Equal(new byte[] { 1, 2, 3, 4 }, dto.Secret);
        Assert.Equal(dto.Secret, dto.ToModel().Secret);
        Assert.Equal(string.Empty, dto.ToModel().Category);
        Assert.Equal("Allgemein", dto.ToModel().DisplayCategory);
        Assert.Equal("AQIDBA==", JsonDocument.Parse(JsonSerializer.Serialize(dto, options))
            .RootElement.GetProperty("secret").GetString());
    }

    [Fact]
    public void MetadataEditSurvivesSnapshotRoundTripWithoutChangingOtpParameters()
    {
        var entry = new TotpEntry
        {
            Issuer = "Example",
            AccountName = "old",
            Category = "Privat",
            Secret = [1, 2, 3, 4],
            Algorithm = TotpAlgorithm.Sha512,
            Digits = 8,
            Period = 60,
            ModifiedAt = DateTimeOffset.UtcNow.AddMinutes(1)
        };
        var previousRevision = entry.ModifiedAt;
        var id = entry.Id;

        Assert.True(entry.UpdateMetadata(" Example Bank ", " user ", " Büro "));
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        var snapshot = new TotpSnapshotDto { Entries = [TotpEntryDto.FromModel(entry)] };
        var json = JsonSerializer.Serialize(snapshot, options);
        var restored = Assert.Single(JsonSerializer.Deserialize<TotpSnapshotDto>(json, options)!.Entries).ToModel();

        Assert.Equal("Example Bank", restored.Issuer);
        Assert.Equal("user", restored.AccountName);
        Assert.Equal("Büro", restored.Category);
        Assert.True(restored.ModifiedAt > previousRevision);
        Assert.Equal(id, restored.Id);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, restored.Secret);
        Assert.Equal(TotpAlgorithm.Sha512, restored.Algorithm);
        Assert.Equal(8, restored.Digits);
        Assert.Equal(60, restored.Period);
    }

    [Fact]
    public void MetadataEditSkipsUnchangedValuesAndCannotRestoreDeletedEntries()
    {
        var entry = new TotpEntry { AccountName = "Unbenannt" };
        var revision = entry.ModifiedAt;
        Assert.False(entry.UpdateMetadata(" ", " ", " "));
        Assert.Equal(revision, entry.ModifiedAt);

        entry.IsDeleted = true;
        Assert.Throws<InvalidOperationException>(() => entry.UpdateMetadata("Bank", "user", "Büro"));
        Assert.True(entry.IsDeleted);
        Assert.Equal(revision, entry.ModifiedAt);
    }
}
