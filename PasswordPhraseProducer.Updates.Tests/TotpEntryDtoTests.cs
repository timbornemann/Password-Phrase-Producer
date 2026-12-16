using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public class TotpEntryDtoTests
{
    [Theory]
    [InlineData("{}")]
    [InlineData("""{"Entries":null}""")]
    [InlineData("""{"Entries":[null]}""")]
    public void MissingOrIncompleteSnapshotIsNotAnEmptyStore(string json)
    {
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<TotpSnapshotDto>(json));
        Assert.Empty(JsonSerializer.Deserialize<TotpSnapshotDto>("""{"Entries":[]}""")!.Entries);
    }

    [Fact]
    public void BrokenActiveAccountCannotOverwriteAWorkingOneButCanStillBeDeletedLocally()
    {
        var account = new TotpEntryDto { Id = Guid.NewGuid(), AccountName = "legacy" };
        Assert.Throws<InvalidDataException>(() => account.ToModel());
        var local = account.ToModel(allowIncompleteLocalEntry: true);
        Assert.True(local.MarkDeleted());
        var tombstone = TotpEntryDto.FromModel(local).ToModel();
        Assert.Equal(account.Id, tombstone.Id);
        Assert.True(tombstone.IsDeleted);
        Assert.Null(tombstone.Secret);
    }

    [Theory]
    [InlineData("unknown", 6, 30)]
    [InlineData("99", 6, 30)]
    [InlineData("Sha1", 0, 30)]
    [InlineData("Sha256", 6, 0)]
    public void DoesNotGuessMalformedImportedOtpParameters(string algorithm, int digits, int period)
    {
        var account = new TotpEntryDto { Secret = [1], Algorithm = algorithm, Digits = digits, Period = period };
        Assert.Throws<InvalidDataException>(() => account.ToModel());
    }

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

    [Fact]
    public void DeletionBeatsASyncedCopyFromAFasterClockInBothMergeDirections()
    {
        var remote = new TotpEntry { ModifiedAt = DateTimeOffset.UtcNow.AddDays(1), Secret = [1, 2, 3] };
        var local = TotpEntryDto.FromModel(remote).ToModel();
        Assert.True(local.MarkDeleted());
        var revision = local.ModifiedAt;
        Assert.True(revision > remote.ModifiedAt);
        Assert.False(local.MarkDeleted());
        Assert.Equal(revision, local.ModifiedAt);
        var merge = new VaultMergeService();
        Assert.True(Assert.Single(merge.MergeEntries<TotpEntry>([remote], [local]).MergedEntries).IsDeleted);
        Assert.True(Assert.Single(merge.MergeEntries<TotpEntry>([local], [remote]).MergedEntries).IsDeleted);
    }
}
