using Password_Phrase_Producer.Services.Vault;
using Password_Phrase_Producer.Models;
using System.Text.Json;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class VaultMergeSecurityTests
{
    [Fact]
    public void SameRevisionDeletionSurvivesMergeInEitherDirectionAndDuplicateIds()
    {
        var current = new PasswordVaultEntry();
        var deleted = current.Clone();
        deleted.IsDeleted = true;
        var merge = new VaultMergeService();
        Assert.True(Assert.Single(merge.MergeEntries<PasswordVaultEntry>([current], [deleted]).MergedEntries).IsDeleted);
        Assert.True(Assert.Single(merge.MergeEntries<PasswordVaultEntry>([deleted], [current]).MergedEntries).IsDeleted);
        Assert.True(Assert.Single(merge.MergeEntries<PasswordVaultEntry>([], [current, deleted]).MergedEntries).IsDeleted);
        current.ModifiedAt = deleted.ModifiedAt.AddTicks(1);
        Assert.False(Assert.Single(merge.MergeEntries<PasswordVaultEntry>([deleted], [current]).MergedEntries).IsDeleted);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"entries\":null}")]
    [InlineData("{\"entries\":[null]}")]
    public void InvalidDataSnapshotIsNotAnEmptyVault(string json)
    {
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<PasswordVaultSnapshotDto>(json, options));
        Assert.Empty(JsonSerializer.Deserialize<PasswordVaultSnapshotDto>("{\"entries\":[]}", options)!.Entries);
    }

    [Fact]
    public void IncompleteSyncDocumentCannotSilentlyOverwriteMissingSections()
    {
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        const string missing = """{"passwordVault":[],"authenticator":[]}""";
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<SyncModels.ExternalVaultContent>(missing, options));
        const string complete = """{"passwordVault":[],"dataVault":[],"authenticator":[]}""";
        Assert.Empty(JsonSerializer.Deserialize<SyncModels.ExternalVaultContent>(complete, options)!.DataVault);
    }

    [Fact]
    public void DuplicateIdsFromBackupKeepOnlyNewestEntry()
    {
        var id = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var existing = new[]
        {
            new TestEntry(id, now.AddHours(-2), "old-local"),
            new TestEntry(id, now.AddHours(-1), "new-local")
        };
        var incoming = new[]
        {
            new TestEntry(id, now.AddMinutes(-30), "new-backup"),
            new TestEntry(id, now.AddHours(-3), "old-backup")
        };

        var result = new VaultMergeService().MergeEntries(existing, incoming);

        Assert.Single(result.MergedEntries);
        Assert.Equal("new-backup", result.MergedEntries[0].Value);
        Assert.Equal(1, result.UpdatedCount);
    }

    private sealed record TestEntry(Guid Id, DateTimeOffset ModifiedAt, string Value) : IIdentifiable, ITimestamped;
}
