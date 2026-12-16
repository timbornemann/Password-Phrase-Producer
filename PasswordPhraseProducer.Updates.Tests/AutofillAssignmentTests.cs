using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class AutofillAssignmentTests
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-03-01T10:00:00Z");
    private static readonly string First = new('A', 64);
    private static readonly string Second = new('D', 64);

    private static PasswordVaultEntry Assigned()
    {
        var entry = new PasswordVaultEntry
        {
            Password = "original", ModifiedAt = Start,
            AdditionalWebsites = ["https://Login.Example.org:8443/path?q=hidden"],
            AndroidApps = [new("org.example.client", [Second, First])]
        };
        AutofillAssignments.SaveEdit(entry, null);
        return entry;
    }

    [Fact]
    public void SchemaSixIsOrderIndependentAndUsesDeepCopies()
    {
        var entry = Assigned();
        var dto = PasswordVaultEntryDto.FromModel(entry);
        var older = new PasswordVaultEntryDto { BackupCodesReplacedAt = Start };
        Assert.Equal(6, PasswordVaultSnapshotCodec.RequiredVersion([older, dto]));
        Assert.Equal(6, PasswordVaultSnapshotCodec.RequiredVersion([dto, older]));
        var snapshot = PasswordVaultSnapshotCodec.Write(new() { Entries = [dto] }, Options);
        using var json = JsonDocument.Parse(snapshot);
        Assert.Equal(6, json.RootElement.GetProperty("schemaVersion").GetInt32());
        var read = Assert.Single(PasswordVaultSnapshotCodec.Read(snapshot, Options).Entries).ToModel();
        Assert.Equal("https://login.example.org:8443", Assert.Single(read.AdditionalWebsites));
        Assert.Equal(new[] { First, Second }, Assert.Single(read.AndroidApps).CertificateSha256);
        Assert.True(PasswordEntrySetComparer.AreEquivalent([entry], [read]));
        var clone = read.Clone();
        clone.AndroidApps[0].CertificateSha256[0] = Second;
        clone.AdditionalWebsites[0] = "https://example.net";
        clone.AutofillChanges.Clear();
        Assert.False(PasswordEntrySetComparer.AreEquivalent([clone], [read]));
        Assert.True(PasswordEntrySetComparer.AreEquivalent([entry], [read]));
        entry.IsDeleted = true;
        var deleted = PasswordVaultEntryDto.FromModel(entry);
        Assert.Null(deleted.AdditionalWebsites);
        Assert.Null(deleted.AndroidApps);
        Assert.Null(deleted.AutofillChanges);
        Assert.Equal(2, PasswordVaultSnapshotCodec.RequiredVersion([deleted]));
    }

    [Fact]
    public void InvalidBindingsAndOlderFormatsWithUnprotectedAssignmentsAreRejected()
    {
        var entry = Assigned();
        foreach (var app in new AndroidAppBinding[]
        {
            new("org.example.client", []), new("org.example.client", [First, First]),
            new("org.example.client", [new string('Z', 64)]), new("org.exa mple", [First])
        })
        {
            var dto = PasswordVaultEntryDto.FromModel(entry);
            dto.AndroidApps = [app];
            Assert.Throws<InvalidDataException>(() => dto.ToModel());
        }
        var malformed = PasswordVaultEntryDto.FromModel(entry);
        malformed.AdditionalWebsites = ["http://example.org"];
        Assert.Throws<InvalidDataException>(() => malformed.ToModel());
        Assert.Throws<InvalidDataException>(() => PasswordVaultSnapshotCodec.Read(
            """{"schemaVersion":5,"entries":{"items":[{"additionalWebsites":["https://example.org"]}]}}"""u8.ToArray(), Options));
    }

    [Fact]
    public void OfflineChangesToAnotherTargetCannotRestoreRevokedPermissions()
    {
        var start = Assigned();
        var remove = start.Clone();
        remove.ModifiedAt = Start.AddMinutes(1);
        remove.AdditionalWebsites = [];
        remove.AndroidApps = [];
        AutofillAssignments.SaveEdit(remove, start);
        var unrelated = start.Clone();
        unrelated.ModifiedAt = Start.AddMinutes(2);
        unrelated.Password = "updated";
        unrelated.AdditionalWebsites = [.. start.AdditionalWebsites, "https://other.example.org"];
        AutofillAssignments.SaveEdit(unrelated, start);
        foreach (var result in new[] { Merge(remove, unrelated), Merge(unrelated, remove) })
        {
            Assert.Equal("updated", result.Password);
            Assert.Equal("https://other.example.org", Assert.Single(result.AdditionalWebsites));
            Assert.Empty(result.AndroidApps);
            Assert.Equal(3, result.AutofillChanges.Count);
            Assert.Same(result, Merge(result, start));
            Assert.Same(result, Merge(result, unrelated));
        }
    }

    [Fact]
    public void ConflictingSignaturesWithIdenticalTimeRevokeInEitherDirection()
    {
        var left = Assigned();
        var right = left.Clone();
        right.AndroidApps = [new("org.example.client", [First])];
        foreach (var result in new[] { Merge(left, right), Merge(right, left) })
        {
            Assert.Empty(result.AndroidApps);
            Assert.Single(result.AdditionalWebsites);
            Assert.Same(result, Merge(result, left));
            Assert.Same(result, Merge(result, right));
        }
    }

    private static PasswordVaultEntry Merge(PasswordVaultEntry local, PasswordVaultEntry incoming) =>
        Assert.Single(new VaultMergeService().MergeEntries<PasswordVaultEntry>([local], [incoming]).MergedEntries);
}
