using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class BackupCodeStorageTests
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static readonly DateTimeOffset Changed = new(2026, 1, 2, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SnapshotPreservesTimestampsAndIndependentStatusArrays()
    {
        var entry = new PasswordVaultEntry
        {
            BackupCodes = ["0001-AB", "0002-XY", "0003-AB"],
            BackupCodesReplacedAt = Changed.AddMinutes(-4),
            BackupCodesModifiedAt = Changed.AddMinutes(-3),
            BackupCodeUsageBaseModifiedAt = Changed.AddMinutes(-3),
            ModifiedAt = Changed.AddMinutes(1),
            BackupCodeUses = [null, new(Changed, Changed), new(Changed.AddMinutes(1), null)]
        };
        var dto = PasswordVaultEntryDto.FromModel(entry);
        Assert.NotSame(entry.BackupCodeUses, dto.BackupCodeUses);
        Assert.NotSame(dto.BackupCodeUses, dto.ToModel().BackupCodeUses);
        var bytes = PasswordVaultSnapshotCodec.Write(new PasswordVaultSnapshotDto { Entries = [dto] }, Options);
        using var document = JsonDocument.Parse(bytes);
        Assert.Equal(5, document.RootElement.GetProperty("schemaVersion").GetInt32());
        var restored = Assert.Single(PasswordVaultSnapshotCodec.Read(bytes, Options).Entries).ToModel();
        Assert.Equal(entry.BackupCodeUses, restored.BackupCodeUses);
        Assert.Equal(entry.BackupCodesReplacedAt, restored.BackupCodesReplacedAt);
        Assert.Equal(entry.BackupCodesModifiedAt, restored.BackupCodesModifiedAt);
        Assert.Equal(entry.BackupCodeUsageBaseModifiedAt, restored.BackupCodeUsageBaseModifiedAt);
        Assert.True(PasswordEntrySetComparer.AreEquivalent([entry], [restored]));
        restored.BackupCodeUses[2] = null;
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [restored]));
        restored.BackupCodeUses[2] = entry.BackupCodeUses[2];
        restored.BackupCodesReplacedAt = null;
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [restored]));
        restored.BackupCodesReplacedAt = entry.BackupCodesReplacedAt;
        restored.BackupCodesModifiedAt = null;
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [restored]));
        restored.BackupCodesModifiedAt = entry.BackupCodesModifiedAt;
        restored.BackupCodeUsageBaseModifiedAt = null;
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [restored]));
    }

    [Fact]
    public void UsageUndoAndReplacementEachRequireVersionFiveButOldEntriesKeepTheirFormat()
    {
        var codes = new PasswordVaultEntryDto { BackupCodes = ["0001-AB"] };
        var linked = new PasswordVaultEntryDto { AuthenticatorEntryId = Guid.NewGuid() };
        Assert.Equal(3, PasswordVaultSnapshotCodec.RequiredVersion([codes]));
        Assert.Equal(4, PasswordVaultSnapshotCodec.RequiredVersion([linked, codes]));
        codes.BackupCodeUses = [new(Changed, Changed)];
        Assert.Equal(5, PasswordVaultSnapshotCodec.RequiredVersion([linked, codes]));
        codes.BackupCodeUses = [new(Changed, null)];
        Assert.Equal(5, PasswordVaultSnapshotCodec.RequiredVersion([codes]));
        var cleared = new PasswordVaultEntryDto { BackupCodesReplacedAt = Changed };
        Assert.Equal(5, PasswordVaultSnapshotCodec.RequiredVersion([cleared]));
        Assert.Equal(5, PasswordVaultSnapshotCodec.RequiredVersion([new() { BackupCodesModifiedAt = Changed }]));
        Assert.Equal(5, PasswordVaultSnapshotCodec.RequiredVersion([new() { BackupCodeUsageBaseModifiedAt = Changed }]));
        var old = PasswordVaultSnapshotCodec.Read(
            """{"schemaVersion":3,"entries":{"items":[{"backupCodes":["0001-AB"]}]}}"""u8.ToArray(), Options);
        var original = Assert.Single(old.Entries).ToModel();
        Assert.Empty(original.BackupCodeUses);
        Assert.Null(original.BackupCodesReplacedAt);
        Assert.Null(original.BackupCodesModifiedAt);
        Assert.Null(original.BackupCodeUsageBaseModifiedAt);
    }

    [Fact]
    public void InvalidTimelineCannotBeUsedAsTheBaseOfALaterMerge()
    {
        var dto = new PasswordVaultEntryDto { ModifiedAt = Changed, BackupCodeUsageBaseModifiedAt = Changed.AddTicks(1) };
        Assert.Throws<InvalidDataException>(() => dto.ToModel());
        var entry = new PasswordVaultEntry { ModifiedAt = Changed, BackupCodeUsageBaseModifiedAt = Changed.AddTicks(1) };
        Assert.Throws<InvalidDataException>(() => PasswordVaultEntryDto.FromModel(entry));
        dto.BackupCodeUsageBaseModifiedAt = DateTimeOffset.MinValue;
        Assert.Throws<InvalidDataException>(() => dto.ToModel());
        dto.BackupCodeUsageBaseModifiedAt = null;
        dto.BackupCodesReplacedAt = DateTimeOffset.MinValue;
        Assert.Throws<InvalidDataException>(() => dto.ToModel());
        dto.BackupCodesReplacedAt = null;
        dto.BackupCodesModifiedAt = DateTimeOffset.MinValue;
        Assert.Throws<InvalidDataException>(() => dto.ToModel());
        dto.BackupCodesModifiedAt = Changed.AddHours(1);
        Assert.Equal(dto.BackupCodesModifiedAt, PasswordVaultEntryDto.FromModel(dto.ToModel()).BackupCodesModifiedAt);
    }

    [Fact]
    public void DeletedEntriesRetainNeitherUsageNorReplacementTime()
    {
        var entry = new PasswordVaultEntry
        {
            BackupCodes = ["0001-AB"],
            BackupCodeUses = [new(Changed, Changed)],
            BackupCodeUsageBaseModifiedAt = Changed.AddMinutes(-1),
            BackupCodesReplacedAt = Changed.AddMinutes(-2),
            BackupCodesModifiedAt = Changed.AddMinutes(-1)
        };
        var dto = PasswordVaultEntryDto.FromModel(entry);
        dto.IsDeleted = true;
        var deleted = dto.ToModel();
        Assert.Empty(deleted.BackupCodeUses);
        Assert.Null(deleted.BackupCodesReplacedAt);
        Assert.Null(deleted.BackupCodesModifiedAt);
        Assert.Null(deleted.BackupCodeUsageBaseModifiedAt);
        entry.IsDeleted = true;
        var tombstone = PasswordVaultEntryDto.FromModel(entry);
        Assert.Empty(tombstone.BackupCodeUses);
        Assert.Null(tombstone.BackupCodesReplacedAt);
        Assert.Null(tombstone.BackupCodesModifiedAt);
        Assert.Null(tombstone.BackupCodeUsageBaseModifiedAt);
        Assert.Equal(2, PasswordVaultSnapshotCodec.RequiredVersion([tombstone]));
    }

    [Theory]
    [InlineData("0001-AB", "0002-XY")]
    [InlineData("0001-AB", "0001-AB")]
    [InlineData("", "0001-AB")]
    public void AmbiguousCodePositionsAreRejectedBeforeAStatusCanMove(string first, string second)
    {
        var dto = new PasswordVaultEntryDto { BackupCodes = [first, second], BackupCodeUses = [new(Changed, Changed)] };
        Assert.Throws<InvalidDataException>(() => dto.ToModel());
        var entry = new PasswordVaultEntry { BackupCodes = dto.BackupCodes, BackupCodeUses = dto.BackupCodeUses };
        Assert.Throws<InvalidDataException>(() => PasswordVaultEntryDto.FromModel(entry));
    }
}
