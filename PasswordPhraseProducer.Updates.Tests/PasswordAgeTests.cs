using System.Text;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class PasswordAgeTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 18, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(179, false)]
    [InlineData(180, true)]
    [InlineData(365, true)]
    [InlineData(-1, false)]
    public void ReminderUsesActivePasswordAgeRegardlessOfRecentEdits(int days, bool expected)
    {
        var entry = new PasswordVaultEntry
        {
            Password = "current", PendingPassword = "new proposal",
            PasswordChangedAt = Now.AddDays(-days), ModifiedAt = Now
        };
        Assert.Equal(expected, PasswordAgePolicy.IsReminderDue(entry, Now));
        Assert.False(PasswordAgePolicy.IsReminderDue(entry, Now.AddDays(-days).AddDays(180).AddTicks(-1)));
    }

    [Fact]
    public void LegacyDatesAreConservativeAndEmptyOrDeletedEntriesHaveNoReminder()
    {
        var legacy = new PasswordVaultEntry { Password = "old", ModifiedAt = Now.AddDays(-200) };
        Assert.True(PasswordAgePolicy.IsReminderDue(legacy, Now));
        Assert.Equal(legacy.ModifiedAt, PasswordAgePolicy.LastKnownChange(legacy));
        legacy.ModifiedAt = Now.AddDays(-1);
        Assert.False(PasswordAgePolicy.IsReminderDue(legacy, Now));
        legacy.PasswordChangedAt = Now.AddDays(-300);
        legacy.Password = "";
        Assert.False(PasswordAgePolicy.IsReminderDue(legacy, Now));
        legacy.Password = "old";
        legacy.IsDeleted = true;
        Assert.False(PasswordAgePolicy.IsReminderDue(legacy, Now));
        legacy.IsDeleted = false;
        legacy.PasswordChangedAt = null;
        legacy.ModifiedAt = default;
        Assert.False(PasswordAgePolicy.IsReminderDue(legacy, Now));
    }

    [Fact]
    public void ChangeDateSurvivesCloneAndSnapshotAndParticipatesInSyncComparison()
    {
        var entry = new PasswordVaultEntry { Password = "active", PasswordChangedAt = Now.AddDays(-200), ModifiedAt = Now };
        Assert.Equal(entry.PasswordChangedAt, entry.Clone().PasswordChangedAt);
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        var bytes = PasswordVaultSnapshotCodec.Write(new PasswordVaultSnapshotDto { Entries = [PasswordVaultEntryDto.FromModel(entry)] }, options);
        var read = PasswordVaultSnapshotCodec.Read(bytes, options).Entries.Single().ToModel();
        Assert.Equal(entry.PasswordChangedAt, read.PasswordChangedAt);
        Assert.True(PasswordEntrySetComparer.AreEquivalent([entry], [read]));
        var changedDate = read.Clone();
        changedDate.PasswordChangedAt = Now;
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [changedDate]));
        var json = JsonSerializer.Serialize(entry, options);
        Assert.DoesNotContain("isPasswordChangeDue", json);
        Assert.DoesNotContain("passwordAgeHint", json);
        Assert.Contains("passwordChangedAt", Encoding.UTF8.GetString(bytes));
        var legacy = PasswordVaultSnapshotCodec.Read("{\"entries\":[{\"password\":\"legacy\",\"modifiedAt\":\"2025-01-01T00:00:00Z\"}]}"u8.ToArray(), options).Entries.Single().ToModel();
        Assert.Null(legacy.PasswordChangedAt);
        Assert.True(PasswordAgePolicy.IsReminderDue(legacy, Now));
    }

    [Fact]
    public void DateAndClockRefreshNotifyVisibleIndicator()
    {
        var entry = new PasswordVaultEntry { Password = "current" };
        var properties = new List<string?>();
        entry.PropertyChanged += (_, e) => properties.Add(e.PropertyName);
        entry.PasswordChangedAt = DateTimeOffset.UtcNow.AddDays(-200);
        Assert.Contains(nameof(PasswordVaultEntry.IsPasswordChangeDue), properties);
        Assert.True(entry.IsPasswordChangeDue);
        properties.Clear();
        entry.RefreshPasswordAge();
        Assert.Equal([nameof(PasswordVaultEntry.IsPasswordChangeDue)], properties);
        entry.PasswordChangedAt = DateTimeOffset.UtcNow;
        Assert.False(entry.IsPasswordChangeDue);
    }
}
