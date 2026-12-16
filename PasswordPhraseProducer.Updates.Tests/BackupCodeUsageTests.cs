using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class BackupCodeUsageTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 12, 12, 0, 0, TimeSpan.FromHours(1));

    private static PasswordVaultEntry Sample() => new()
    {
        Password = "example", BackupCodes = ["0001-aa", "0001-AA", "0003", "0004"], ModifiedAt = Start
    };

    private static PasswordVaultEntry Mark(PasswordVaultEntry entry, int index, int hour, bool used = true)
    {
        var edit = entry.Clone();
        var time = Start.AddHours(hour);
        if (edit.BackupCodeUses.Length == 0) edit.BackupCodeUses = new BackupCodeUse?[entry.BackupCodes.Length];
        edit.BackupCodeUses[index] = new(time, used ? time : null);
        edit.BackupCodeUsageBaseModifiedAt ??= entry.ModifiedAt;
        edit.ModifiedAt = time;
        return edit;
    }

    private static PasswordVaultEntry Merge(PasswordVaultEntry local, PasswordVaultEntry remote)
    {
        var service = new VaultMergeService();
        var result = Assert.Single(service.MergeEntries<PasswordVaultEntry>([local], [remote]).MergedEntries);
        var reverse = Assert.Single(service.MergeEntries<PasswordVaultEntry>([remote], [local]).MergedEntries);
        Assert.True(PasswordEntrySetComparer.AreEquivalent([result], [reverse]));
        var replay = service.MergeEntries<PasswordVaultEntry>([result], [local, remote]);
        Assert.Equal(1, replay.UnchangedCount);
        Assert.True(PasswordEntrySetComparer.AreEquivalent([result], replay.MergedEntries));
        return result;
    }

    [Fact]
    public void WarningStartsBelowThreeAndNeverAppliesWithoutAList()
    {
        var entry = Sample();
        Assert.False(new PasswordVaultEntry().HasLowBackupCodes);
        for (int i = 0; i < 4; i++)
        {
            entry.SetBackupCodeUsed(i, true);
            Assert.Equal(3 - i, entry.AvailableBackupCodeCount);
            Assert.Equal(i > 0, entry.HasLowBackupCodes);
            Assert.NotNull(entry.GetBackupCodeUsedAt(i));
        }
        var previous = entry.BackupCodeUses[1]!;
        entry.SetBackupCodeUsed(1, false);
        Assert.Equal(1, entry.AvailableBackupCodeCount);
        Assert.Null(entry.GetBackupCodeUsedAt(1));
        Assert.True(entry.BackupCodeUses[1]!.ChangedAt > previous.ChangedAt);
        Assert.Throws<VaultEntryConflictException>(() => entry.SetBackupCodeUsed(1, false));
        Assert.Throws<VaultEntryConflictException>(() => entry.SetBackupCodeUsed(9, true));
    }

    [Fact]
    public void RegularEditsFollowCodesAcrossReorderingWhileReplacementRetiresEveryStatus()
    {
        var original = Mark(Sample(), 1, 1);
        var draft = original.Clone();
        draft.SetBackupCodes(["0001-AA ", "0003", "0001-aa", "new"], false);
        Assert.Equal(Start.AddHours(1), draft.GetBackupCodeUsedAt(0));
        Assert.Null(draft.GetBackupCodeUsedAt(2));
        Assert.Null(draft.GetBackupCodeUsedAt(3));
        Assert.Null(draft.BackupCodesReplacedAt);
        Assert.Throws<InvalidDataException>(() => draft.SetBackupCodes([" "], true));
        Assert.Equal(3, draft.AvailableBackupCodeCount);
        draft.SetBackupCodes(["0001-AA", "new"], true);
        Assert.NotNull(draft.BackupCodesReplacedAt);
        Assert.Empty(draft.BackupCodeUses);
        Assert.Equal(2, draft.AvailableBackupCodeCount);
        Assert.Equal(Start.AddHours(1), original.GetBackupCodeUsedAt(1));
    }

    [Fact]
    public void ConcurrentMarksAndLaterUndoMergePerCodeWithoutMutatingEitherInput()
    {
        var initial = Sample();
        var first = Mark(initial, 0, 1);
        var second = Mark(initial, 1, 2);
        var combined = Merge(first, second);
        Assert.True(combined.ModifiedAt > second.ModifiedAt);
        Assert.Equal(2, combined.AvailableBackupCodeCount);
        Assert.Equal(Start.AddHours(1), combined.GetBackupCodeUsedAt(0));
        Assert.Equal(Start.AddHours(2), combined.GetBackupCodeUsedAt(1));
        Assert.Null(first.GetBackupCodeUsedAt(1));
        Assert.Null(second.GetBackupCodeUsedAt(0));

        var undone = Mark(first, 0, 3, false);
        var usedAgain = Mark(combined, 2, 4);
        var result = Merge(undone, usedAgain);
        Assert.Null(result.GetBackupCodeUsedAt(0));
        Assert.Equal(Start.AddHours(3), result.BackupCodeUses[0]!.ChangedAt);
        Assert.Equal(2, result.AvailableBackupCodeCount);
    }

    [Fact]
    public void OfflineUsageDoesNotRollBackAChangedPasswordRemovedCodeOrDeletion()
    {
        var initial = Sample();
        var edited = initial.Clone();
        edited.Password = "updated";
        edited.ModifiedAt = Start.AddHours(1);
        edited.SetBackupCodes(["0001-AA", "0004"], false);
        var offline = Mark(Mark(initial, 1, 2), 0, 3);
        var result = Merge(edited, offline);
        Assert.Equal("updated", result.Password);
        Assert.Equal(edited.BackupCodes, result.BackupCodes);
        Assert.Equal(Start.AddHours(2), result.GetBackupCodeUsedAt(0));
        Assert.Equal(1, result.AvailableBackupCodeCount);
        edited.IsDeleted = true;
        Assert.True(Merge(edited, offline).IsDeleted);
    }

    [Fact]
    public void OldListCannotReappearEvenWhenANewerEditHasAnOverlappingValue()
    {
        var old = Mark(Sample(), 1, 2);
        var replaced = old.Clone();
        replaced.SetBackupCodes(["0001-AA", "new"], true);
        replaced.BackupCodeUsageBaseModifiedAt = null;
        replaced.ModifiedAt = Start.AddHours(3);
        old.Notes = "concurrent edit";
        old.BackupCodeUsageBaseModifiedAt = null;
        old.ModifiedAt = Start.AddHours(5);
        var merged = Merge(old, replaced);
        Assert.Equal(old.Notes, merged.Notes);
        Assert.Equal(replaced.BackupCodes, merged.BackupCodes);
        Assert.Equal(2, merged.AvailableBackupCodeCount);
        Assert.Empty(merged.BackupCodeUses);

        var edited = replaced.Clone();
        edited.SetBackupCodes(["new", "added"], false);
        edited.ModifiedAt = Start.AddHours(4);
        var withLaterList = Merge(merged, edited);
        Assert.Equal(edited.BackupCodes, withLaterList.BackupCodes);
        Assert.Equal(edited.BackupCodesModifiedAt, withLaterList.BackupCodesModifiedAt);
        Assert.Equal(old.Notes, withLaterList.Notes);
        Assert.Equal(Merge(old, edited).BackupCodes, withLaterList.BackupCodes);
    }

    [Fact]
    public void InvalidUsageDatesAreRejectedWithoutMentioningTheCode()
    {
        var error = Assert.Throws<InvalidDataException>(() =>
            BackupCodeList.ValidateUsage(["secret"], [new(Start, Start.AddSeconds(1))]));
        Assert.DoesNotContain("secret", error.Message);
        Assert.Throws<InvalidDataException>(() => BackupCodeList.ValidateUsage(["secret"], [new(default, null)]));
    }
}
