using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class MergeEngineTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow.AddMinutes(2);
    private static readonly Guid Host = Guid.NewGuid(), Operation = Guid.NewGuid();

    private static PasswordVaultEntryDto Entry() => new()
    {
        Id = Guid.NewGuid(), ModifiedAt = Now.AddDays(-4), PasswordChangedAt = Now.AddDays(-4), Label = "Mail",
        Username = "user", Password = "original", BackupCodes = ["one", "two"]
    };

    private static VaultState Passwords(params PasswordVaultEntryDto[] entries) =>
        VaultState.FromPasswords(VaultKind.Password, entries);

    private static VaultState Otp(Guid id, byte secret = 1) => VaultState.FromTotp([new TotpEntryDto
    {
        Id = id, ModifiedAt = Now.AddDays(-4), Issuer = "Mail", AccountName = "user", Secret = [secret]
    }]);

    private static void Edit(VaultState state, Action<PasswordVaultEntryDto> change)
    {
        var entries = state.Passwords();
        change(entries.Single());
        entries[0].ModifiedAt = Now.AddHours(-1);
        state.UpdatePasswords(entries);
    }

    private static MergePreview Compare(VaultState host, VaultState peer, Dictionary<string, MergeChoice>? decisions = null) =>
        MergeEngine.Compare([host], [peer], Operation, Now, Host, decisions);

    private static VaultState Final(MergePreview result)
    {
        Assert.True(result.Complete);
        return Assert.Single(result.Vaults);
    }

    [Theory]
    [InlineData(VaultKind.Password)]
    [InlineData(VaultKind.Data)]
    public void IndependentChangesConvergeWithoutChangingInputsOrCreatingHistoryOnReplay(VaultKind kind)
    {
        var entry = Entry();
        var left = VaultState.FromPasswords(kind, [entry]);
        var right = left.Clone();
        var third = left.Clone();
        Edit(left, p => p.Notes = "pc");
        Edit(right, p => p.Category = "mobile");
        var before = left.Fingerprint();
        var preview = Compare(left, right);
        var merged = Final(preview);
        Assert.Equal(before, left.Fingerprint());
        var result = Assert.Single(merged.Passwords());
        Assert.Equal("pc", result.Notes);
        Assert.Equal("mobile", result.Category);
        Assert.Equal(entry.ModifiedAt, result.PasswordChangedAt);
        Assert.Equal(1, preview.Host[kind].Updated);
        Assert.Equal(1, preview.Peer[kind].Updated);
        Assert.Equal(3, merged.Trash.Count);
        Assert.Equal(merged.Fingerprint(), Final(Compare(left, right)).Fingerprint());
        Assert.Equal(merged.Fingerprint(), Final(Compare(right, merged)).Fingerprint());
        Assert.Equal(merged.Fingerprint(), Final(Compare(merged, third)).Fingerprint());
        var reversed = Assert.Single(Final(Compare(right, left)).Passwords());
        Assert.Equal(result.Category, reversed.Category);
        Assert.Equal(result.Notes, reversed.Notes);
        Edit(third, p => p.FreeText = "third");
        var final = Assert.Single(Final(Compare(merged, third)).Passwords());
        Assert.Equal("third", final.FreeText);
        Assert.Equal("mobile", final.Category);
    }

    [Fact]
    public void UnknownBaseRequiresManualApprovalEvenWhenClocksDifferAndDoesNotExposeSecrets()
    {
        var item = Entry();
        var left = Passwords(item);
        item.ModifiedAt = item.ModifiedAt.AddDays(1);
        item.Password = "other-value";
        var right = Passwords(item);
        var preview = Compare(left, right);
        Assert.False(preview.Complete);
        var conflict = Assert.Single(preview.Conflicts);
        Assert.Equal(MergeIssue.FirstSync, conflict.Issue);
        Assert.Equal(conflict.Key, Assert.Single(Compare(right, left).Conflicts).Key);
        Assert.DoesNotContain("original", JsonSerializer.Serialize(conflict));
        Assert.DoesNotContain("other-value", JsonSerializer.Serialize(conflict));
        Assert.DoesNotContain("one", JsonSerializer.Serialize(conflict));
        var decisions = new Dictionary<string, MergeChoice> { [conflict.Key] = MergeChoice.Peer };
        var merged = Final(Compare(left, right, decisions));
        Assert.Equal("other-value", Assert.Single(merged.Passwords()).Password);
        Assert.Equal("original", Assert.Single(merged.Trash.Values).Item.Password!.Password);
        Edit(right, p => p.Notes = "changed");
        Assert.False(Compare(left, right, decisions).Complete);
    }

    [Fact]
    public void LoginIsAtomicAndIndependentSafeMetadataSurvivesAConflict()
    {
        var a = Passwords(Entry());
        var b = a.Clone();
        Edit(a, p => { p.Password = "changed"; p.Notes = "keep"; });
        Edit(b, p => { p.Url = "https://new.example"; p.Category = "work"; });
        var conflict = Assert.Single(Compare(a, b).Conflicts);
        Assert.Equal(MergeIssue.ConcurrentEdit, conflict.Issue);
        var final = Assert.Single(Final(Compare(a, b, new() { [conflict.Key] = MergeChoice.Peer })).Passwords());
        Assert.Equal("original", final.Password);
        Assert.Equal("keep", final.Notes);
        Assert.Equal("work", final.Category);
        Assert.Equal("https://new.example", final.Url);
    }

    [Fact]
    public void DeleteVsEditNeedsApprovalAndPurgedCopiesStayDeletedAcrossOfflineDevices()
    {
        var active = Passwords(Entry());
        var deleted = active.Clone();
        deleted.UpdatePasswords([]);
        var purged = deleted.Clone();
        purged.Purge(Assert.Single(purged.Trash.Keys));
        var replay = Compare(purged, active);
        Assert.True(Assert.Single(Final(replay).Items.Values).IsDeleted);
        Assert.Empty(Final(replay).Trash);
        Assert.Equal(1, replay.Peer[VaultKind.Password].Deleted);

        var history = Compare(deleted, purged);
        Assert.Empty(Final(history).Trash);
        Assert.Equal(new MergeCount(0, 0, 0, 1, 0), history.Host[VaultKind.Password]);

        Edit(active, p => p.Notes = "independent");
        var conflict = Assert.Single(Compare(purged, active).Conflicts);
        Assert.Equal(MergeIssue.DeleteEdit, conflict.Issue);
        var result = Final(Compare(purged, active, new() { [conflict.Key] = MergeChoice.Host }));
        Assert.True(Assert.Single(result.Items.Values).IsDeleted);
        Assert.Equal("independent", Assert.Single(result.Trash.Values).Item.Password!.Notes);
        Assert.Equal(result.Fingerprint(), Final(Compare(active, result)).Fingerprint());
    }

    [Fact]
    public void EarliestExpirationWinsAndClockRollbackCannotResurrectAnExpiredVersion()
    {
        var a = Passwords(Entry());
        Edit(a, p => p.Category = "work");
        var b = a.Clone();
        var old = Assert.Single(b.Trash.Values);
        old.ArchivedAt = Now.AddDays(-7);
        old.ExpiresAt = Now;
        var merged = Final(Compare(a, b));
        Assert.Empty(merged.Trash);
        Assert.Contains(old.Id, merged.Purged);
        var rollback = Final(MergeEngine.Compare([merged], [a], Operation, Now.AddDays(-1), Host));
        Assert.Empty(rollback.Trash);
    }

    [Fact]
    public void DuplicateAuthenticatorAccountsRewriteBothPasswordLinksAndOnlyRealDeletionsRemoveLinks()
    {
        var x = Guid.NewGuid();
        var y = Guid.NewGuid();
        var a = Otp(x);
        var b = Otp(y);
        var p = Entry();
        p.AuthenticatorEntryId = x;
        var left = Passwords(p);
        p.Id = Guid.NewGuid();
        p.AuthenticatorEntryId = y;
        var right = Passwords(p);
        var preview = MergeEngine.Compare([left, a], [b, right], Operation, Now, Host);
        Assert.True(preview.Complete);
        var otp = preview.Vaults.Single(v => v.Kind == VaultKind.Authenticator);
        var logins = preview.Vaults.Single(v => v.Kind == VaultKind.Password);
        Assert.Equal(Assert.Single(otp.Items.Keys), Assert.Single(logins.Passwords()).AuthenticatorEntryId);
        Assert.Single(logins.Aliases);
        Assert.Single(otp.Aliases);
        var old = otp.Aliases.ContainsKey(x) ? a : b;
        var third = Final(Compare(old, otp));
        Assert.Equal(otp.Fingerprint(), third.Fingerprint());
        Assert.Equal(logins.Fingerprint(), Final(Compare(logins, Passwords())).Fingerprint());

        old.UpdateTotp([]);
        Assert.Equal(MergeIssue.DeleteEdit, Assert.Single(Compare(old, otp).Conflicts).Issue);
        var deleted = otp.Clone();
        deleted.UpdateTotp([]);
        var unlink = MergeEngine.Compare([logins, otp], [deleted, Passwords()], Guid.NewGuid(), Now, Host);
        Assert.True(unlink.Complete);
        Assert.Null(Assert.Single(unlink.Vaults.Single(v => v.Kind == VaultKind.Password).Passwords()).AuthenticatorEntryId);
    }

    [Fact]
    public void SimilarAuthenticatorAccountsAreReviewedAndKeptSeparateOnReplay()
    {
        var a = Otp(Guid.NewGuid(), 5);
        var b = Otp(Guid.NewGuid(), 6);
        var review = Compare(a, b);
        var conflict = Assert.Single(review.Conflicts);
        Assert.Equal(MergeIssue.Similar, conflict.Issue);
        Assert.DoesNotContain("BQ==", JsonSerializer.Serialize(conflict));
        var keep = Final(Compare(a, b, new() { [conflict.Key] = MergeChoice.KeepBoth }));
        Assert.Equal(2, keep.Items.Count);
        Assert.Equal(keep.Fingerprint(), Final(Compare(keep, b)).Fingerprint());
        var combine = Final(Compare(a, b, new() { [conflict.Key] = MergeChoice.Peer }));
        Assert.Equal(6, Assert.Single(combine.Totps()).Secret.Single());
        Assert.Single(combine.Aliases);
        Assert.Single(combine.Trash);
    }

    [Fact]
    public void EndedDraftCannotEraseANewDraftOrAnAlreadyConfirmedPassword()
    {
        var item = Entry();
        item.PendingPassword = "candidate";
        var active = Passwords(item);
        var discard = active.Clone();
        var replace = active.Clone();
        var confirm = active.Clone();
        Edit(discard, p => p.PendingPassword = "");
        Edit(replace, p => p.PendingPassword = "next");
        Edit(confirm, p => { p.Password = p.PendingPassword; p.PendingPassword = ""; });
        Assert.Equal("next", Final(Compare(discard, replace)).Passwords().Single().PendingPassword);
        var confirmed = Final(Compare(discard, confirm));
        Assert.Equal("candidate", Assert.Single(confirmed.Passwords()).Password);
        Assert.Empty(Assert.Single(confirmed.Trash.Values).Item.Password!.PendingPassword);
        Assert.Contains(Assert.Single(active.Items.Values).DraftId!.Value, confirmed.DiscardedDrafts);
        var other = active.Clone();
        Edit(other, p => p.PendingPassword = "other");
        Assert.False(Compare(other, replace).Complete);
    }

    [Fact]
    public void IndependentUsesMergeByCodeWhileAReplacementAgainstAnOldUseRequiresReview()
    {
        var a = Passwords(Entry());
        var b = a.Clone();
        var replacement = a.Clone();
        var first = new BackupCodeUse(Now, Now);
        var second = new BackupCodeUse(Now.AddSeconds(-1), Now.AddSeconds(-1));
        Edit(a, p => p.BackupCodeUses = [first, null]);
        Edit(b, p => p.BackupCodeUses = [null, second]);
        var combined = Final(Compare(a, b));
        Assert.Equal(new BackupCodeUse?[] { first, second }, Assert.Single(combined.Passwords()).BackupCodeUses);
        Edit(a, p => p.BackupCodeUses = [new(Now.AddSeconds(5), null), null]);
        var replay = Assert.Single(Final(Compare(a, combined)).Passwords());
        Assert.Null(replay.BackupCodeUses[0]!.UsedAt);
        Assert.Equal(second, replay.BackupCodeUses[1]);
        Edit(replacement, p => { p.BackupCodesReplacedAt = Now; p.BackupCodes = ["three", "one"]; });
        var conflict = Assert.Single(Compare(replacement, b).Conflicts);
        var result = Final(Compare(replacement, b, new() { [conflict.Key] = MergeChoice.Host }));
        Assert.Empty(Assert.Single(result.Passwords()).BackupCodeUses);
    }

    [Fact]
    public void ConcurrentLoginAndAutofillChangesAreNotSilentlyCombined()
    {
        var a = Passwords(Entry());
        var b = a.Clone();
        Edit(a, p => p.AdditionalWebsites = ["https://auth.example"]);
        Edit(b, p => p.Password = "new");
        var conflict = Assert.Single(Compare(a, b).Conflicts);
        var result = Final(Compare(a, b, new() { [conflict.Key] = MergeChoice.Peer }));
        Assert.Null(Assert.Single(result.Passwords()).AdditionalWebsites);
    }

    [Fact]
    public void ReplayingAnOldAliasNeverRearchivesTheContentsOfAPermanentlyDeletedEntry()
    {
        var entry = Entry();
        var a = Passwords(entry);
        entry.Id = Guid.NewGuid();
        var b = Passwords(entry);
        var merged = Final(Compare(a, b));
        var old = merged.Aliases.ContainsKey(entry.Id) ? b : a;
        merged.UpdatePasswords([]);
        merged.Purge(Assert.Single(merged.Trash.Keys));
        var replay = Final(Compare(merged, old));
        Assert.Empty(replay.Trash);
        Assert.True(Assert.Single(replay.Items.Values).IsDeleted);
        Assert.Equal(merged.Fingerprint(), replay.Fingerprint());
    }

    [Fact]
    public void EqualRevisionWithContradictoryBackupHistoryRequiresReview()
    {
        var a = Passwords(Entry());
        var b = a.Clone();
        Assert.Single(b.Items.Values).Password!.BackupCodesReplacedAt = Now;
        Assert.False(Compare(a, b).Complete);
    }

    [Fact]
    public void AliasesAreFlattenedAndCrossDeviceCyclesRejected()
    {
        var a = Otp(Guid.NewGuid());
        var b = Otp(Guid.NewGuid());
        var x = Assert.Single(a.Items.Keys);
        var y = Assert.Single(b.Items.Keys);
        var z = Guid.NewGuid();
        a.Aliases.Add(y, x);
        b.Aliases.Add(z, y);
        var result = Final(Compare(a, b));
        Assert.Equal(x, result.Aliases[z]);
        b.Aliases.Add(x, y);
        Assert.Throws<InvalidDataException>(() => Compare(a, b));
    }

    [Fact]
    public void IndependentOfflinePairsCanCoalesceTheSameOriginalIntoDifferentAccounts()
    {
        var ids = Enumerable.Range(0, 3).Select(_ => Guid.NewGuid()).Order().ToArray();
        var original = Otp(ids[2]);
        var left = Final(Compare(original, Otp(ids[0])));
        var right = Final(Compare(original, Otp(ids[1])));
        var merged = Final(Compare(left, right));
        Assert.Equal(ids[0], Assert.Single(merged.Items.Keys));
        Assert.All(ids, id => Assert.Equal(ids[0], merged.Resolve(id)));
        Assert.Equal(merged.Fingerprint(), Final(Compare(right, merged)).Fingerprint());
    }

    [Fact]
    public void ANewAssignmentAndAnIndependentRevocationPreserveOnlyTheNewTarget()
    {
        var item = Entry();
        item.AdditionalWebsites = ["https://retired.example"];
        var a = Passwords(item);
        var b = a.Clone();
        void ChangeSites(VaultState state, string[] sites)
        {
            var old = Assert.Single(state.Passwords()).ToModel();
            var changed = old.Clone();
            changed.AdditionalWebsites = sites;
            changed.ModifiedAt = Now;
            AutofillAssignments.SaveEdit(changed, old);
            state.UpdatePasswords([PasswordVaultEntryDto.FromModel(changed)]);
        }
        ChangeSites(a, []);
        ChangeSites(b, ["https://retired.example", "https://new.example"]);
        var merged = Final(Compare(a, b)).Passwords().Single();
        Assert.Equal("https://new.example", Assert.Single(merged.AdditionalWebsites!));
        Assert.Equal(2, merged.AutofillChanges!.Count);
    }
}
