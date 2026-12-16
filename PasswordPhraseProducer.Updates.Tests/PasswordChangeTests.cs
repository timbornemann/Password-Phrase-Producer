using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.PasswordGenerationTechniques.DicewareTechnique;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class PasswordChangeWorkflowTests
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    [Fact]
    public void CandidateDoesNotReplaceCurrentUntilConfirmationAndKeepsOnlyLastPrevious()
    {
        var original = new PasswordVaultEntry { Password = "current", PreviousPassword = "older", Notes = "unchanged" };
        var pending = PasswordChangeWorkflow.WithCandidate(original, "new password");
        Assert.Equal("current", pending.Password);
        Assert.Equal("new password", pending.PendingPassword);
        Assert.Equal("older", pending.PreviousPassword);
        Assert.Empty(original.PendingPassword); // Canceling an editor never mutates the original.
        var confirmed = PasswordChangeWorkflow.Apply(pending, PasswordChangeAction.Confirm);
        Assert.Equal("new password", confirmed.Password);
        Assert.Equal("current", confirmed.PreviousPassword);
        Assert.Empty(confirmed.PendingPassword);
        Assert.Equal("unchanged", confirmed.Notes);
    }

    [Fact]
    public void NewEntryUsesCandidateDirectlyAndUnchangedPasswordDoesNotStageAChange()
    {
        var created = PasswordChangeWorkflow.WithCandidate(new PasswordVaultEntry(), "new");
        Assert.Equal("new", created.Password);
        Assert.Empty(created.PendingPassword);
        Assert.Empty(PasswordChangeWorkflow.WithCandidate(created, "new").PendingPassword);
    }

    [Fact]
    public void PendingReplacementRequiresExplicitApprovalAndDiscardKeepsOtherSecrets()
    {
        var entry = new PasswordVaultEntry { Password = "current", PendingPassword = "candidate", PreviousPassword = "old" };
        Assert.Throws<InvalidOperationException>(() => PasswordChangeWorkflow.WithCandidate(entry, "replacement"));
        Assert.Equal("replacement", PasswordChangeWorkflow.WithCandidate(entry, "replacement", true).PendingPassword);
        Assert.Equal("candidate", PasswordChangeWorkflow.WithCandidate(entry, "candidate").PendingPassword);
        var discarded = PasswordChangeWorkflow.Apply(entry, PasswordChangeAction.Discard);
        Assert.Empty(discarded.PendingPassword);
        Assert.Equal("current", discarded.Password);
        Assert.Equal("old", discarded.PreviousPassword);
        var removed = PasswordChangeWorkflow.Apply(entry, PasswordChangeAction.ClearPrevious);
        Assert.Empty(removed.PreviousPassword);
        Assert.Equal("candidate", removed.PendingPassword);
        Assert.Throws<InvalidOperationException>(() => PasswordChangeWorkflow.Apply(new PasswordVaultEntry(), PasswordChangeAction.Confirm));
    }

    [Fact]
    public void SnapshotRoundTripPreservesAllPasswordStatesAndLegacyReaderFailsClosed()
    {
        var entry = new PasswordVaultEntry { Password = "active", PendingPassword = "candidate", PreviousPassword = "previous", IsDeleted = true };
        var snapshot = new PasswordVaultSnapshotDto { Entries = [PasswordVaultEntryDto.FromModel(entry)] };
        var bytes = PasswordVaultSnapshotCodec.Write(snapshot, Options);
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<PasswordVaultSnapshotDto>(bytes, Options));
        var read = PasswordVaultSnapshotCodec.Read(bytes, Options).Entries.Single().ToModel();
        Assert.True(PasswordEntrySetComparer.AreEquivalent([entry], [read]));
        var changed = read.Clone(); changed.PendingPassword = "different";
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [changed]));
        changed = read.Clone(); changed.PreviousPassword = "different";
        Assert.False(PasswordEntrySetComparer.AreEquivalent([entry], [changed]));
    }

    [Fact]
    public void BackupCodeEditsDoNotMutateTheOriginalOrItsSnapshot()
    {
        var saved = new PasswordVaultEntry { BackupCodes = ["0001-AB", "0002-XY"] };
        var draft = saved.Clone();
        var dto = PasswordVaultEntryDto.FromModel(saved);
        var restored = dto.ToModel();
        Assert.True(PasswordEntrySetComparer.AreEquivalent([saved], [restored]));
        draft.BackupCodes[0] = "0001-ab";
        Assert.False(PasswordEntrySetComparer.AreEquivalent([saved], [draft]));
        Array.Reverse(restored.BackupCodes);
        Assert.False(PasswordEntrySetComparer.AreEquivalent([saved], [restored]));
        dto.BackupCodes[0] = "replaced";
        Assert.Equal("0001-AB", saved.BackupCodes[0]);
        Assert.Equal("0001-AB", restored.BackupCodes[1]);
        saved.IsDeleted = true;
        Assert.Empty(PasswordVaultEntryDto.FromModel(saved).BackupCodes);
        dto.IsDeleted = true;
        Assert.Empty(dto.ToModel().BackupCodes);
    }

    [Fact]
    public void BackupCodesRequireAnUpdatedReaderOnlyWhenPresent()
    {
        var old = PasswordVaultSnapshotCodec.Read("""{"entries":[{"password":"legacy"}]}"""u8.ToArray(), Options);
        var entry = Assert.Single(old.Entries).ToModel();
        Assert.Empty(entry.BackupCodes);
        var withoutCodes = PasswordVaultSnapshotCodec.Write(old, Options);
        using var v2 = JsonDocument.Parse(withoutCodes);
        Assert.Equal(2, v2.RootElement.GetProperty("schemaVersion").GetInt32());
        Assert.Empty(Assert.Single(PasswordVaultSnapshotCodec.Read(withoutCodes, Options).Entries).ToModel().BackupCodes);

        entry.BackupCodes = ["0001-AB", "0002-XY"];
        var withCodes = PasswordVaultSnapshotCodec.Write(new PasswordVaultSnapshotDto
            { Entries = [PasswordVaultEntryDto.FromModel(entry)] }, Options);
        using var v3 = JsonDocument.Parse(withCodes);
        Assert.Equal(3, v3.RootElement.GetProperty("schemaVersion").GetInt32());
        var read = Assert.Single(PasswordVaultSnapshotCodec.Read(withCodes, Options).Entries).ToModel();
        Assert.Equal(entry.BackupCodes, read.BackupCodes);
        var malformed = new PasswordVaultEntryDto { BackupCodes = [new string('x', BackupCodeList.MaxLength + 1)] };
        Assert.Throws<InvalidDataException>(() => malformed.ToModel());
    }

    [Fact]
    public void LiveAuthenticatorLinksRequireVersionFourAndArePartOfTheRevision()
    {
        var id = Guid.NewGuid();
        var original = new PasswordVaultEntry { AuthenticatorEntryId = id };
        var draft = original.Clone();
        Assert.Equal(id, draft.AuthenticatorEntryId);
        draft.AuthenticatorEntryId = Guid.NewGuid();
        Assert.False(PasswordEntrySetComparer.AreEquivalent([original], [draft]));
        var dto = PasswordVaultEntryDto.FromModel(original);
        var snapshot = new PasswordVaultSnapshotDto { Entries = [dto] };
        var bytes = PasswordVaultSnapshotCodec.Write(snapshot, Options);
        using var v4 = JsonDocument.Parse(bytes);
        Assert.Equal(4, v4.RootElement.GetProperty("schemaVersion").GetInt32());
        var restored = Assert.Single(PasswordVaultSnapshotCodec.Read(bytes, Options).Entries).ToModel();
        Assert.Equal(id, restored.AuthenticatorEntryId);

        original.IsDeleted = true;
        Assert.Null(PasswordVaultEntryDto.FromModel(original).AuthenticatorEntryId);
        dto.IsDeleted = true;
        Assert.Null(dto.ToModel().AuthenticatorEntryId);
        Assert.Equal(2, PasswordVaultSnapshotCodec.RequiredVersion(snapshot.Entries));
        dto.IsDeleted = false;
        dto.AuthenticatorEntryId = Guid.Empty;
        Assert.Null(dto.ToModel().AuthenticatorEntryId);
        Assert.Equal(2, PasswordVaultSnapshotCodec.RequiredVersion(snapshot.Entries));
        Assert.Equal(4, PasswordVaultSnapshotCodec.RequiredVersion(
            [new() { BackupCodes = ["0001-AB"] }, new() { AuthenticatorEntryId = id }]));
    }

    [Fact]
    public void LegacySnapshotsRemainReadableAndMalformedOrFutureSnapshotsAreRejected()
    {
        var old = PasswordVaultSnapshotCodec.Read("{\"entries\":[{\"password\":\"legacy\"}]}"u8.ToArray(), Options).Entries.Single().ToModel();
        Assert.Equal("legacy", old.Password);
        Assert.Empty(old.PendingPassword);
        Assert.Empty(old.PreviousPassword);
        Assert.Null(old.AuthenticatorEntryId);
        Assert.Throws<InvalidDataException>(() =>
            PasswordVaultSnapshotCodec.Read("""{"schemaVersion":7,"entries":{"items":[]}}"""u8.ToArray(), Options));
        foreach (var json in new[] { "{}", "{\"entries\":null}", "{\"entries\":[null]}", "{\"schemaVersion\":3,\"entries\":[]}", "{\"schemaVersion\":2,\"entries\":[]}" })
            Assert.Throws<InvalidDataException>(() => PasswordVaultSnapshotCodec.Read(Encoding.UTF8.GetBytes(json), Options));
    }

    [Fact]
    public void PasswordNavigationRequestIsClearedOnCancellationOrLock()
    {
        var request = VaultNavigationCoordinator.SetPendingPassword("generated secret");
        VaultNavigationCoordinator.ClearAllPending();
        Assert.Null(VaultNavigationCoordinator.GetPendingRequest());
        Assert.Empty(request.Password);
    }
}

[Collection("Vault storage")]
public sealed class PasswordChangeIntegrationTests
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };

    [Fact]
    public async Task OnlyChangingTheActivePasswordResetsItsPersistedAge()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("age", "master");
        var before = DateTimeOffset.UtcNow;
        var entry = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "current" });
        Assert.InRange(entry.PasswordChangedAt!.Value, before, DateTimeOffset.UtcNow);
        var oldDate = DateTimeOffset.UtcNow.AddDays(-200);
        entry.PasswordChangedAt = oldDate;
        entry.ModifiedAt = entry.ModifiedAt.AddTicks(1);
        await vault.MergeEntriesAsync([entry]);
        var edited = entry.Clone();
        edited.Notes = "metadata edit";
        edited.PasswordChangedAt = DateTimeOffset.UtcNow; // An editor cannot accidentally reset the age.
        entry = await vault.AddOrUpdateEntryAsync(edited, expectedModifiedAt: entry.ModifiedAt);
        Assert.Equal(oldDate, entry.PasswordChangedAt);
        Assert.True(entry.IsPasswordChangeDue);
        entry = await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(entry, "next"), expectedModifiedAt: entry.ModifiedAt);
        Assert.Equal(oldDate, entry.PasswordChangedAt);
        Assert.True(entry.IsPasswordChangeDue);
        entry = await vault.ApplyPasswordChangeAsync(entry.Id, entry.ModifiedAt, PasswordChangeAction.Discard);
        Assert.Equal(oldDate, entry.PasswordChangedAt);
        entry = await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(entry, "next"),
            expectedModifiedAt: entry.ModifiedAt, confirmPasswordChange: true);
        Assert.InRange(entry.PasswordChangedAt!.Value, before, DateTimeOffset.UtcNow);
        Assert.False(entry.IsPasswordChangeDue);
        Assert.Equal("current", entry.PreviousPassword);
        entry = await vault.ApplyPasswordChangeAsync(entry.Id, entry.ModifiedAt, PasswordChangeAction.ClearPrevious);
        var changedAt = entry.PasswordChangedAt;
        vault.Lock();
        Assert.True(await vault.UnlockWithoutSyncAsync("master"));
        Assert.Equal(changedAt, (await vault.GetEntriesAsync()).Single().PasswordChangedAt);
    }

    [Fact]
    public async Task LegacyAgeSurvivesMetadataEditsAndStagingUntilDetailConfirmation()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("legacy age", "master");
        var legacyDate = DateTimeOffset.UtcNow.AddDays(-200);
        var legacy = new PasswordVaultEntry { Password = "old", ModifiedAt = legacyDate };
        await vault.MergeEntriesAsync([legacy]);
        var entry = (await vault.GetEntriesAsync()).Single();
        Assert.Null(entry.PasswordChangedAt);
        Assert.True(entry.IsPasswordChangeDue);
        entry.Notes = "edited today";
        entry = await vault.AddOrUpdateEntryAsync(entry, expectedModifiedAt: entry.ModifiedAt);
        Assert.Equal(legacyDate, entry.PasswordChangedAt);
        Assert.True(entry.ModifiedAt > legacyDate);
        Assert.True(entry.IsPasswordChangeDue);
        entry = await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(entry, "new"), expectedModifiedAt: entry.ModifiedAt);
        Assert.Equal(legacyDate, entry.PasswordChangedAt);
        entry = await vault.ApplyPasswordChangeAsync(entry.Id, entry.ModifiedAt, PasswordChangeAction.Confirm);
        Assert.True(entry.PasswordChangedAt > legacyDate);
        Assert.False(entry.IsPasswordChangeDue);
    }

    [Theory]
    [InlineData("new manually entered password")]
    [InlineData("4hnbX#ssRY3dxnWM9c{mljcw<+R(SDmg")]
    public async Task EditorSaveCanConfirmPasswordAndMetadataTogether(string password)
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("editor", "master");
        var original = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry
        {
            Label = "before", Password = "current", PendingPassword = "earlier proposal", PreviousPassword = "older"
        });
        var draft = PasswordChangeWorkflow.WithCandidate(original, password, replacePending: true);
        draft.Label = "after";
        draft.Notes = "edited with the password";
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.AddOrUpdateEntryAsync(draft,
            cancelled.Token, original.ModifiedAt, confirmPasswordChange: true));
        var unchanged = (await vault.GetEntriesAsync()).Single();
        Assert.Equal("current", unchanged.Password);
        Assert.Equal("earlier proposal", unchanged.PendingPassword);
        Assert.Equal("before", unchanged.Label);

        var saved = await vault.AddOrUpdateEntryAsync(draft, expectedModifiedAt: original.ModifiedAt, confirmPasswordChange: true);
        Assert.Equal(password, saved.Password);
        Assert.Empty(saved.PendingPassword);
        Assert.Equal("current", saved.PreviousPassword);
        Assert.Equal("after", saved.Label);
        Assert.Equal("edited with the password", saved.Notes);
        Assert.True(saved.ModifiedAt > original.ModifiedAt);
        Assert.Equal("current", original.Password);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() => vault.AddOrUpdateEntryAsync(draft,
            expectedModifiedAt: original.ModifiedAt, confirmPasswordChange: true));
        vault.Lock();
        Assert.True(await vault.UnlockWithoutSyncAsync("master"));
        var reopened = (await vault.GetEntriesAsync()).Single();
        Assert.Equal(password, reopened.Password);
        Assert.Empty(reopened.PendingPassword);
        Assert.Equal("current", reopened.PreviousPassword);
        Assert.Equal("after", reopened.Label);
    }

    [Fact]
    public async Task ConfirmedEditorSaveChecksRemoteRevisionAndSynchronizesCurrentPassword()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("editor sync", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var original = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "current" });
        var draft = PasswordChangeWorkflow.WithCandidate(original, "new");
        var remote = new List<PasswordVaultEntry>();
        await f.Sync.SyncPasswordVaultAsync(remote);
        remote[0].Notes = "changed elsewhere";
        remote[0].ModifiedAt = original.ModifiedAt.AddSeconds(1);
        await f.Sync.SyncPasswordVaultAsync(remote);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() => vault.AddOrUpdateEntryAsync(draft,
            expectedModifiedAt: original.ModifiedAt, confirmPasswordChange: true));
        var latest = (await vault.GetEntriesAsync()).Single();
        Assert.Equal("current", latest.Password);
        Assert.Empty(latest.PendingPassword);
        var confirmed = await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(latest, "new"),
            expectedModifiedAt: latest.ModifiedAt, confirmPasswordChange: true);
        remote.Clear();
        await f.Sync.SyncPasswordVaultAsync(remote);
        Assert.Equal("new", remote.Single().Password);
        Assert.Empty(remote.Single().PendingPassword);
        Assert.Equal("current", remote.Single().PreviousPassword);
        Assert.Equal("changed elsewhere", remote.Single().Notes);
        Assert.Equal(confirmed.ModifiedAt, remote.Single().ModifiedAt);
    }

    [Fact]
    public async Task EncryptedVaultSurvivesReopenAndRejectsStaleAndLockedChanges()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("sender", "local master");
        var current = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Label = "example", Password = "old" });
        var staged = await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(current, "new"), expectedModifiedAt: current.ModifiedAt);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() => vault.AddOrUpdateEntryAsync(current, expectedModifiedAt: current.ModifiedAt));
        var direct = staged.Clone(); direct.Password = "bypass";
        await Assert.ThrowsAsync<InvalidOperationException>(() => vault.AddOrUpdateEntryAsync(direct, expectedModifiedAt: staged.ModifiedAt));
        vault.Lock();
        await Assert.ThrowsAsync<InvalidOperationException>(() => vault.ApplyPasswordChangeAsync(staged.Id, staged.ModifiedAt, PasswordChangeAction.Confirm));
        Assert.True(await vault.UnlockWithoutSyncAsync("local master"));
        var reopened = (await vault.GetEntriesAsync()).Single();
        Assert.Equal("old", reopened.Password);
        Assert.Equal("new", reopened.PendingPassword);
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.ApplyPasswordChangeAsync(reopened.Id, reopened.ModifiedAt, PasswordChangeAction.Confirm, cancelled.Token));
        var confirmed = await vault.ApplyPasswordChangeAsync(reopened.Id, reopened.ModifiedAt, PasswordChangeAction.Confirm);
        Assert.Equal("new", confirmed.Password);
        Assert.Equal("old", confirmed.PreviousPassword);
        Assert.Empty(confirmed.PendingPassword);
        var removed = await vault.ApplyPasswordChangeAsync(confirmed.Id, confirmed.ModifiedAt, PasswordChangeAction.ClearPrevious);
        Assert.Empty(removed.PreviousPassword);
        var raw = await File.ReadAllBytesAsync(Path.Combine(f.Root, "sender", "vault.json.enc"));
        Assert.DoesNotContain("example", Encoding.UTF8.GetString(raw));
        Assert.DoesNotContain("new", Encoding.UTF8.GetString(raw));
    }

    [Fact]
    public async Task RealFileSynchronizationPreservesStatesAndRejectsRemoteRevisionChanges()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var saved = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "old" });
        var pending = await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(saved, "next"), expectedModifiedAt: saved.ModifiedAt);
        var remote = new List<PasswordVaultEntry>();
        await f.Sync.SyncPasswordVaultAsync(remote);
        Assert.Equal("old", remote.Single().Password);
        Assert.Equal("next", remote.Single().PendingPassword);
        remote[0].Notes = "edited on another device";
        remote[0].ModifiedAt = pending.ModifiedAt.AddSeconds(1);
        await f.Sync.SyncPasswordVaultAsync(remote);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() => vault.ApplyPasswordChangeAsync(pending.Id, pending.ModifiedAt, PasswordChangeAction.Confirm));
        var latest = (await vault.GetEntriesAsync()).Single();
        Assert.Equal("next", latest.PendingPassword);
        var confirmed = await vault.ApplyPasswordChangeAsync(latest.Id, latest.ModifiedAt, PasswordChangeAction.Confirm);
        remote.Clear(); await f.Sync.SyncPasswordVaultAsync(remote);
        Assert.Equal("next", remote.Single().Password);
        Assert.Equal("old", remote.Single().PreviousPassword);
        Assert.Equal(confirmed.PasswordChangedAt, remote.Single().PasswordChangedAt);
        using var stream = await f.Files.OpenReadAsync("shared");
        var file = JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(await SyncFileReader.ReadJsonAsync(stream), Options)!;
        Assert.Equal(2, file.Header.Version); // The legacy validator accepts only 1.
        Assert.Equal(confirmed.ModifiedAt, remote.Single().ModifiedAt);
    }

    [Fact]
    public async Task TwoOfflineVaultsKeepBothMarksAndSyncUndoAndReplacement()
    {
        using var f = await Fixture.CreateAsync();
        var first = await f.CreateVaultAsync("first", "first master");
        var second = await f.CreateVaultAsync("second", "second master");
        var initial = await first.AddOrUpdateEntryAsync(new PasswordVaultEntry
        {
            Password = "current", BackupCodes = ["0001-AA", "0002-BB", "0003-CC"]
        });
        await second.MergeEntriesAsync([initial.Clone()]);
        var left = await first.SetBackupCodeUsedAsync(initial, 0, true);
        var right = await second.SetBackupCodeUsedAsync(initial, 2, true);

        await f.Sync.ConfigureAsync("shared", "file password");
        await first.SyncNowAsync();
        await second.SyncNowAsync();
        await first.SyncNowAsync();
        var combined = Assert.Single(await first.GetEntriesAsync());
        Assert.Equal(1, combined.AvailableBackupCodeCount);
        Assert.Equal(left.GetBackupCodeUsedAt(0), combined.GetBackupCodeUsedAt(0));
        Assert.Equal(right.GetBackupCodeUsedAt(2), combined.GetBackupCodeUsedAt(2));
        Assert.Equal(combined.BackupCodeUses, Assert.Single(await second.GetEntriesAsync()).BackupCodeUses);

        await first.SetBackupCodeUsedAsync(combined, 2, false);
        await second.SyncNowAsync();
        var edited = Assert.Single(await second.GetEntriesAsync());
        Assert.Equal(2, edited.AvailableBackupCodeCount);
        Assert.Null(edited.GetBackupCodeUsedAt(2));
        edited.SetBackupCodes(["0001-AA", "0004-DD"], replaceAll: true);
        await second.AddOrUpdateEntryAsync(edited, expectedModifiedAt: edited.ModifiedAt);
        await first.SyncNowAsync();
        var replaced = Assert.Single(await first.GetEntriesAsync());
        Assert.Equal(edited.BackupCodes, replaced.BackupCodes);
        Assert.Equal(2, replaced.AvailableBackupCodeCount);
        Assert.Empty(replaced.BackupCodeUses);
        Assert.Equal(edited.BackupCodesReplacedAt, replaced.BackupCodesReplacedAt);
    }

    [Fact]
    public async Task BackupCodeActionsAreRevisionCheckedAndSyncWithoutChangingThePasswordOrLink()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var initial = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry
        {
            Password = "current", PendingPassword = "candidate", PreviousPassword = "older",
            BackupCodes = ["0001-AA", "0002-BB", "0003-CC"], AuthenticatorEntryId = Guid.NewGuid()
        });
        var marked = await vault.SetBackupCodeUsedAsync(initial, 1, true);
        var otherListWithSameRevision = marked.Clone();
        otherListWithSameRevision.SetBackupCodes(["0003-CC", "0002-BB", "0001-AA"], false);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() =>
            vault.SetBackupCodeUsedAsync(otherListWithSameRevision, 0, true));
        Assert.True(marked.ModifiedAt > initial.ModifiedAt);
        Assert.Equal(initial.ModifiedAt, marked.BackupCodeUsageBaseModifiedAt);
        Assert.NotNull(marked.GetBackupCodeUsedAt(1));
        Assert.Equal(2, marked.AvailableBackupCodeCount);
        Assert.Null(initial.GetBackupCodeUsedAt(1));
        await Assert.ThrowsAsync<VaultEntryConflictException>(() =>
            vault.SetBackupCodeUsedAsync(initial, 0, true));

        var remote = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.Equal(marked.BackupCodeUses, remote.BackupCodeUses);
        remote.SetBackupCodes(["0002-BB", "0003-CC"], false);
        remote.BackupCodeUsageBaseModifiedAt = null;
        remote.ModifiedAt = VaultMergeService.NextRevision(remote.ModifiedAt);
        await f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { remote });
        await Assert.ThrowsAsync<VaultEntryConflictException>(() =>
            vault.SetBackupCodeUsedAsync(marked, 1, false));
        var latest = Assert.Single(await vault.GetEntriesAsync());
        Assert.Equal(marked.GetBackupCodeUsedAt(1), latest.GetBackupCodeUsedAt(0));
        Assert.Null(latest.GetBackupCodeUsedAt(1));
        var undone = await vault.SetBackupCodeUsedAsync(latest, 0, false);
        await f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { marked });
        remote = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.Equal(undone.BackupCodeUses, remote.BackupCodeUses);
        Assert.Null(remote.GetBackupCodeUsedAt(0));
        Assert.Equal(2, remote.AvailableBackupCodeCount);

        vault.Lock();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            vault.SetBackupCodeUsedAsync(undone, 1, true));
        Assert.True(await vault.UnlockWithoutSyncAsync("master"));
        var reopened = Assert.Single(await vault.GetEntriesAsync());
        Assert.Equal(undone.BackupCodeUses, reopened.BackupCodeUses);
        Assert.Equal(initial.PasswordChangedAt, reopened.PasswordChangedAt);
        Assert.Equal(initial.Password, reopened.Password);
        Assert.Equal(initial.PendingPassword, reopened.PendingPassword);
        Assert.Equal(initial.PreviousPassword, reopened.PreviousPassword);
        Assert.Equal(initial.AuthenticatorEntryId, reopened.AuthenticatorEntryId);
    }

    [Fact]
    public async Task BackupCodesCanBeAddedLaterAndSurvivePasswordChangesAndOtherVaultSyncWrites()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var saved = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "current" });
        var edit = saved.Clone();
        edit.BackupCodes = Enumerable.Range(1, 10).Select(n => $"000-test-{n:D2}").ToArray();
        var updated = await vault.AddOrUpdateEntryAsync(edit, expectedModifiedAt: saved.ModifiedAt);
        Assert.Equal(saved.PasswordChangedAt, updated.PasswordChangedAt);
        Assert.True(updated.ModifiedAt > saved.ModifiedAt);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() =>
            vault.AddOrUpdateEntryAsync(saved, expectedModifiedAt: saved.ModifiedAt));

        await f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { new() { FreeText = "note" } });
        using (var stream = await f.Files.OpenReadAsync("shared"))
        {
            var json = await SyncFileReader.ReadJsonAsync(stream);
            Assert.DoesNotContain(edit.BackupCodes[0], json);
            Assert.Equal(3, JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(json, Options)!.Header.Version);
        }
        var remote = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.Equal(edit.BackupCodes, remote.BackupCodes);
        await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(updated, "next"),
            expectedModifiedAt: updated.ModifiedAt, confirmPasswordChange: true);
        await vault.ChangeMasterPasswordAsync("master", "replacement", false);
        vault.Lock();
        Assert.True(await vault.UnlockWithoutSyncAsync("replacement"));
        var reopened = Assert.Single(await vault.GetEntriesAsync());
        Assert.Equal("next", reopened.Password);
        Assert.Equal(edit.BackupCodes, reopened.BackupCodes);
        var file = await File.ReadAllBytesAsync(Path.Combine(f.Root, "device", "vault.json.enc"));
        Assert.DoesNotContain(edit.BackupCodes[0], Encoding.UTF8.GetString(file));

        await vault.DeleteEntryAsync(reopened.Id);
        var deleted = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.True(deleted.IsDeleted);
        Assert.Empty(deleted.BackupCodes);
    }

    [Fact]
    public async Task ConfirmedAuthenticatorDeletionRemovesOnlyMatchingLinksAndKeepsLegacyPasswordAge()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        var files = new SecureFileService(f.App);
        var encryption = new TotpEncryptionService(files, new BiometricAuthenticationService());
        await encryption.SetupPasswordAsync("auth master");
        var auth = new TotpService(encryption, new VaultMergeService(), f.Sync);
        var account = new TotpEntry { Issuer = "example", AccountName = "owner", Secret = RandomNumberGenerator.GetBytes(20) };
        await auth.AddOrUpdateEntryAsync(account);
        var old = new PasswordVaultEntry
        {
            Password = "current", BackupCodes = ["0001-AB"], ModifiedAt = DateTimeOffset.UtcNow.AddDays(-210),
            AuthenticatorEntryId = account.Id
        };
        var unrelated = new PasswordVaultEntry { AuthenticatorEntryId = Guid.NewGuid() };
        await vault.MergeEntriesAsync([old, unrelated]);
        var path = Path.Combine(FileSystem.AppDataDirectory, "totp_data.json.enc");
        var original = await File.ReadAllBytesAsync(path);
        await auth.DeleteEntryAsync(account.Id);
        encryption.Lock();
        var deleted = await File.ReadAllBytesAsync(path);
        var index = await files.ReadAllBytesAsync(Path.Combine(FileSystem.AppDataDirectory, "totp_deletions.json.enc"));
        Assert.DoesNotContain(account.Issuer, Encoding.UTF8.GetString(index));
        Assert.DoesNotContain(account.AccountName, Encoding.UTF8.GetString(index));
        Assert.DoesNotContain(Convert.ToBase64String(account.Secret!), Encoding.UTF8.GetString(index));

        // A restored snapshot invalidates the deletion proof without unlocking the Authenticator.
        await File.WriteAllBytesAsync(path, original);
        Assert.Equal(account.Id, (await vault.GetEntriesAsync()).Single(e => e.Id == old.Id).AuthenticatorEntryId);
        await File.WriteAllBytesAsync(path, deleted);
        var observed = 0;
        vault.SnapshotSaved += entries => { if (entries.Any(e => e.Id == old.Id && e.AuthenticatorEntryId is null)) observed++; };
        var refreshed = await vault.GetEntriesAsync();
        var changed = refreshed.Single(e => e.Id == old.Id);
        Assert.Null(changed.AuthenticatorEntryId);
        Assert.Equal(old.ModifiedAt, changed.PasswordChangedAt);
        Assert.True(changed.ModifiedAt > old.ModifiedAt);
        Assert.Equal(old.BackupCodes, changed.BackupCodes);
        Assert.Equal(unrelated.AuthenticatorEntryId, refreshed.Single(e => e.Id == unrelated.Id).AuthenticatorEntryId);
        Assert.False(auth.IsUnlocked);
        vault.Lock();
        Assert.True(await vault.UnlockWithoutSyncAsync("master"));
        Assert.Null((await vault.GetEntriesAsync()).Single(e => e.Id == old.Id).AuthenticatorEntryId);
        Assert.Equal(1, observed);
    }

    [Fact]
    public async Task DeletionCleanupDefersWhileOfflineAndKeepsNewerRemoteAssignments()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var first = Guid.NewGuid();
        var saved = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "current", AuthenticatorEntryId = first });
        var accesses = f.Files.Accesses;
        Assert.Equal(first, Assert.Single(await vault.GetEntriesAsync()).AuthenticatorEntryId);
        Assert.Equal(accesses, f.Files.Accesses);

        var deleted = new TotpEntry { Id = first, IsDeleted = true };
        var snapshot = RandomNumberGenerator.GetBytes(48);
        await File.WriteAllBytesAsync(Path.Combine(FileSystem.AppDataDirectory, "totp_data.json.enc"), snapshot);
        await TotpDeletionIndex.UpdateAsync(new SecureFileService(f.App), [deleted], snapshot);
        using var stream = await f.Files.OpenReadAsync("shared");
        var validSync = ((MemoryStream)stream).ToArray();
        await f.Files.WriteAllBytesAsync("shared", []);
        Assert.Equal(first, Assert.Single(await vault.GetEntriesAsync()).AuthenticatorEntryId);

        await f.Files.WriteAllBytesAsync("shared", validSync);
        var remote = saved.Clone();
        remote.AuthenticatorEntryId = Guid.NewGuid();
        remote.ModifiedAt = saved.ModifiedAt.AddMinutes(1);
        await f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { remote });
        var refreshed = Assert.Single(await vault.GetEntriesAsync());
        Assert.Equal(remote.AuthenticatorEntryId, refreshed.AuthenticatorEntryId);
        Assert.Equal(remote.ModifiedAt, refreshed.ModifiedAt);
    }

    [Fact]
    public async Task AuthenticatorLinkSurvivesReopeningAndOtherVaultWritesUntilDeleted()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var saved = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "current" });
        var edit = saved.Clone();
        var id = Guid.NewGuid();
        edit.AuthenticatorEntryId = id;
        var linked = await vault.AddOrUpdateEntryAsync(edit, expectedModifiedAt: saved.ModifiedAt);
        Assert.Equal(saved.PasswordChangedAt, linked.PasswordChangedAt);
        Assert.True(linked.ModifiedAt > saved.ModifiedAt);
        vault.Lock();
        Assert.True(await vault.UnlockWithoutSyncAsync("master"));
        Assert.Equal(id, Assert.Single(await vault.GetEntriesAsync()).AuthenticatorEntryId);

        await f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { new() { FreeText = "note" } });
        using (var stream = await f.Files.OpenReadAsync("shared"))
        {
            var json = await SyncFileReader.ReadJsonAsync(stream);
            Assert.DoesNotContain(id.ToString(), json);
            Assert.Equal(4, JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(json, Options)!.Header.Version);
        }
        var remote = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.Equal(id, remote.AuthenticatorEntryId);
        await vault.DeleteEntryAsync(linked.Id);
        var deleted = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.True(deleted.IsDeleted);
        Assert.Null(deleted.AuthenticatorEntryId);
        using var after = await f.Files.OpenReadAsync("shared");
        Assert.Equal(2, JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(await SyncFileReader.ReadJsonAsync(after), Options)!.Header.Version);
    }

    [Theory]
    [InlineData(3, 2)]
    [InlineData(4, 3)]
    [InlineData(5, 4)]
    [InlineData(6, 5)]
    public async Task SyncRejectsDowngradedFormatBeforeRewriting(int version, int downgraded)
    {
        using var f = await Fixture.CreateAsync();
        await f.Sync.ConfigureAsync("shared", "file password");
        var entry = new PasswordVaultEntry { BackupCodes = ["0001-AB"] };
        if (version == 4) entry.AuthenticatorEntryId = Guid.NewGuid();
        if (version == 5) entry.BackupCodeUses = [new BackupCodeUse(entry.ModifiedAt, null)];
        if (version == 6) entry.AdditionalWebsites = ["https://signin.example.org"];
        await f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { entry });
        using var stream = await f.Files.OpenReadAsync("shared");
        var file = JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(await SyncFileReader.ReadJsonAsync(stream), Options)!;
        Assert.Equal(version, file.Header.Version);
        file.Header.Version = downgraded;
        var modified = JsonSerializer.SerializeToUtf8Bytes(file, Options);
        await f.Files.WriteAllBytesAsync("shared", modified);
        await Assert.ThrowsAnyAsync<CryptographicException>(() =>
            f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { new() { FreeText = "note" } }));
        using var after = await f.Files.OpenReadAsync("shared");
        Assert.Equal(modified, ((MemoryStream)after).ToArray());
    }

    [Fact]
    public async Task AutofillAssignmentsSurviveOtherVaultWritesAndExplicitRemovalSurvivesLegacyImport()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("device", "master");
        await f.Sync.ConfigureAsync("shared", "file password");
        var original = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "current" });
        var edit = original.Clone();
        edit.AdditionalWebsites = ["https://signin.example.org:8443"];
        edit.AndroidApps = [new("org.example.client", [new string('A', 64)])];
        var assigned = await vault.AddOrUpdateEntryAsync(edit, expectedModifiedAt: original.ModifiedAt);
        Assert.Equal(original.ModifiedAt, assigned.BackupCodeUsageBaseModifiedAt);
        await f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { new() { FreeText = "note" } });
        using (var stream = await f.Files.OpenReadAsync("shared"))
        {
            var json = await SyncFileReader.ReadJsonAsync(stream);
            Assert.DoesNotContain(edit.AdditionalWebsites[0], json);
            Assert.DoesNotContain(edit.AndroidApps[0].PackageName, json);
            Assert.Equal(6, JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(json, Options)!.Header.Version);
        }
        var remote = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.True(AutofillAssignments.Equivalent(assigned, remote));
        vault.Lock();
        Assert.True(await vault.UnlockWithoutSyncAsync("master"));
        var reopened = Assert.Single(await vault.GetEntriesAsync());
        Assert.True(AutofillAssignments.Equivalent(assigned, reopened));
        reopened.AdditionalWebsites = [];
        reopened.AndroidApps = [];
        var removed = await vault.AddOrUpdateEntryAsync(reopened, expectedModifiedAt: reopened.ModifiedAt);
        await vault.MergeEntriesAsync([original, remote]);
        var updated = Assert.Single(await vault.GetEntriesAsync());
        Assert.Empty(updated.AdditionalWebsites);
        Assert.Empty(updated.AndroidApps);
        Assert.True(AutofillAssignments.Equivalent(removed, updated));
        Assert.Equal(6, PasswordVaultSnapshotCodec.RequiredVersion([PasswordVaultEntryDto.FromModel(updated)]));
        await vault.DeleteEntryAsync(updated.Id);
        var deleted = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.True(deleted.IsDeleted);
        Assert.Empty(deleted.AutofillChanges);
    }

    [Fact]
    public async Task SyncPreservesCodeUsageAndExplicitUndoWhenAnotherVaultWrites()
    {
        using var f = await Fixture.CreateAsync();
        await f.Sync.ConfigureAsync("shared", "file password");
        var now = DateTimeOffset.UtcNow;
        var entry = new PasswordVaultEntry
        {
            BackupCodes = ["0001-AB", "0002-XY", "0003-AB"],
            BackupCodesReplacedAt = now.AddMinutes(-4),
            BackupCodesModifiedAt = now.AddMinutes(-3),
            BackupCodeUsageBaseModifiedAt = now.AddMinutes(-3),
            BackupCodeUses = [new(now.AddMinutes(-2), now.AddMinutes(-2)), null, new(now.AddMinutes(-1), null)]
        };
        await f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { entry });
        await f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { new() { FreeText = "note" } });
        using var stream = await f.Files.OpenReadAsync("shared");
        var json = await SyncFileReader.ReadJsonAsync(stream);
        Assert.DoesNotContain("backupCodeUses", json);
        Assert.DoesNotContain(entry.BackupCodes[0], json);
        Assert.Equal(5, JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(json, Options)!.Header.Version);
        var remote = Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries);
        Assert.Equal(entry.BackupCodeUses, remote.BackupCodeUses);
        Assert.Equal(entry.BackupCodesReplacedAt, remote.BackupCodesReplacedAt);
        Assert.Equal(entry.BackupCodesModifiedAt, remote.BackupCodesModifiedAt);
        Assert.Equal(entry.BackupCodeUsageBaseModifiedAt, remote.BackupCodeUsageBaseModifiedAt);
    }

    [Fact]
    public async Task LegacyLocalSnapshotMigratesOnSaveAndRemainsReadableWithLocalMasterPassword()
    {
        using var f = await Fixture.CreateAsync();
        var vault = await f.CreateVaultAsync("legacy", "master");
        var original = await vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "legacy password" });
        var secure = new SecureFileService(f.App);
        var path = Path.Combine(f.Root, "legacy", "vault.json.enc");
        var outer = JsonSerializer.Deserialize<EncryptedVaultFileDto>(await secure.ReadAllBytesAsync(path), Options)!;
        var legacy = JsonSerializer.SerializeToUtf8Bytes(new PasswordVaultSnapshotDto { Entries = [PasswordVaultEntryDto.FromModel(original)] }, Options);
        var key = Rfc2898DeriveBytes.Pbkdf2("master", Convert.FromBase64String(outer.PasswordSalt!), outer.Pbkdf2Iterations!.Value, HashAlgorithmName.SHA256, 32);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var cipher = new byte[legacy.Length]; var tag = new byte[16];
            using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, legacy, cipher, tag);
            outer.Version = 1;
            outer.CipherText = Convert.ToBase64String(nonce.Concat(cipher).Concat(tag).ToArray());
            await secure.WriteAllBytesAsync(path, JsonSerializer.SerializeToUtf8Bytes(outer, Options));
            vault.Lock();
            Assert.True(await vault.UnlockWithoutSyncAsync("master"));
            var read = (await vault.GetEntriesAsync()).Single();
            Assert.Equal("legacy password", read.Password);
            await vault.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(read, "new"), expectedModifiedAt: read.ModifiedAt);
            var migrated = JsonSerializer.Deserialize<EncryptedVaultFileDto>(await secure.ReadAllBytesAsync(path), Options)!;
            Assert.Equal(2, migrated.Version);
            var bytes = Convert.FromBase64String(migrated.CipherText);
            var plain = new byte[bytes.Length - 28];
            using (var aes = new AesGcm(key, 16)) aes.Decrypt(bytes.AsSpan(0, 12), bytes.AsSpan(12, plain.Length), bytes.AsSpan(12 + plain.Length), plain);
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<PasswordVaultSnapshotDto>(plain, Options));
            Assert.Equal("new", PasswordVaultSnapshotCodec.Read(plain, Options).Entries.Single().PendingPassword);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    [Fact]
    public async Task V3BackupAndTlsTransferMergeIntoNewAndExistingVaultsWithLocalPasswords()
    {
        using var f = await Fixture.CreateAsync();
        var sender = await f.CreateVaultAsync("sender", "sender master");
        var linkId = Guid.NewGuid();
        var entry = await sender.AddOrUpdateEntryAsync(new PasswordVaultEntry
            {
                Label = "shared", Password = "first", BackupCodes = ["original"], AuthenticatorEntryId = linkId,
                AdditionalWebsites = ["https://signin.example.org:8443"],
                AndroidApps = [new("org.example.client", [new string('B', 64), new string('A', 64)])]
            });
        entry = await sender.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(entry, "current"), expectedModifiedAt: entry.ModifiedAt);
        entry = await sender.ApplyPasswordChangeAsync(entry.Id, entry.ModifiedAt, PasswordChangeAction.Confirm);
        entry = await sender.AddOrUpdateEntryAsync(PasswordChangeWorkflow.WithCandidate(entry, "pending"), expectedModifiedAt: entry.ModifiedAt);
        entry.SetBackupCodes(["0001-AB"], replaceAll: true);
        entry = await sender.AddOrUpdateEntryAsync(entry, expectedModifiedAt: entry.ModifiedAt);
        entry.SetBackupCodes(["0001-AB", "0002-XY"], replaceAll: false);
        entry = await sender.AddOrUpdateEntryAsync(entry, expectedModifiedAt: entry.ModifiedAt);
        Assert.NotNull(entry.BackupCodesModifiedAt);
        entry = await sender.SetBackupCodeUsedAsync(entry, 0, true);
        entry = await sender.SetBackupCodeUsedAsync(entry, 1, true);
        entry = await sender.SetBackupCodeUsedAsync(entry, 1, false);
        Assert.NotNull(entry.BackupCodeUses[0]?.UsedAt);
        Assert.NotNull(entry.BackupCodeUses[1]);
        Assert.Null(entry.BackupCodeUses[1]!.UsedAt);
        var deleted = await sender.AddOrUpdateEntryAsync(new PasswordVaultEntry { Label = "deleted", Password = "remove" });
        await sender.DeleteEntryAsync(deleted.Id);
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        var section = JsonSerializer.Deserialize<PortableBackupDto>(await sender.ExportWithFilePasswordAsync(phrase), Options)!;
        var full = new FullBackupDto { PasswordVault = section };
        FullBackupIntegrity.Seal(full, phrase, Options);
        var backup = JsonSerializer.SerializeToUtf8Bytes(full, Options);
        Assert.DoesNotContain("0001-AB", Encoding.UTF8.GetString(backup));
        Assert.DoesNotContain(linkId.ToString(), Encoding.UTF8.GetString(backup));
        Assert.DoesNotContain(entry.AdditionalWebsites[0], Encoding.UTF8.GetString(backup));
        Assert.DoesNotContain(entry.AndroidApps[0].PackageName, Encoding.UTF8.GetString(backup));
        var address = LocalTransferAddresses.Find().First();
        await using var transfer = LocalTransferProtocol.StartSend(address, phrase, backup, () => Task.FromResult(true));
        var received = await LocalTransferProtocol.ReceiveAsync(transfer.Ticket);
        await transfer.Completion;
        Assert.True(LocalBackupVerifier.Verify(received, phrase).PasswordVault);
        var importedSection = JsonSerializer.Deserialize<FullBackupDto>(received, Options)!.PasswordVault!;
        var sectionBytes = JsonSerializer.SerializeToUtf8Bytes(importedSection, Options);
        foreach (var existing in new[] { false, true })
        {
            var receiver = await f.CreateVaultAsync(existing ? "existing" : "new", "receiver master");
            if (existing)
            {
                var localOld = entry.Clone(); localOld.Password = "local older"; localOld.PendingPassword = ""; localOld.PreviousPassword = "";
                localOld.BackupCodes = [];
                localOld.BackupCodeUses = [];
                localOld.BackupCodesReplacedAt = null;
                localOld.BackupCodesModifiedAt = null;
                localOld.BackupCodeUsageBaseModifiedAt = null;
                localOld.AuthenticatorEntryId = null;
                localOld.AdditionalWebsites = [];
                localOld.AndroidApps = [];
                localOld.AutofillChanges.Clear();
                localOld.ModifiedAt = entry.ModifiedAt.AddDays(-1);
                await receiver.MergeEntriesAsync([localOld, deleted]);
            }
            using var input = new MemoryStream(sectionBytes);
            await receiver.ImportWithFilePasswordAsync(input, phrase);
            Assert.True(await receiver.UnlockWithoutSyncAsync("receiver master"));
            var actual = (await receiver.GetEntriesAsync()).Single();
            Assert.Equal("current", actual.Password);
            Assert.Equal("pending", actual.PendingPassword);
            Assert.Equal("first", actual.PreviousPassword);
            Assert.Equal(new[] { "0001-AB", "0002-XY" }, actual.BackupCodes);
            Assert.Equal(entry.BackupCodeUses, actual.BackupCodeUses);
            Assert.Equal(entry.BackupCodesReplacedAt, actual.BackupCodesReplacedAt);
            Assert.Equal(entry.BackupCodesModifiedAt, actual.BackupCodesModifiedAt);
            Assert.Equal(entry.BackupCodeUsageBaseModifiedAt, actual.BackupCodeUsageBaseModifiedAt);
            Assert.Equal(linkId, actual.AuthenticatorEntryId);
            Assert.True(AutofillAssignments.Equivalent(entry, actual));
            Assert.Equal(entry.PasswordChangedAt, actual.PasswordChangedAt);
            receiver.Lock();
            Assert.False(await receiver.UnlockWithoutSyncAsync("sender master"));
        }
    }

    [Fact]
    public async Task FutureDatedSyncedEntriesRemainEditableAndDeletionsStayDeleted()
    {
        using var f = await Fixture.CreateAsync();
        var passwords = await f.CreateVaultAsync("passwords", "master");
        var data = await f.CreateDataVaultAsync();
        await f.Sync.ConfigureAsync("shared", "file password");
        var future = DateTimeOffset.UtcNow.AddDays(1);
        var original = new PasswordVaultEntry { FreeText = "remote", ModifiedAt = future };
        await f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { original.Clone() });
        await f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { original.Clone() });
        await data.SyncNowAsync();
        await passwords.SyncNowAsync();

        var edit = Assert.Single(await data.GetEntriesAsync());
        edit.FreeText = "updated";
        await data.AddOrUpdateEntryAsync(edit);
        var remote = Assert.Single((await f.Sync.GetMergedDataVaultReadOnlyAsync([])).MergedEntries);
        Assert.Equal("updated", remote.FreeText);
        Assert.True(remote.ModifiedAt > future);

        await data.DeleteEntryAsync(original.Id);
        await passwords.DeleteEntryAsync(original.Id);
        await data.SyncNowAsync();
        await passwords.SyncNowAsync();
        Assert.Empty(await data.GetEntriesAsync());
        Assert.Empty(await passwords.GetEntriesAsync());
        Assert.True(Assert.Single((await f.Sync.GetMergedDataVaultReadOnlyAsync([])).MergedEntries).IsDeleted);
        Assert.True(Assert.Single((await f.Sync.GetMergedPasswordVaultReadOnlyAsync([])).MergedEntries).IsDeleted);
    }

    [Fact]
    public async Task StaleDataEditorCannotOverwriteRemoteRevisionOrResurrectDeletion()
    {
        using var f = await Fixture.CreateAsync();
        var data = await f.CreateDataVaultAsync();
        await f.Sync.ConfigureAsync("shared", "file password");
        var entry = new PasswordVaultEntry { FreeText = "first" };
        await data.AddOrUpdateEntryAsync(entry);
        var remote = entry.Clone();
        remote.FreeText = "remote";
        remote.ModifiedAt = remote.ModifiedAt.AddTicks(1);
        await f.Sync.SyncDataVaultAsync(new List<PasswordVaultEntry> { remote });
        entry.FreeText = "stale";
        await Assert.ThrowsAsync<VaultEntryConflictException>(() => data.AddOrUpdateEntryAsync(entry));
        Assert.Equal("remote", Assert.Single(await data.GetEntriesAsync()).FreeText);
        await data.DeleteEntryAsync(entry.Id);
        await Assert.ThrowsAsync<VaultEntryConflictException>(() => data.AddOrUpdateEntryAsync(remote));
        Assert.Empty(await data.GetEntriesAsync());
    }

    [Fact]
    public async Task InterruptedUploadLeavesLocalDataEditsAndTombstonesOnDisk()
    {
        using var f = await Fixture.CreateAsync();
        var passwords = await f.CreateVaultAsync("passwords", "master");
        var data = await f.CreateDataVaultAsync();
        await f.Sync.ConfigureAsync("shared", "file password");
        var password = await passwords.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "stored" });
        var entry = new PasswordVaultEntry { FreeText = "saved locally" };
        f.Files.BeforeWrite = () => throw new OperationCanceledException();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => data.AddOrUpdateEntryAsync(entry));
        Assert.Equal("saved locally", Assert.Single(await data.GetEntriesAsync()).FreeText);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => data.DeleteEntryAsync(entry.Id));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => passwords.DeleteEntryAsync(password.Id));
        passwords.Lock();
        data.Lock();
        Assert.True(await passwords.UnlockWithoutSyncAsync("master"));
        Assert.True(await data.UnlockWithoutSyncAsync("data master"));
        Assert.Empty(await passwords.GetEntriesAsync());
        Assert.Empty(await data.GetEntriesAsync());
    }

    [Fact]
    public async Task FutureDataVaultFormatIsNotRewrittenOnEdit()
    {
        using var f = await Fixture.CreateAsync();
        var data = await f.CreateDataVaultAsync();
        await data.AddOrUpdateEntryAsync(new PasswordVaultEntry { FreeText = "preserve" });
        var secure = new SecureFileService(f.App);
        var path = Path.Combine(f.Root, "data", "data-vault.json.enc");
        var outer = JsonSerializer.Deserialize<EncryptedVaultFileDto>(await secure.ReadAllBytesAsync(path), Options)!;
        outer.Version = 99;
        var newer = JsonSerializer.SerializeToUtf8Bytes(outer, Options);
        await secure.WriteAllBytesAsync(path, newer);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            data.AddOrUpdateEntryAsync(new PasswordVaultEntry { FreeText = "new" }));
        Assert.Equal(newer, await secure.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task InvalidSyncVerifierCannotBeCarriedForwardByAnAlreadyConfiguredDevice()
    {
        using var f = await Fixture.CreateAsync();
        await f.Sync.ConfigureAsync("shared", "file password");
        using var stream = await f.Files.OpenReadAsync("shared");
        var file = JsonSerializer.Deserialize<SyncModels.ExternalVaultFile>(await SyncFileReader.ReadJsonAsync(stream), Options)!;
        file.Header.Verifier = Convert.ToBase64String(new byte[32]);
        var modified = JsonSerializer.SerializeToUtf8Bytes(file, Options);
        await f.Files.WriteAllBytesAsync("shared", modified);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            f.Sync.SyncPasswordVaultAsync(new List<PasswordVaultEntry> { new() { Label = "edited" } }));
        using var after = await f.Files.OpenReadAsync("shared");
        Assert.Equal(modified, ((MemoryStream)after).ToArray());
    }

    private sealed class Fixture : IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "ppp-rotation-tests-" + Guid.NewGuid().ToString("N"));
        public MemorySyncFiles Files { get; } = new();
        public AppLockService App { get; }
        public SynchronizationService Sync { get; }
        private readonly List<PasswordVaultService> _vaults = new();
        private DataVaultService? _data;
        private Fixture()
        {
            SecureStorage.Default.Clear(); Preferences.Clear();
            App = new AppLockService(new BiometricAuthenticationService());
            Sync = new SynchronizationService(App, new VaultMergeService(), Files);
        }
        public static async Task<Fixture> CreateAsync()
        {
            var fixture = new Fixture();
            await fixture.App.SetupAsync("app password", false);
            return fixture;
        }
        public async Task<PasswordVaultService> CreateVaultAsync(string name, string password)
        {
            FileSystem.AppDataDirectory = Path.Combine(Root, name);
            var vault = new PasswordVaultService(new BiometricAuthenticationService(), new SecureFileService(App), new VaultMergeService(), Sync);
            _vaults.Add(vault);
            await vault.SetMasterPasswordAsync(password, false);
            return vault;
        }
        public async Task<DataVaultService> CreateDataVaultAsync()
        {
            FileSystem.AppDataDirectory = Path.Combine(Root, "data");
            _data = new DataVaultService(new BiometricAuthenticationService(), new SecureFileService(App), new VaultMergeService(), Sync);
            await _data.SetMasterPasswordAsync("data master", false);
            return _data;
        }
        public void Dispose()
        {
            foreach (var vault in _vaults) vault.Lock();
            _data?.Lock();
            App.Lock(); SecureStorage.Default.Clear(); Preferences.Clear();
            if (Directory.Exists(Root)) Directory.Delete(Root, true);
        }
    }
}
