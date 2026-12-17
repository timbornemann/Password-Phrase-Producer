using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class SyncWorkspaceTests
{
    [Fact]
    public async Task InitialSyncCreatesThreeStoresAndKeepsDirectBaselineAcrossIndirectHistoryAndClear()
    {
        var before = FileSystem.AppDataDirectory;
        var directory = Directory.CreateTempSubdirectory("ppp-device-");
        FileSystem.AppDataDirectory = directory.FullName;
        SecureStorage.Default.Clear();
        Preferences.Clear();
        var biometrics = new TransferBiometrics();
        var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
        var app = new AppLockService(biometrics);
        var files = new SecureFileService(app);
        var merge = new VaultMergeService();
        var passwords = new PasswordVaultService(biometrics, files, merge, gate);
        var data = new DataVaultService(biometrics, files, merge, gate);
        var keys = new TotpEncryptionService(files, biometrics, gate);
        var totp = new TotpService(keys, merge);
        var workspace = new SyncWorkspace(files, app, passwords, data, totp);
        try
        {
            await app.SetupAsync("test-app", false);
            await workspace.InitializeAsync();
            using var identity = await workspace.IdentityAsync(default);
            using var peer = SyncIdentity.Create("Peer");
            var remote = new DeviceSnapshot();
            var auth = VaultState.FromTotp([new() { Issuer = "sample", Secret = [1,2,3] }]);
            var p = new PasswordVaultEntryDto
            {
                Id = Guid.NewGuid(), Label = "private label", Password = "test", AuthenticatorEntryId = auth.Items.Keys.Single()
            };
            remote.Vaults.Add(VaultState.FromPasswords(VaultKind.Password, [p]));
            remote.Vaults.Add(VaultState.FromPasswords(VaultKind.Data, [new() { FreeText = "note" }]));
            remote.Vaults.Add(auth);
            var original = await workspace.ReadAsync(default);
            Assert.Empty(original.Vaults);
            var now = DateTimeOffset.UtcNow;
            var id = Guid.NewGuid();
            var result = SyncWorkspace.Compare(original, remote, id, now, identity.Id, peer.Id, identity.Name, peer.Name);
            Assert.True(result.Preview.Complete);
            await workspace.RememberAsync(peer.Id, new SyncResume(id, now, []), default);
            await workspace.ApplyAsync(original, result, default, async token =>
            {
                await passwords.SetMasterPasswordAsync("test-one", false, token);
                await data.SetMasterPasswordAsync("test-two", false, token);
                await keys.SetupPasswordAsync("test-three");
            });
            var after = await workspace.ReadAsync(default);
            Assert.Equal(result.Fingerprint(), after.Fingerprint());
            Assert.False(after.History.Reports[id].Completed);
            await workspace.CompleteAsync(result, default);
            Assert.Null(await workspace.ResumeAsync(peer.Id, default));
            var completed = await workspace.ReadAsync(default);
            Assert.True(completed.History.Reports[id].Completed);
            var history = await workspace.OverviewAsync(true, default);
            Assert.Equal(id, history.Local.Confirmed[peer.Id].OperationId);
            Assert.All(history.Changes[peer.Id].Values, n => Assert.Equal(0, n.Added + n.Deleted + n.Updated));

            var next = completed.Vaults.Single(v => v.Kind == VaultKind.Password).Clone();
            p.Category = "change";
            next.UpdatePasswords([p]);
            p.Category = "another change";
            next.UpdatePasswords([p]);
            var state = await passwords.GetStateAsync(default);
            await passwords.SaveStateAsync(next, state.Fingerprint(), default);
            Assert.Equal(1, (await workspace.OverviewAsync(true, default)).Changes[peer.Id][VaultKind.Password].Updated);

            var third = new DeviceSnapshot();
            var report = new SyncReport
            {
                OperationId = Guid.NewGuid(), Started = now, HostDevice = peer.Id, PeerDevice = Guid.NewGuid(),
                HostName = peer.Name, PeerName = "Third", Completed = true
            };
            third.History.Reports[report.OperationId] = report;
            var import = DeviceBackup.Compare(completed, third, Guid.NewGuid(), now, identity.Id, new Dictionary<string, MergeChoice>());
            await Assert.ThrowsAsync<InvalidOperationException>(() => workspace.ApplyAsync(completed, import, default));
            var fresh = await workspace.ReadAsync(default);
            import = DeviceBackup.Compare(fresh, third, Guid.NewGuid(), now, identity.Id, new Dictionary<string, MergeChoice>());
            await workspace.ApplyAsync(fresh, import, default);
            await workspace.RemoveReportsAsync([id], default);
            var summary = await workspace.OverviewAsync(false, default);
            Assert.Single(summary.Local.Confirmed);
            Assert.Equal(id, summary.Local.Confirmed[peer.Id].OperationId);
            Assert.Equal(report.OperationId, Assert.Single(summary.History.Reports.Keys));
            Assert.Contains(id, summary.History.Removed);
            var again = SyncHistory.Merge(summary.History, completed.History);
            Assert.DoesNotContain(id, again.Reports.Keys);
            passwords.Lock();
            data.Lock();
            keys.Lock();
            Assert.Empty((await workspace.OverviewAsync(true, default)).Changes);
            app.Lock();
            Assert.True(await app.UnlockAsync("test-app"));
            await workspace.InitializeAsync();
            using var reopened = await workspace.IdentityAsync(default);
            Assert.Equal(identity.Id, reopened.Id);
            Assert.True(await passwords.UnlockAsync("test-one"));
            Assert.True(await data.UnlockAsync("test-two"));
            Assert.True(await keys.UnlockWithPasswordAsync("test-three"));
            Assert.Equal("another change", (await passwords.GetEntriesAsync()).Single().Category);
            Assert.Equal(2, (await workspace.OpenTrashAsync(VaultKind.Password, default)).Trash.Count);
            Assert.Equal(3, (await workspace.ReadAsync(default)).Vaults.Count);
        }
        finally
        {
            passwords.Lock();
            data.Lock();
            keys.Lock();
            app.Lock();
            SecureStorage.Default.Clear();
            Preferences.Clear();
            FileSystem.AppDataDirectory = before;
            directory.Delete(true);
        }
    }
}
