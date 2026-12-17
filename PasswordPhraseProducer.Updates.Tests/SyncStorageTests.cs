using System.Text;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Models;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public class SyncStorageTests
{
    [Fact]
    public void MigrationDoesNotInventValuesOrRenewPreviousPassword()
    {
        const string old = """
            {"entries":[{"id":"f11c9c24-3ad0-46c0-a9b2-0e13663d45ec","label":"Test","notes":"new note",
              "previousPassword":"previous","password":"active","pendingPassword":"staged"}]}
            """;
        var first = VaultStateCodec.Read(Encoding.UTF8.GetBytes(old), VaultKind.Password);
        var second = VaultStateCodec.Read(Encoding.UTF8.GetBytes(old), VaultKind.Password);
        Assert.Equal(DateTimeOffset.UnixEpoch, first.Items.Values.Single().ModifiedAt);
        var copy = Assert.Single(first.Trash.Values);
        Assert.Equal(ArchiveReason.LegacyPassword, copy.Reason);
        Assert.Equal(copy.Id, second.Trash.Values.Single().Id);
        Assert.Equal("previous", copy.Item.Password!.Password);
        Assert.Empty(copy.Item.Password.Notes);
        Assert.Empty(copy.Item.Password.PendingPassword);
        Assert.Empty(first.Passwords().Single().PreviousPassword);
        var persisted = VaultStateCodec.Read(VaultStateCodec.Write(first), VaultKind.Password);
        Assert.Equal(first.Fingerprint(), persisted.Fingerprint());
        Assert.False(first.Prune(copy.ExpiresAt.AddTicks(-1)));
        Assert.True(first.Prune(copy.ExpiresAt));
        Assert.False(first.Prune(copy.ArchivedAt));
        Assert.Contains(copy.Id, first.Purged);
        Assert.Empty(first.Trash);
    }

    [Fact]
    public void OnlyChangesToActiveContentEnterTrashAndDeletedPayloadIsStripped()
    {
        var p = new PasswordVaultEntryDto { Id = Guid.NewGuid(), Password = "current", PendingPassword = "disposable" };
        var state = VaultState.FromPasswords(VaultKind.Password, [p]);
        var draft = state.Items[p.Id].DraftId;
        p.PendingPassword = "replacement";
        state.UpdatePasswords([p]);
        Assert.Contains(draft!.Value, state.DiscardedDrafts);
        Assert.Empty(state.Trash);
        p.Notes = "changed";
        state.UpdatePasswords([p]);
        state.UpdatePasswords([p]);
        Assert.Empty(Assert.Single(state.Trash.Values).Item.Password!.PendingPassword);
        p.IsDeleted = true;
        state.UpdatePasswords([p]);
        Assert.Null(state.Items[p.Id].Password);
        Assert.Equal(2, state.Trash.Count);
        var json = Encoding.UTF8.GetString(VaultStateCodec.Write(state));
        Assert.DoesNotContain("replacement", json);
        Assert.DoesNotContain("disposable", json);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task InterruptedCommitNeverExposesPartialState(int failAt)
    {
        var directory = Directory.CreateTempSubdirectory("ppp-commit-");
        SecureStorage.Default.Clear();
        var app = new AppLockService(new TransferBiometrics());
        await app.SetupAsync("test-password", false);
        var files = new SecureFileService(app);
        var paths = new[] { "vault.json.enc", "data-vault.json.enc", "sync.history.enc" }
            .Select(name => Path.Combine(directory.FullName, name)).ToList();
        try
        {
            foreach (var path in paths) await files.WriteAllBytesAsync(path, [2]);
            await Assert.ThrowsAsync<IOException>(() => SyncTransaction.RunAsync(directory.FullName, app, async () =>
            {
                foreach (var path in paths)
                {
                    await files.WriteAllBytesAsync(path, [3]);
                    Assert.Equal(3, (await files.ReadAllBytesAsync(path))[0]);
                }
                if (failAt == 0) throw new IOException("test");
            }, default, index => { if (index == failAt) throw new IOException("test"); }));
            if (failAt != 0)
                await Assert.ThrowsAsync<InvalidDataException>(() => files.ReadAllBytesAsync(paths[0]));
            app.Lock();
            Assert.True(await app.UnlockAsync("test-password"));
            await SyncTransaction.RecoverAsync(directory.FullName, app);
            await SyncTransaction.RecoverAsync(directory.FullName, app);
            foreach (var path in paths) Assert.Equal(failAt == 0 ? 2 : 3, (await files.ReadAllBytesAsync(path))[0]);
            Assert.Equal(3, directory.GetFiles().Length);
        }
        finally { app.Lock(); SecureStorage.Default.Clear(); directory.Delete(true); }
    }

    [Fact]
    public void IdentityIsBoundToKeyAndFreshChallenge()
    {
        using var device = SyncIdentity.Create("Gerät");
        using var other = SyncIdentity.Create("Gerät");
        using var again = SyncIdentity.Import("Umbenannt", device.Export());
        var proof = again.Sign([1, 2, 3]);
        Assert.True(SyncIdentity.Verify(device.Id, device.PublicKey, [1, 2, 3], proof));
        Assert.False(SyncIdentity.Verify(other.Id, device.PublicKey, [1, 2, 3], proof));
        Assert.False(SyncIdentity.Verify(device.Id, device.PublicKey, [3, 2, 1], proof));
    }
}
