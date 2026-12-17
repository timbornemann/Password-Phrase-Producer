using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Vault;
using PasswordPhraseProducer.Updates;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class VaultStateStorageTests : IAsyncLifetime
{
    private readonly string _originalDirectory = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-sync-store-");
    private readonly AppLockService _app;
    private readonly PasswordVaultService _passwords;
    private readonly DataVaultService _data;
    private readonly TotpEncryptionService _keys;
    private readonly TotpService _authenticator;

    public VaultStateStorageTests()
    {
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _directory.FullName;
        var biometrics = new TransferBiometrics();
        var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
        _app = new AppLockService(biometrics);
        var files = new SecureFileService(_app);
        var merge = new VaultMergeService();
        _passwords = new PasswordVaultService(biometrics, files, merge, gate);
        _data = new DataVaultService(biometrics, files, merge, gate);
        _keys = new TotpEncryptionService(files, biometrics, gate);
        _authenticator = new TotpService(_keys, merge);
    }

    public Task InitializeAsync() => _app.SetupAsync("app password", false);

    public Task DisposeAsync()
    {
        _passwords.Lock();
        _data.Lock();
        _keys.Lock();
        _app.Lock();
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _originalDirectory;
        _directory.Delete(true);
        return Task.CompletedTask;
    }

    [Fact]
    public async Task TransactionRollsBackNewStoresAndPublishesSnapshotsOnlyAfterCommit()
    {
        var passwordChanges = 0;
        var authenticatorChanges = 0;
        _passwords.SnapshotSaved += _ => passwordChanges++;
        _authenticator.SnapshotSaved += _ => authenticatorChanges++;

        async Task Stage()
        {
            await _passwords.SetMasterPasswordAsync("password master", false);
            await _keys.SetupPasswordAsync("authenticator master");
            var password = VaultState.FromPasswords(VaultKind.Password, [new() { Password = "stored password" }]);
            var account = VaultState.FromTotp([new() { Secret = [1, 2, 3] }]);
            await _passwords.SaveStateAsync(password, (await _passwords.GetStateAsync(default)).Fingerprint(), default);
            await _authenticator.SaveStateAsync(account, (await _authenticator.GetStateAsync(default)).Fingerprint(), default);
            Assert.Equal(0, passwordChanges);
            Assert.Equal(0, authenticatorChanges);
            Assert.Null(await SecureStorage.Default.GetAsync(PasswordVaultService.PasswordSaltStorageKey));
            Assert.Equal(account.Fingerprint(), (await _authenticator.GetStateAsync(default)).Fingerprint());
        }

        await Assert.ThrowsAsync<IOException>(() => SyncTransaction.RunAsync(_directory.FullName, _app, async () =>
        {
            await Stage();
            throw new IOException("cancelled during preparation");
        }, default));
        _passwords.Lock();
        _keys.Lock();
        Assert.False(await _passwords.HasMasterPasswordAsync());
        Assert.False(await _keys.HasPasswordAsync());
        Assert.Equal(0, passwordChanges);
        Assert.Equal(0, authenticatorChanges);

        await SyncTransaction.RunAsync(_directory.FullName, _app, Stage, default);
        Assert.Equal(1, passwordChanges);
        Assert.Equal(1, authenticatorChanges);
        _passwords.Lock();
        _keys.Lock();
        Assert.True(await _passwords.UnlockAsync("password master"));
        Assert.True(await _keys.UnlockWithPasswordAsync("authenticator master"));
        Assert.Equal("stored password", Assert.Single(await _passwords.GetEntriesAsync()).Password);
        Assert.Equal(new byte[] { 1, 2, 3 }, Assert.Single(await _authenticator.GetEntriesAsync()).Secret);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task FirstSyncRecoversKeysAndHistoriesEvenBeforeSetupCallbacks(int stopAfter)
    {
        var password = VaultState.FromPasswords(VaultKind.Password, [new() { Password = "stored password" }]);
        var data = VaultState.FromPasswords(VaultKind.Data, [new() { FreeText = "original" }]);
        var edit = Assert.Single(data.Passwords());
        edit.FreeText = "current";
        edit.ModifiedAt = DateTimeOffset.UtcNow;
        data.UpdatePasswords([edit]);
        var account = VaultState.FromTotp([new() { Secret = [1, 2, 3] }]);
        var stores = new (ISyncVault Store, VaultState State)[]
        {
            (_passwords, password), (_data, data), (_authenticator, account)
        };
        await Assert.ThrowsAsync<IOException>(() => SyncTransaction.RunAsync(_directory.FullName, _app, async () =>
        {
            await _passwords.SetMasterPasswordAsync("password master", false);
            await _data.SetMasterPasswordAsync("data master", false);
            await _keys.SetupPasswordAsync("authenticator master");
            foreach (var (store, state) in stores)
                await store.SaveStateAsync(state, (await store.GetStateAsync(default)).Fingerprint(), default);
        }, default, index => { if (index == stopAfter) throw new IOException("interrupted"); }));

        _passwords.Lock();
        _data.Lock();
        _keys.Lock();
        _app.Lock();
        Assert.Null(await SecureStorage.Default.GetAsync(PasswordVaultService.PasswordSaltStorageKey));
        await StartupDataGuard.VerifyAsync(_directory.FullName, key => SecureStorage.Default.GetAsync(key));
        Assert.True(await _app.UnlockAsync("app password"));
        await SyncTransaction.RecoverAsync(_directory.FullName, _app);
        Assert.True(await _passwords.HasMasterPasswordAsync());
        Assert.True(await _data.HasMasterPasswordAsync());
        Assert.True(await _keys.HasPasswordAsync());
        Assert.True(await _passwords.UnlockAsync("password master"));
        Assert.True(await _data.UnlockAsync("data master"));
        Assert.True(await _keys.UnlockWithPasswordAsync("authenticator master"));
        foreach (var (store, state) in stores)
            Assert.Equal(state.Fingerprint(), (await store.GetStateAsync(default)).Fingerprint());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EditorWaitsForTransactionAndRechecksRevisionAfterCommitOrAbort(bool commit)
    {
        await _data.SetMasterPasswordAsync("data password", false);
        var editor = new PasswordVaultEntry { FreeText = "original" };
        await _data.AddOrUpdateEntryAsync(editor);
        var staged = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var proceed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        var transaction = SyncTransaction.RunAsync(_directory.FullName, _app, async () =>
        {
            var state = await _data.GetStateAsync(token);
            var previous = state.Fingerprint();
            var changed = Assert.Single(state.Passwords());
            changed.FreeText = "synchronized";
            changed.ModifiedAt = VaultMergeService.NextRevision(changed.ModifiedAt);
            state.UpdatePasswords([changed]);
            await _data.SaveStateAsync(state, previous, token);
            Assert.Equal(state.Fingerprint(), (await _data.GetStateAsync(token)).Fingerprint());
            staged.SetResult();
            await proceed.Task.WaitAsync(token);
            if (!commit) throw new IOException("cancelled after staging");
        }, token);

        // The editor runs outside the transaction's execution context.
        Assert.False(SyncTransaction.IsStaging);
        await Task.WhenAny(transaction, staged.Task).WaitAsync(token);
        if (transaction.IsCompleted) await transaction;
        editor.FreeText = "editor";
        var save = _data.AddOrUpdateEntryAsync(editor, token);
        try { Assert.False(save.IsCompleted); }
        finally { proceed.SetResult(); }
        if (commit)
        {
            await transaction.WaitAsync(token);
            await Assert.ThrowsAsync<VaultEntryConflictException>(() => save.WaitAsync(token));
        }
        else
        {
            await Assert.ThrowsAsync<IOException>(() => transaction.WaitAsync(token));
            await save.WaitAsync(token);
        }
        var saved = await _data.GetStateAsync(token);
        Assert.Equal(commit ? "synchronized" : "editor", Assert.Single(saved.Passwords()).FreeText);
        Assert.Equal("original", Assert.Single(saved.Trash.Values).Item.Password!.FreeText);
    }

    [Fact]
    public async Task HistorySurvivesRekeyAndStaleOrLockedSaveCannotEraseIt()
    {
        await _data.SetMasterPasswordAsync("original key", false);
        var entry = new PasswordVaultEntry { FreeText = "original data", Category = "category" };
        await _data.AddOrUpdateEntryAsync(entry);
        var first = await _data.GetStateAsync(default);
        var stale = first.Fingerprint();
        entry.FreeText = "second version";
        await _data.AddOrUpdateEntryAsync(entry);
        await _data.DeleteEntryAsync(entry.Id);
        await Assert.ThrowsAsync<InvalidOperationException>(() => _data.SaveStateAsync(first, stale, default));
        Assert.Empty(await _data.GetEntriesAsync());
        var current = await _data.GetStateAsync(default);
        Assert.True(current.Items[entry.Id].IsDeleted);
        Assert.Null(current.Items[entry.Id].Password);
        Assert.Equal("original data", Assert.Single(current.Trash.Values, t => t.Reason == ArchiveReason.Edited).Item.Password!.FreeText);
        var deleted = Assert.Single(current.Trash.Values, t => t.Reason == ArchiveReason.Deleted);
        Assert.Equal("second version", deleted.Item.Password!.FreeText);
        Assert.Equal("category", deleted.Item.Password.Category);

        await _data.ChangeMasterPasswordAsync("original key", "replacement key", false);
        _data.Lock();
        await Assert.ThrowsAsync<InvalidOperationException>(() => _data.GetStateAsync(default));
        await Assert.ThrowsAsync<InvalidOperationException>(() => _data.SaveStateAsync(first, current.Fingerprint(), default));
        Assert.True(await _data.UnlockAsync("replacement key"));
        Assert.Equal(current.Fingerprint(), (await _data.GetStateAsync(default)).Fingerprint());

        var previous = current.Fingerprint();
        deleted.ArchivedAt = DateTimeOffset.UtcNow.AddDays(-8);
        deleted.ExpiresAt = deleted.ArchivedAt.AddDays(7);
        await _data.SaveStateAsync(current, previous, default);
        var clean = await _data.GetStateAsync(default);
        Assert.Contains(deleted.Id, clean.Purged);
        Assert.DoesNotContain(deleted.Id, clean.Trash.Keys);
        Assert.True(clean.Items[entry.Id].IsDeleted);
        Assert.Single(clean.Trash);
    }

    [Fact]
    public async Task LegacyAuthenticatorMigratesOnFirstBiometricUnlockWithoutRestoringDeletedSecrets()
    {
        await _keys.SetupPasswordAsync("authenticator key");
        await _keys.SetBiometricUnlockAsync(true);
        var id = Guid.NewGuid();
        var json = $$"""{"entries":[{"id":"{{id}}","issuer":"legacy","secret":"AQID"}]}""";
        var path = Path.Combine(_directory.FullName, "totp_data.json.enc");
        await File.WriteAllBytesAsync(path, _keys.Encrypt(Encoding.UTF8.GetBytes(json)));
        _keys.Lock();
        Assert.True(await _keys.UnlockWithBiometricsAsync());
        var bytes = _keys.Decrypt(await File.ReadAllBytesAsync(path));
        try
        {
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<TotpSnapshotDto>(bytes));
            var state = VaultStateCodec.Read(bytes, VaultKind.Authenticator);
            Assert.Equal(DateTimeOffset.UnixEpoch, state.Items[id].ModifiedAt);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        await _authenticator.UpdateEntryMetadataAsync(id, "changed", "account", "other");
        await _authenticator.DeleteEntryAsync(id);
        var deleted = await _authenticator.GetStateAsync(default);
        Assert.Null(deleted.Items[id].Totp);
        Assert.Equal(2, deleted.Trash.Count);
        Assert.All(deleted.Trash.Values, item => Assert.Equal(new byte[] { 1, 2, 3 }, item.Item.Totp!.Secret));
        Assert.Empty(await _authenticator.GetEntriesAsync());
        _keys.Lock();
        Assert.True(await _authenticator.ReadForLinkAsync("authenticator key", entries =>
        {
            var marker = Assert.Single(entries);
            Assert.True(marker.IsDeleted);
            Assert.Null(marker.Secret);
        }, default));
    }

    [Fact]
    public async Task LegacyAuthenticatorRestoreRejectsAnUnknownContainerInsteadOfAcceptingAnEmptyList()
    {
        await _keys.SetupPasswordAsync("authenticator key");
        await _authenticator.AddOrUpdateEntryAsync(new TotpEntry { Issuer = "keep", Secret = [1, 2, 3] });
        var before = (await _authenticator.GetStateAsync(default)).Fingerprint();
        foreach (var invalid in new[] { """{"version":1}""", """{"version":8,"entries":[]}""", """{"entries":[null]}""" })
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(invalid));
            await Assert.ThrowsAsync<InvalidDataException>(() => _authenticator.RestoreBackupWithMergeAsync(stream));
        }
        Assert.Equal(before, (await _authenticator.GetStateAsync(default)).Fingerprint());
    }

    [Fact]
    public async Task ImportWithDivergentVersionsRequiresReviewAndDoesNotMutateLocalState()
    {
        await _passwords.SetMasterPasswordAsync("master", false);
        var initial = await _passwords.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "active" });
        var baseline = await _passwords.GetStateAsync(default);
        initial.Notes = "external edit";
        var external = await _passwords.AddOrUpdateEntryAsync(initial, expectedModifiedAt: initial.ModifiedAt);
        var export = await _passwords.ExportWithFilePasswordAsync("file password");
        await _passwords.SaveStateAsync(baseline, (await _passwords.GetStateAsync(default)).Fingerprint(), default);
        initial.Notes = "conflicting local edit";
        await _passwords.AddOrUpdateEntryAsync(initial, expectedModifiedAt: baseline.Items[external.Id].ModifiedAt);
        var current = await _passwords.GetStateAsync(default);
        using var input = new MemoryStream(export);
        await Assert.ThrowsAsync<InvalidOperationException>(() => _passwords.ImportWithFilePasswordAsync(input, "file password"));
        Assert.Equal(current.Fingerprint(), (await _passwords.GetStateAsync(default)).Fingerprint());
    }
}
