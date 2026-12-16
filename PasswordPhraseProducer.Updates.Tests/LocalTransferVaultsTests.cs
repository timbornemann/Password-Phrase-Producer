using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class LocalTransferVaultsTests : IAsyncLifetime
{
    private readonly string _previousDirectory = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-transfer-vaults-");
    private readonly TransferBiometrics _biometrics = new();
    private readonly UnlockAttemptGate _attempts = new(new SecureUnlockAttemptStore());
    private readonly AppLockService _app;
    private readonly MemorySyncFiles _syncFiles = new();
    private readonly SynchronizationService _sync;
    private readonly PasswordVaultService _passwords;
    private readonly DataVaultService _data;
    private readonly TotpEncryptionService _authenticator;

    public LocalTransferVaultsTests()
    {
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _directory.FullName;
        _app = new AppLockService(_biometrics);
        var files = new SecureFileService(_app);
        var merge = new VaultMergeService();
        _sync = new SynchronizationService(_app, merge, _syncFiles);
        _passwords = new PasswordVaultService(_biometrics, files, merge, _sync, _attempts);
        _data = new DataVaultService(_biometrics, files, merge, _sync, _attempts);
        _authenticator = new TotpEncryptionService(files, _biometrics, _attempts);
    }

    public Task InitializeAsync() => _app.SetupAsync("app password", false);

    public Task DisposeAsync()
    {
        _passwords.Lock();
        _data.Lock();
        _authenticator.Lock();
        _app.Lock();
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _previousDirectory;
        _directory.Delete(true);
        return Task.CompletedTask;
    }

    private LocalTransferVaults OpenSession() => new(_passwords, _data, _authenticator, _attempts, _biometrics);

    [Fact]
    public async Task BiometricTransferUnlockChecksTheLocalKeysWithoutContactingConfiguredSync()
    {
        await _passwords.SetMasterPasswordAsync("password master", true);
        await _data.SetMasterPasswordAsync("data master", true);
        await _passwords.AddOrUpdateEntryAsync(new PasswordVaultEntry { Password = "local password" });
        await _data.AddOrUpdateEntryAsync(new PasswordVaultEntry { FreeText = "local text" });
        _passwords.Lock();
        _data.Lock();
        await _sync.ConfigureAsync("shared", "file password");
        var accesses = _syncFiles.Accesses;

        Assert.True(await _passwords.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.True(await _data.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.Equal("local password", Assert.Single(await _passwords.GetEntriesAsync()).Password);
        Assert.Equal("local text", Assert.Single(await _data.GetEntriesAsync()).FreeText);
        Assert.Equal(accesses, _syncFiles.Accesses);

        _passwords.Lock();
        _data.Lock();
        Assert.True(await _passwords.TryUnlockWithStoredKeyAsync());
        Assert.True(_syncFiles.Accesses > accesses);
        accesses = _syncFiles.Accesses;
        Assert.True(await _data.TryUnlockWithStoredKeyAsync());
        Assert.True(_syncFiles.Accesses > accesses);

        _passwords.Lock();
        _data.Lock();
        _biometrics.Corrupt = true;
        Assert.False(await _passwords.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.False(await _data.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.False(_passwords.IsUnlocked);
        Assert.False(_data.IsUnlocked);
        Assert.False(await _passwords.HasBiometricKeyAsync());
        Assert.False(await _data.HasBiometricKeyAsync());
    }

    [Fact]
    public async Task BiometricTransferUnlockSharesAttemptLimitsAndHonorsCancellation()
    {
        await _passwords.SetMasterPasswordAsync("password master", true);
        await _data.SetMasterPasswordAsync("data master", true);
        _passwords.Lock();
        _data.Lock();

        var cancelled = new CancellationToken(canceled: true);
        Assert.False(await _passwords.TryUnlockWithStoredKeyWithoutSyncAsync(cancelled));
        Assert.False(await _data.TryUnlockWithStoredKeyWithoutSyncAsync(cancelled));
        Assert.Equal(0, _biometrics.Prompts);

        _biometrics.Reject = true;
        Assert.False(await _passwords.TryUnlockWithStoredKeyAsync());
        Assert.False(await _passwords.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.False(await _data.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.False(await _data.TryUnlockWithStoredKeyAsync());
        _biometrics.Reject = false;
        Assert.False(await _passwords.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.False(await _data.TryUnlockWithStoredKeyWithoutSyncAsync());
        Assert.Equal(4, _biometrics.Prompts);
        foreach (var access in new[] { ProtectedAccess.PasswordVault, ProtectedAccess.DataVault })
        {
            var status = await _attempts.GetStatusAsync(access);
            Assert.Equal(2, status.PasswordAttemptsRemaining);
            Assert.False(status.CanUseBiometrics);
        }
        Assert.True(await _passwords.UnlockWithoutSyncAsync("password master"));
        Assert.True(await _data.UnlockWithoutSyncAsync("data master"));
    }

    [Fact]
    public async Task SendRetriesOnlyTheFailedStepAndCanUnlockAuthenticatorWithBiometrics()
    {
        await _passwords.SetMasterPasswordAsync("password master", false);
        await _data.SetMasterPasswordAsync("data master", false);
        await _authenticator.SetupPasswordAsync("auth master");
        await _authenticator.SetBiometricUnlockAsync(true);
        _passwords.Lock();
        _data.Lock();
        _authenticator.Lock();

        var progress = new ScriptedProgress(new("password master"), new("wrong"), new("data master"), new(null, true))
        {
            OnPrompt = index =>
            {
                if (index > 0) Assert.True(_passwords.IsUnlocked);
                if (index == 3) Assert.True(_data.IsUnlocked);
            }
        };
        using (var session = OpenSession())
        {
            await session.PrepareAsync(null, progress, CancellationToken.None);
            Assert.True(_authenticator.IsUnlocked);
            Assert.Equal(1, _biometrics.Prompts);
            Assert.True(progress.ShowedBusy);
            Assert.True(progress.ClearedStep);
            Assert.Equal(new[] { 1, 2, 2, 3 }, progress.Prompts.Select(p => p.Step));
            Assert.All(progress.Prompts, p =>
            {
                Assert.Equal(3, p.Total);
                Assert.False(p.Setup);
            });
            Assert.False(progress.Prompts[1].AllowBiometrics);
            Assert.Null(progress.Prompts[1].Error);
            Assert.False(string.IsNullOrWhiteSpace(progress.Prompts[2].Error));
            Assert.True(progress.Prompts[3].AllowBiometrics);
            Assert.Null(progress.Prompts[3].Error);
        }
        Assert.False(_passwords.IsUnlocked);
        Assert.False(_data.IsUnlocked);
        Assert.False(_authenticator.IsUnlocked);
    }

    [Fact]
    public async Task BiometricRejectionAllowsPasswordFallbackAndCancellationOnlyRelocksTransferUnlocks()
    {
        await _passwords.SetMasterPasswordAsync("already open", false);
        await _data.SetMasterPasswordAsync("data master", true);
        await _authenticator.SetupPasswordAsync("auth master");
        _data.Lock();
        _authenticator.Lock();
        _biometrics.Reject = true;
        using var cancel = new CancellationTokenSource();
        var progress = new ScriptedProgress(new(null, true), new("data master"))
        {
            OnPrompt = index =>
            {
                if (index != 2) return;
                Assert.True(_data.IsUnlocked);
                cancel.Cancel();
            }
        };
        using (var session = OpenSession())
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => session.PrepareAsync(null, progress, cancel.Token));
            Assert.True(progress.Prompts[0].AllowBiometrics);
            Assert.False(string.IsNullOrWhiteSpace(progress.Prompts[1].Error));
            Assert.Equal(1, _biometrics.Prompts);
        }
        Assert.True(_passwords.IsUnlocked);
        Assert.False(_data.IsUnlocked);
        Assert.False(_authenticator.IsUnlocked);
    }

    [Fact]
    public async Task ReceiveDropsAnInvalidBiometricKeyAndRetriesOnlyTheLocalPassword()
    {
        await _data.SetMasterPasswordAsync("data master", true);
        _data.Lock();
        _biometrics.Corrupt = true;
        var progress = new ScriptedProgress(new(null, true), new("typo"), new("data master"));
        using (var session = OpenSession())
        {
            await session.PrepareAsync(new LocalBackupContents(false, true, false), progress, CancellationToken.None);
            Assert.True(_data.IsUnlocked);
            Assert.Equal(new[] { true, false, false }, progress.Prompts.Select(p => p.AllowBiometrics));
            Assert.All(progress.Prompts, p => Assert.Equal((1, 1, false), (p.Step, p.Total, p.Setup)));
            Assert.Equal(1, _biometrics.Prompts);
        }
        Assert.False(_data.IsUnlocked);
    }

    [Fact]
    public async Task ReceiveOnlyPreparesIncludedVaultsAndDefersCreationUntilConfirmation()
    {
        await _passwords.SetMasterPasswordAsync("excluded", false);
        _passwords.Lock();
        var incoming = new LocalBackupContents(false, true, true);
        using var session = OpenSession();
        var progress = new ScriptedProgress(new("new data password"), new("new authenticator password"));
        await session.PrepareAsync(incoming, progress, CancellationToken.None);
        Assert.Equal(new[] { 1, 2 }, progress.Prompts.Select(p => p.Step));
        Assert.All(progress.Prompts, p =>
        {
            Assert.True(p.Setup);
            Assert.False(p.AllowBiometrics);
            Assert.Equal(2, p.Total);
        });
        Assert.False(await _data.HasMasterPasswordAsync());
        Assert.False(await _authenticator.HasPasswordAsync());
        await session.CreateMissingAsync(CancellationToken.None);
        Assert.False(_passwords.IsUnlocked);
        Assert.True(await _data.HasMasterPasswordAsync());
        Assert.True(await _authenticator.HasPasswordAsync());
        Assert.True(_data.IsUnlocked);
        Assert.True(_authenticator.IsUnlocked);
    }

    [Fact]
    public async Task FinalWrongPasswordStopsPromptsAndLocksTheAffectedVault()
    {
        await _data.SetMasterPasswordAsync("local data password", false);
        _data.Lock();
        for (var i = 0; i < 3; i++)
            Assert.False(await _attempts.RunPasswordAsync(ProtectedAccess.DataVault, () => Task.FromResult(false)));
        using var session = OpenSession();
        var progress = new ScriptedProgress(new LocalTransferInput("wrong"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.PrepareAsync(null, progress, CancellationToken.None));
        Assert.Single(progress.Prompts);
        Assert.True((await _attempts.GetStatusAsync(ProtectedAccess.DataVault)).IsLocked);
        Assert.False(_data.IsUnlocked);
    }

    private sealed class ScriptedProgress(params LocalTransferInput[] inputs) : ILocalTransferProgress
    {
        private int _step;
        private int _total;
        public bool ShowedBusy { get; private set; }
        public bool ClearedStep => _step == 0;
        public Action<int>? OnPrompt { get; init; }
        public List<(int Step, int Total, bool Setup, bool AllowBiometrics, string? Error)> Prompts { get; } = [];
        public void ShowBusy(string message, bool canCancel = true) => ShowedBusy |= !string.IsNullOrWhiteSpace(message);
        public void ShowStep(string vaultName, int step, int total) => (_step, _total) = (step, total);
        public void ClearStep() => (_step, _total) = (0, 0);

        public Task<LocalTransferInput> PromptAsync(bool setup, bool allowBiometrics, string? error, CancellationToken token)
        {
            var index = Prompts.Count;
            OnPrompt?.Invoke(index);
            token.ThrowIfCancellationRequested();
            Assert.True(index < inputs.Length, "Unexpected additional transfer prompt.");
            Prompts.Add((_step, _total, setup, allowBiometrics, error));
            return Task.FromResult(inputs[index]);
        }
    }
}
