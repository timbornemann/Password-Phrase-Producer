using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class VaultUnlockLifecycleTests : IDisposable
{
    private const string Password = "local vault password";
    private readonly string _originalDirectory = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-vault-lock-");
    private readonly UnlockAttemptGate _gate = new(new SecureUnlockAttemptStore());
    private readonly TransferBiometrics _biometrics = new();
    private readonly AppLockService _app;

    public VaultUnlockLifecycleTests()
    {
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _directory.FullName;
        _app = new AppLockService(_biometrics);
    }

    public void Dispose()
    {
        _app.Lock();
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _originalDirectory;
        _directory.Delete(true);
    }

    [Theory]
    [InlineData(ProtectedAccess.PasswordVault)]
    [InlineData(ProtectedAccess.DataVault)]
    public async Task LockCancelsBothQueuedPasswordUnlockPathsAndPreservesPreviousFailures(ProtectedAccess access)
    {
        var vault = await CreateLockedVaultAsync(access);
        Assert.False(await vault.Unlock("wrong", default));
        var before = await _gate.GetStatusAsync(access);
        Assert.Equal(3, before.PasswordAttemptsRemaining);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var blocker = _gate.RunBiometricAsync(access, () => release.Task);
        var normal = vault.Unlock(Password, default);
        var local = vault.UnlockWithoutSync(Password, default);
        var biometric = vault.UnlockBiometric(default);
        vault.Lock();
        release.SetResult(false);
        await blocker;

        Assert.False(await normal);
        Assert.False(await local);
        Assert.False(await biometric);
        Assert.False(vault.IsUnlocked());
        Assert.Equal(0, _biometrics.Prompts);
        Assert.Equal(before, await _gate.GetStatusAsync(access));
        Assert.True(await vault.UnlockWithoutSync(Password, default));
        vault.Lock();
    }

    [Theory]
    [InlineData(ProtectedAccess.PasswordVault)]
    [InlineData(ProtectedAccess.DataVault)]
    public async Task CancellingQueuedUnlocksDoesNotPublishKeysOrSpendAttempts(ProtectedAccess access)
    {
        var vault = await CreateLockedVaultAsync(access);
        using var cancel = new CancellationTokenSource();
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var blocker = _gate.RunBiometricAsync(access, () => release.Task);
        var normal = vault.Unlock(Password, cancel.Token);
        var local = vault.UnlockWithoutSync("wrong", cancel.Token);
        cancel.Cancel();
        release.SetResult(false);
        await blocker;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => normal);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => local);
        Assert.False(vault.IsUnlocked());
        Assert.Equal(4, (await _gate.GetStatusAsync(access)).PasswordAttemptsRemaining);
        Assert.True(await vault.Unlock(Password, default));
        vault.Lock();
    }

    private async Task<Vault> CreateLockedVaultAsync(ProtectedAccess access)
    {
        await _app.SetupAsync("test app password", false);
        var files = new SecureFileService(_app);
        var merge = new VaultMergeService();
        var sync = new SynchronizationService(_app, merge, new MemorySyncFiles());
        if (access == ProtectedAccess.PasswordVault)
        {
            var passwords = new PasswordVaultService(_biometrics, files, merge, sync, _gate);
            await passwords.SetMasterPasswordAsync(Password, true);
            passwords.Lock();
            return new Vault(passwords.UnlockAsync, passwords.UnlockWithoutSyncAsync, passwords.TryUnlockWithStoredKeyAsync,
                passwords.Lock, () => passwords.IsUnlocked);
        }

        var data = new DataVaultService(_biometrics, files, merge, sync, _gate);
        await data.SetMasterPasswordAsync(Password, true);
        data.Lock();
        return new Vault(data.UnlockAsync, data.UnlockWithoutSyncAsync, data.TryUnlockWithStoredKeyAsync,
            data.Lock, () => data.IsUnlocked);
    }

    private sealed record Vault(Func<string, CancellationToken, Task<bool>> Unlock,
        Func<string, CancellationToken, Task<bool>> UnlockWithoutSync,
        Func<CancellationToken, Task<bool>> UnlockBiometric, Action Lock, Func<bool> IsUnlocked);
}
