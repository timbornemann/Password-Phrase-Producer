using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class VaultBiometricRecoveryTests : IDisposable
{
    private const string Password = "local vault password";
    private readonly string _originalDirectory = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-biometric-recovery-");
    private readonly UnlockAttemptGate _gate = new(new SecureUnlockAttemptStore());
    private readonly TransferBiometrics _biometrics = new();
    private readonly AppLockService _app;

    public VaultBiometricRecoveryTests()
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
    [InlineData(ProtectedAccess.Authenticator)]
    public async Task BrokenWrapperCanBeReplacedAfterPasswordUnlockWithoutSpendingAttempts(ProtectedAccess access)
    {
        var vault = await CreateLockedAsync(access);
        Assert.False(await vault.Unlock("wrong"));
        var before = await _gate.GetStatusAsync(access);
        Assert.Equal(3, before.PasswordAttemptsRemaining);
        var original = await SecureStorage.Default.GetAsync(vault.StorageKey);
        Assert.NotNull(original);

        _biometrics.Corrupt = true;
        Assert.Equal(BiometricAuthOutcome.RequiresEnrollment, await vault.Detailed(default));
        Assert.False(vault.IsUnlocked());
        Assert.Equal(before, await _gate.GetStatusAsync(access));
        Assert.Equal(original, await SecureStorage.Default.GetAsync(vault.StorageKey));
        _biometrics.Corrupt = false;

        await SecureStorage.Default.SetAsync(vault.StorageKey, "invalid-wrapper");
        var prompts = _biometrics.Prompts;
        Assert.Equal(BiometricAuthOutcome.RequiresEnrollment, await vault.Detailed(default));
        Assert.False(await vault.Biometric(default));
        Assert.Equal(prompts, _biometrics.Prompts);
        Assert.False(vault.IsUnlocked());
        Assert.Equal(before, await _gate.GetStatusAsync(access));
        Assert.Equal("invalid-wrapper", await SecureStorage.Default.GetAsync(vault.StorageKey));

        Assert.True(await vault.Unlock(Password));
        await vault.Enroll(true, default);
        vault.Lock();
        Assert.Null(await vault.Detailed(default));
        Assert.True(vault.IsUnlocked());
        vault.Lock();
        Assert.True(await vault.Biometric(default));
        vault.Lock();
    }

    [Theory]
    [InlineData(ProtectedAccess.PasswordVault)]
    [InlineData(ProtectedAccess.DataVault)]
    [InlineData(ProtectedAccess.Authenticator)]
    public async Task CancellationPreservesPriorEnrollmentAndRefundsStaleScan(ProtectedAccess access)
    {
        var vault = await CreateLockedAsync(access);
        var original = await SecureStorage.Default.GetAsync(vault.StorageKey);
        Assert.NotNull(original);
        Assert.True(await vault.Unlock(Password));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => vault.Enroll(true, new CancellationToken(true)));
        Assert.Equal(original, await SecureStorage.Default.GetAsync(vault.StorageKey));
        vault.Lock();

        var before = await _gate.GetStatusAsync(access);
        _biometrics.DuringPrompt = () => throw new BiometricAuthenticationException(
            BiometricAuthOutcome.RequiresEnrollment, "invalidated device key");
        Assert.Equal(BiometricAuthOutcome.RequiresEnrollment, await vault.Detailed(default));
        Assert.Equal(original, await SecureStorage.Default.GetAsync(vault.StorageKey));
        Assert.Equal(before, await _gate.GetStatusAsync(access));
        _biometrics.Reject = true;
        _biometrics.DuringPrompt = vault.Lock;
        Assert.Equal(BiometricAuthOutcome.Cancelled, await vault.Detailed(default));
        Assert.False(vault.IsUnlocked());
        Assert.Equal(before, await _gate.GetStatusAsync(access));
        _biometrics.DuringPrompt = null;
        Assert.Equal(BiometricAuthOutcome.Rejected, await vault.Detailed(default));
        Assert.Equal(3, (await _gate.GetStatusAsync(access)).PasswordAttemptsRemaining);
        _biometrics.Reject = false;
        Assert.Null(await vault.Detailed(default));
        Assert.True(vault.IsUnlocked());
        vault.Lock();
    }

    [Theory]
    [InlineData(ProtectedAccess.PasswordVault, "vault.json.enc")]
    [InlineData(ProtectedAccess.DataVault, "data-vault.json.enc")]
    [InlineData(ProtectedAccess.Authenticator, "totp_data.json.enc")]
    public async Task UnreadableVaultDataDoesNotInvalidateBiometricKey(ProtectedAccess access, string filename)
    {
        var vault = await CreateLockedAsync(access);
        var before = await _gate.GetStatusAsync(access);
        var wrapper = await SecureStorage.Default.GetAsync(vault.StorageKey);
        var path = Path.Combine(_directory.FullName, filename);
        await new SecureFileService(_app).WriteAllBytesAsync(path, new byte[96]);
        var damaged = await File.ReadAllBytesAsync(path);
        Assert.Equal(BiometricAuthOutcome.Unavailable, await vault.Detailed(default));
        Assert.False(vault.IsUnlocked());
        Assert.Equal(before, await _gate.GetStatusAsync(access));
        Assert.Equal(wrapper, await SecureStorage.Default.GetAsync(vault.StorageKey));
        Assert.Equal(damaged, await File.ReadAllBytesAsync(path));
    }

    private async Task<Vault> CreateLockedAsync(ProtectedAccess access)
    {
        await _app.SetupAsync("test app password", false);
        var files = new SecureFileService(_app);
        if (access == ProtectedAccess.Authenticator)
        {
            var totp = new TotpEncryptionService(files, _biometrics, _gate);
            await totp.SetupPasswordAsync(Password);
            await totp.SetBiometricUnlockAsync(true);
            totp.Lock();
            return new Vault(TotpEncryptionService.BiometricKeyStorageKey, totp.UnlockWithPasswordAsync,
                totp.UnlockWithBiometricsDetailedAsync, totp.UnlockWithBiometricsAsync, totp.SetBiometricUnlockAsync,
                totp.Lock, () => totp.IsUnlocked);
        }

        if (access == ProtectedAccess.PasswordVault)
        {
            var passwords = new PasswordVaultService(_biometrics, files, new VaultMergeService(), _gate);
            await passwords.SetMasterPasswordAsync(Password, true);
            passwords.Lock();
            return new Vault(PasswordVaultService.BiometricKeyStorageKey, password => passwords.UnlockAsync(password),
                passwords.TryUnlockWithStoredKeyDetailedAsync, passwords.TryUnlockWithStoredKeyAsync,
                passwords.SetBiometricUnlockAsync, passwords.Lock, () => passwords.IsUnlocked);
        }

        var data = new DataVaultService(_biometrics, files, new VaultMergeService(), _gate);
        await data.SetMasterPasswordAsync(Password, true);
        data.Lock();
        return new Vault("DataVaultBiometricKey_V2", password => data.UnlockAsync(password),
            data.TryUnlockWithStoredKeyDetailedAsync, data.TryUnlockWithStoredKeyAsync,
            data.SetBiometricUnlockAsync, data.Lock, () => data.IsUnlocked);
    }

    private sealed record Vault(string StorageKey, Func<string, Task<bool>> Unlock,
        Func<CancellationToken, Task<BiometricAuthOutcome?>> Detailed, Func<CancellationToken, Task<bool>> Biometric,
        Func<bool, CancellationToken, Task> Enroll, Action Lock, Func<bool> IsUnlocked);
}
