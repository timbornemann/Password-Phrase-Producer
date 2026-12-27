using Password_Phrase_Producer.Services.Security;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class AppLockLifecycleTests : IDisposable
{
    private const string Password = "test app password";
    private readonly TestBiometrics _biometrics = new();
    private readonly UnlockAttemptGate _gate = new(new SecureUnlockAttemptStore());

    public AppLockLifecycleTests() => SecureStorage.Default.Clear();
    public void Dispose() => SecureStorage.Default.Clear();

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnlockWaitsForFinalCounterWriteAndStaysLockedWhenItFails(bool biometric)
    {
        var store = new DelayedAttemptStore();
        var app = new AppLockService(_biometrics, new UnlockAttemptGate(store));
        await app.SetupAsync(Password, true);
        app.Lock();
        store.WritesUntilFailure = 2;
        var attempt = biometric ? app.UnlockWithBiometricsAsync() : app.UnlockAsync(Password);
        await store.Writing.Task.WaitAsync(TimeSpan.FromSeconds(10));
        try
        {
            Assert.False(app.IsUnlocked);
            Assert.Throws<InvalidOperationException>(() => app.GetMasterKey());
        }
        finally { store.Release.TrySetResult(); }
        await Assert.ThrowsAsync<IOException>(() => attempt);
        Assert.False(app.IsUnlocked);
        Assert.True(await app.UnlockAsync(Password));
    }

    private sealed class DelayedAttemptStore : IUnlockAttemptStore
    {
        public int WritesUntilFailure;
        public TaskCompletionSource Writing { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<string?> ReadAsync(string key) => SecureStorage.Default.GetAsync(key);
        public async Task WriteAsync(string key, string value)
        {
            if (--WritesUntilFailure == 0)
            {
                Writing.TrySetResult();
                await Release.Task;
                throw new IOException("Counter write failed");
            }
            await SecureStorage.Default.SetAsync(key, value);
        }
    }

    [Fact]
    public async Task LockInvalidatesQueuedChecksWithoutSpendingAttemptsOrPrompting()
    {
        var app = new AppLockService(_biometrics, _gate);
        await app.SetupAsync(Password, true);
        app.Lock();
        Assert.False(await app.UnlockAsync("wrong password"));
        var before = await _gate.GetStatusAsync(ProtectedAccess.App);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var blocker = _gate.RunBiometricAsync(ProtectedAccess.App, () => release.Task);
        var password = app.UnlockAsync(Password);
        var biometric = app.UnlockWithBiometricsAsync();
        var verification = app.VerifyPasswordAsync(Password);
        app.Lock();
        release.SetResult(false);
        await blocker;

        Assert.False(await password);
        Assert.False(await biometric);
        Assert.False(await verification);
        Assert.False(app.IsUnlocked);
        Assert.Equal(0, _biometrics.Prompts);
        Assert.Equal(before, await _gate.GetStatusAsync(ProtectedAccess.App));
        Assert.True(await app.UnlockWithBiometricsAsync());
    }

    [Fact]
    public async Task LockCancelsAnOpenPromptAndReturnsTheReservedAttempt()
    {
        var app = new AppLockService(_biometrics, _gate);
        await app.SetupAsync(Password, true);
        app.Lock();
        _biometrics.Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = app.UnlockWithBiometricsAsync();
        Assert.Equal(1, _biometrics.Prompts);
        app.Lock();
        Assert.False(await pending.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.False(app.IsUnlocked);
        Assert.Equal(4, (await _gate.GetStatusAsync(ProtectedAccess.App)).PasswordAttemptsRemaining);
    }

    [Fact]
    public async Task PasswordChangeAndEnrollmentPreserveBothWrappersAcrossRestart()
    {
        var app = new AppLockService(_biometrics, _gate);
        await app.SetupAsync(Password, false);
        var encrypted = app.EncryptWithMasterKey([1, 2, 3]);
        _biometrics.Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var enrollment = app.EnableBiometricsAsync(true);
        var change = app.ChangePasswordAsync(Password, "new app password");
        _biometrics.Release.SetResult(true);
        await Task.WhenAll(enrollment, change);
        app.Lock();

        var restarted = new AppLockService(_biometrics);
        Assert.False(await restarted.UnlockAsync(Password));
        Assert.True(await restarted.UnlockAsync("new app password"));
        Assert.Equal(new byte[] { 1, 2, 3 }, restarted.DecryptWithMasterKey(encrypted));
        restarted.Lock();
        Assert.True(await restarted.UnlockWithBiometricsAsync());
        Assert.Equal(new byte[] { 1, 2, 3 }, restarted.DecryptWithMasterKey(encrypted));
    }

    [Fact]
    public async Task LockDuringOptionalEnrollmentLeavesCommittedPasswordAndNoActiveSession()
    {
        var app = new AppLockService(_biometrics, _gate);
        _biometrics.Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var setup = app.SetupAsync(Password, true);
        app.Lock();
        _biometrics.Release.SetResult(true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => setup);
        Assert.False(app.IsUnlocked);
        Assert.False(await app.IsBiometricConfiguredAsync());
        Assert.True(await app.UnlockAsync(Password));
    }

    [Fact]
    public async Task ExistingNullMetadataIsNeverReplacedDuringSetup()
    {
        await SecureStorage.Default.SetAsync("AppLockMetadata_V1", "null");
        var app = new AppLockService(_biometrics, _gate);
        Assert.True(await app.IsConfiguredAsync());
        await Assert.ThrowsAsync<InvalidDataException>(() => app.SetupAsync(Password, false));
        Assert.Equal("null", await SecureStorage.Default.GetAsync("AppLockMetadata_V1"));
        Assert.False(app.IsUnlocked);
    }

    private sealed class TestBiometrics : IBiometricAuthenticationService
    {
        public int Prompts { get; private set; }
        public TaskCompletionSource<bool>? Release { get; set; }
        public Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
        public Task<bool> AuthenticateAsync(string reason, CancellationToken cancellationToken = default) => Task.FromResult(true);
        public async Task<byte[]> EncryptAsync(byte[] data, CancellationToken cancellationToken = default)
        {
            if (Release is not null) await Release.Task;
            return data.ToArray();
        }
        public async Task<byte[]> DecryptAsync(byte[] data, CancellationToken cancellationToken = default)
        {
            Prompts++;
            if (Release is not null) await Release.Task.WaitAsync(cancellationToken);
            return data.ToArray();
        }
    }
}
