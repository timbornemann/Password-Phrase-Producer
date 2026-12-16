using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class TotpScopedReadTests : IAsyncLifetime
{
    private const string Password = "authenticator test password";
    private readonly string _previousDirectory = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-totp-scoped-");
    private readonly TransferBiometrics _biometrics = new();
    private readonly UnlockAttemptGate _attempts = new(new SecureUnlockAttemptStore());
    private readonly AppLockService _app;
    private readonly TotpEncryptionService _encryption;
    private readonly TotpService _service;

    public TotpScopedReadTests()
    {
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _directory.FullName;
        _app = new AppLockService(_biometrics);
        _encryption = new TotpEncryptionService(new SecureFileService(_app), _biometrics, _attempts);
        var merge = new VaultMergeService();
        _service = new TotpService(_encryption, merge, new SynchronizationService(_app, merge, new MemorySyncFiles()));
    }

    public async Task InitializeAsync()
    {
        await _app.SetupAsync("test app password", false);
        await _encryption.SetupPasswordAsync(Password);
        await _encryption.SetBiometricUnlockAsync(true);
    }

    public Task DisposeAsync()
    {
        _encryption.Lock();
        _app.Lock();
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _previousDirectory;
        _directory.Delete(true);
        return Task.CompletedTask;
    }

    [Theory]
    [InlineData(Password)]
    [InlineData(null)]
    public async Task ReadsPrivateSnapshotIncludingDeletionsWithoutPublishingKey(string? password)
    {
        var active = new TotpEntry { Issuer = "Issuer", AccountName = "Account", Secret = [1, 2, 3] };
        var deleted = new TotpEntry { IsDeleted = true, Secret = [4, 5, 6] };
        await _service.MergeEntriesAsync([active, deleted]);
        _encryption.Lock();
        TotpDeletionIndex.Clear(_encryption.SecureFiles);
        var generation = _encryption.LockGeneration;
        IReadOnlyList<TotpEntry>? borrowed = null;
        byte[][]? buffers = null;
        TotpEntry? borrowedEntry = null;
        Assert.True(await _service.ReadForLinkAsync(password, entries =>
        {
            Assert.False(_service.IsUnlocked);
            Assert.Throws<InvalidOperationException>(() => _encryption.GetUnlockedKey());
            borrowed = entries;
            borrowedEntry = Assert.Single(entries, item => !item.IsDeleted);
            Assert.Equal(active.Id, borrowedEntry.Id);
            Assert.Equal(active.Secret, borrowedEntry.Secret);
            Assert.Equal(deleted.Id, Assert.Single(entries, item => item.IsDeleted).Id);
            buffers = entries.Select(item => Assert.IsType<byte[]>(item.Secret)).ToArray();
        }, default));
        Assert.Equal(generation, _encryption.LockGeneration);
        Assert.False(_service.IsUnlocked);
        Assert.NotNull(borrowed);
        Assert.Empty(borrowed);
        Assert.NotNull(borrowedEntry);
        Assert.Null(borrowedEntry.Secret);
        Assert.Empty(borrowedEntry.AccountName);
        Assert.NotNull(buffers);
        Assert.All(buffers, bytes => Assert.Equal(new byte[3], bytes));
        var index = await TotpDeletionIndex.ReadCurrentAsync(_encryption.SecureFiles, _directory.FullName, default);
        Assert.NotNull(index);
        Assert.Equal(deleted.Id, Assert.Single(index).Key);
    }

    [Fact]
    public async Task ReaderExceptionScrubsBorrowedSecretAndPreservesOpenSession()
    {
        var entry = new TotpEntry { Secret = [1, 2, 3] };
        await _service.AddOrUpdateEntryAsync(entry);
        byte[]? borrowed = null;
        await Assert.ThrowsAsync<InvalidOperationException>(() => _service.ReadForLinkAsync(null, entries =>
        {
            borrowed = Assert.Single(entries).Secret;
            throw new InvalidOperationException("reader failed");
        }, default));
        Assert.Equal(new byte[3], borrowed);
        Assert.True(_service.IsUnlocked);
        Assert.Equal(entry.Secret, Assert.Single(await _service.GetEntriesAsync()).Secret);
    }

    [Fact]
    public async Task ScopedAndRegularAuthenticationShareAttemptsAndValidateBiometricKey()
    {
        _encryption.Lock();
        var reads = 0;
        Task<bool> Read(string? password) => _service.ReadForLinkAsync(password, _ => reads++, default);
        Assert.False(await Read("wrong"));
        _biometrics.Corrupt = true;
        Assert.False(await Read(null));
        _biometrics.Corrupt = false;
        _biometrics.Reject = true;
        Assert.False(await _encryption.UnlockWithBiometricsAsync());
        Assert.False(await Read(null));
        _biometrics.Reject = false;
        Assert.False(await Read(null));
        Assert.Equal(0, reads);
        Assert.Equal(3, _biometrics.Prompts);
        var status = await _attempts.GetStatusAsync(ProtectedAccess.Authenticator);
        Assert.Equal(1, status.PasswordAttemptsRemaining);
        Assert.False(status.CanUseBiometrics);
        Assert.True(await Read(Password));
        Assert.Equal(1, reads);
        Assert.False(_service.IsUnlocked);
        Assert.Equal(4, (await _attempts.GetStatusAsync(ProtectedAccess.Authenticator)).PasswordAttemptsRemaining);
    }

    [Fact]
    public async Task LockInvalidatesBothGateAndSnapshotWaitersWithoutChargingAttempts()
    {
        _encryption.Lock();
        var before = await _attempts.GetStatusAsync(ProtectedAccess.Authenticator);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var blocker = _attempts.RunBiometricAsync(ProtectedAccess.Authenticator, () => release.Task);
        var reads = 0;
        var waitingForGate = _service.ReadForLinkAsync(Password, _ => reads++, default);
        var waitingForSnapshot = _service.ReadForLinkAsync(null, _ => reads++, default);
        _encryption.Lock();
        release.SetResult(false);
        Assert.False(await blocker);
        Assert.False(await waitingForGate);
        Assert.False(await waitingForSnapshot);
        Assert.Equal(0, _biometrics.Prompts);
        Assert.Equal(0, reads);
        Assert.Equal(before, await _attempts.GetStatusAsync(ProtectedAccess.Authenticator));
    }

    [Fact]
    public async Task CancellationWhileWaitingForGateRefundsPasswordAttempt()
    {
        _encryption.Lock();
        using var cancellation = new CancellationTokenSource();
        var before = await _attempts.GetStatusAsync(ProtectedAccess.Authenticator);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var blocker = _attempts.RunBiometricAsync(ProtectedAccess.Authenticator, () => release.Task);
        var pending = _service.ReadForLinkAsync("wrong", _ => Assert.Fail("Cancelled read"), cancellation.Token);
        cancellation.Cancel();
        release.SetResult(false);
        Assert.False(await blocker);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.Equal(before, await _attempts.GetStatusAsync(ProtectedAccess.Authenticator));
    }

    [Fact]
    public async Task FinalCounterWriteFailureDoesNotPublishVerifiedData()
    {
        await _service.AddOrUpdateEntryAsync(new TotpEntry { Secret = [1, 2, 3] });
        _encryption.Lock();
        var attempts = new UnlockAttemptGate(new FailingCounterStore());
        var encryption = new TotpEncryptionService(_encryption.SecureFiles, _biometrics, attempts);
        var merge = new VaultMergeService();
        var service = new TotpService(encryption, merge, new SynchronizationService(_app, merge, new MemorySyncFiles()));
        var reads = 0;
        await Assert.ThrowsAsync<IOException>(() => service.ReadForLinkAsync(null, _ => reads++, default));
        Assert.Equal(1, _biometrics.Prompts);
        Assert.Equal(0, reads);
        Assert.False(service.IsUnlocked);
    }

    private sealed class FailingCounterStore : IUnlockAttemptStore
    {
        private readonly SecureUnlockAttemptStore _inner = new();
        private int _writes;
        public Task<string?> ReadAsync(string key) => _inner.ReadAsync(key);
        public Task WriteAsync(string key, string value) =>
            ++_writes == 2 ? throw new IOException("counter commit failed") : _inner.WriteAsync(key, value);
    }

    [Fact]
    public async Task SnapshotNotificationsFollowCommittedChangesAndReset()
    {
        var snapshots = new List<(Guid Id, bool Deleted)[]>();
        _service.SnapshotSaved += entries => snapshots.Add(entries.Select(e => (e.Id, e.IsDeleted)).ToArray());
        var entry = new TotpEntry { Secret = [1, 2, 3] };
        await _service.AddOrUpdateEntryAsync(entry);
        await _service.MergeEntriesAsync([new TotpEntry { Id = entry.Id, ModifiedAt = entry.ModifiedAt, IsDeleted = true }]);
        Assert.Equal((entry.Id, false), Assert.Single(snapshots[0]));
        Assert.Equal((entry.Id, true), Assert.Single(snapshots[1]));
        await _service.ResetVaultAsync();
        Assert.Equal(3, snapshots.Count);
        Assert.Empty(snapshots[2]);
    }
}
