using Microsoft.Maui.ApplicationModel.DataTransfer;
using Microsoft.Maui.ApplicationModel;
using OtpNet;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class LinkedTotpTests : IAsyncLifetime
{
    private const string Password = "test authenticator password";
    private readonly string _previousDirectory = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-links-");
    private readonly TransferBiometrics _biometrics = new();
    private readonly AppLockService _app;
    private readonly TotpEncryptionService _encryption;
    private readonly TotpService _totp;
    private readonly PasswordVaultService _vault;
    private readonly LinkedTotpService _links;
    private readonly Clock _time = new();
    private readonly TotpEntry _first = new() { Issuer = "A", AccountName = "me", Category = "Work",
        Secret = "12345678901234567890"u8.ToArray(), Digits = 8 };
    private readonly TotpEntry _second = new() { Issuer = "B", AccountName = "me", Algorithm = TotpAlgorithm.Sha512,
        Secret = [1, 2, 3, 4], Period = 45 };
    private PasswordVaultEntry _a = null!;
    private PasswordVaultEntry _b = null!;

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeSeconds(59);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    public LinkedTotpTests()
    {
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _directory.FullName;
        var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
        _app = new AppLockService(_biometrics, gate);
        var files = new SecureFileService(_app);
        var merge = new VaultMergeService();
        var sync = new SynchronizationService(_app, merge, new MemorySyncFiles());
        _encryption = new TotpEncryptionService(files, _biometrics, gate);
        _totp = new TotpService(_encryption, merge, sync);
        _vault = new PasswordVaultService(_biometrics, files, merge, sync, gate);
        _links = new LinkedTotpService(_vault, _totp, _encryption, _biometrics, gate, _app, _time);
    }

    public async Task InitializeAsync()
    {
        await _app.SetupAsync("test app password", false);
        await _encryption.SetupPasswordAsync(Password);
        await _encryption.SetBiometricUnlockAsync(true);
        await _totp.MergeEntriesAsync([_first, _second, new TotpEntry { IsDeleted = true, Secret = [1] }]);
        _encryption.Lock();
        await _vault.SetMasterPasswordAsync("test password vault", false);
        _a = await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Label = "A", AuthenticatorEntryId = _first.Id });
        _b = await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Label = "B", AuthenticatorEntryId = _second.Id });
        Clipboard.Default.Text = "untouched";
    }

    public Task DisposeAsync()
    {
        _vault.Lock();
        _encryption.Lock();
        _app.Lock();
        Clipboard.Default.Text = null;
        MainThread.BeforeClipboardWrite = null;
        Clipboard.Default.Accessible = true;
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _previousDirectory;
        _directory.Delete(true);
        return Task.CompletedTask;
    }

    [Fact]
    public async Task PickingDoesNotReleaseAndGrantsRemainIndependentAcrossClockChanges()
    {
        Assert.True(await _links.CanUseBiometricsAsync(default));
        var accounts = await _links.GetAccountsAsync(null, default);
        Assert.Equal(2, accounts!.Count);
        Assert.Equal(new LinkedTotpAccount(_first.Id, "A", "me", "Work"), accounts[0]);
        Assert.Null(_links.GetCode(_a));
        Assert.False(await _links.ReleaseAsync(_a, "wrong", default));
        Assert.False(await _links.CopyAsync(_a, default));
        Assert.Equal("untouched", Clipboard.Default.Text);

        Assert.True(await _links.ReleaseAsync(_a, Password, default));
        Assert.Equal(new TotpCode("94287082", 1, 30), _links.GetCode(_a.Clone()));
        Assert.True(await _links.CopyAsync(_a, default));
        Assert.Null(_links.GetCode(_b));
        _time.Now = _time.Now.AddSeconds(1);
        var refreshed = _links.GetCode(_a)!;
        Assert.Equal(30, refreshed.RemainingSeconds);
        Assert.NotEqual("94287082", refreshed.Code);
        Assert.Equal("94287082", Clipboard.Default.Text);
        Assert.True(await _links.CopyAsync(_a, default));
        Assert.Equal(refreshed.Code, Clipboard.Default.Text);

        Assert.True(await _links.ReleaseAsync(_b, null, default));
        var reference = new Totp(_second.Secret!, 45, OtpHashMode.Sha512);
        Assert.Equal(new TotpCode(reference.ComputeTotp(_time.Now.UtcDateTime), 30, 45), _links.GetCode(_b));
        Assert.False(_totp.IsUnlocked);
        Assert.Empty(await _totp.GetEntriesAsync());
        Assert.True(_links.Revoke(_a.Clone()));
        Assert.Null(_links.GetCode(_a));
        Assert.NotNull(_links.GetCode(_b));

        var session = _links.SessionToken;
        _vault.Lock();
        Assert.True(session.IsCancellationRequested);
        Assert.True(await _vault.UnlockAsync("test password vault"));
        Assert.Null(_links.GetCode(_b));
        Assert.False(await _links.CopyAsync(_b, default));
    }

    [Fact]
    public async Task ChangedLinksAndReplacedSecretsInvalidateOnlyAffectedGrants()
    {
        Assert.True(await _links.ReleaseAsync(_a, null, default));
        Assert.True(await _links.ReleaseAsync(_b, null, default));
        var forged = _a.Clone();
        forged.AuthenticatorEntryId = _second.Id;
        Assert.Null(_links.GetCode(forged));
        await Assert.ThrowsAsync<LinkedTotpException>(() => _links.ReleaseAsync(forged, null, default));

        Assert.True(await _encryption.UnlockWithPasswordAsync(Password));
        await _totp.UpdateEntryMetadataAsync(_first.Id, "Renamed", "me", "new");
        Assert.NotNull(_links.GetCode(_a));
        await _totp.MergeEntriesAsync([new TotpEntry
        {
            Id = _first.Id, Secret = [1, 2, 3], ModifiedAt = DateTimeOffset.UtcNow.AddDays(1), Digits = 8
        }]);
        Assert.Null(_links.GetCode(_a));
        Assert.NotNull(_links.GetCode(_b));
        var unlinked = _b.Clone();
        unlinked.AuthenticatorEntryId = null;
        await _vault.AddOrUpdateEntryAsync(unlinked, expectedModifiedAt: _b.ModifiedAt);
        Assert.Null(_links.GetCode(_b));
        Assert.False(await _links.CopyAsync(_b, default));
    }

    [Fact]
    public async Task SharedTargetRequiresSeparateGrantsAndMissingTargetsWaitForSync()
    {
        var other = await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { AuthenticatorEntryId = _first.Id });
        var missing = await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { AuthenticatorEntryId = Guid.NewGuid() });
        Assert.True(await _links.ReleaseAsync(_a, null, default));
        Assert.Null(_links.GetCode(other));
        await Assert.ThrowsAsync<LinkedTotpException>(() => _links.ReleaseAsync(missing, null, default));
        Assert.Contains(await _vault.GetEntriesAsync(), p => p.AuthenticatorEntryId == missing.AuthenticatorEntryId);
        Assert.True(await _links.ReleaseAsync(other, null, default));
        Assert.True(_links.Revoke(other));
        Assert.NotNull(_links.GetCode(_a));
        _app.Lock();
        Assert.Null(_links.GetCode(_a));
    }

    [Fact]
    public async Task LockDuringBiometricPromptCannotPublishLateResults()
    {
        Assert.True(await _links.ReleaseAsync(_b, null, default));
        _biometrics.DuringPrompt = _vault.Lock;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _links.ReleaseAsync(_a, null, default));
        Assert.False(_totp.IsUnlocked);
        Assert.True(await _vault.UnlockAsync("test password vault"));
        Assert.Null(_links.GetCode(_a));
        Assert.Null(_links.GetCode(_b));
        Assert.Equal("untouched", Clipboard.Default.Text);
    }

    [Fact]
    public async Task QueuedCopyUsesTheNewIntervalAndCannotOutliveRevocation()
    {
        Assert.True(await _links.ReleaseAsync(_a, null, default));
        MainThread.BeforeClipboardWrite = () => _time.Now = _time.Now.AddSeconds(1);
        Assert.True(await _links.CopyAsync(_a, default));
        Assert.NotEqual("94287082", Clipboard.Default.Text);
        Assert.Equal(_links.GetCode(_a)!.Code, Clipboard.Default.Text);
        Clipboard.Default.Text = "another app";
        MainThread.BeforeClipboardWrite = () => _links.Revoke(_a);
        Assert.False(await _links.CopyAsync(_a, default));
        Assert.Equal("another app", Clipboard.Default.Text);
    }

    [Fact]
    public async Task ChangingPeriodOrDeletingAnAccountRevokesItsGrant()
    {
        Assert.True(await _links.ReleaseAsync(_a, null, default));
        Assert.True(await _links.ReleaseAsync(_b, null, default));
        Assert.True(await _encryption.UnlockWithPasswordAsync(Password));
        var replacement = new TotpEntry
        {
            Id = _first.Id, Secret = _first.Secret, Period = 60, Digits = 8,
            Algorithm = TotpAlgorithm.Sha256, ModifiedAt = DateTimeOffset.UtcNow.AddDays(1)
        };
        await _totp.MergeEntriesAsync([replacement]);
        Assert.Null(_links.GetCode(_a));
        Assert.True(await _links.ReleaseAsync(_a, null, default));
        var expected = new Totp(_first.Secret!, 60, OtpHashMode.Sha256, 8);
        Assert.Equal(new TotpCode(expected.ComputeTotp(_time.Now.UtcDateTime), 1, 60), _links.GetCode(_a));
        await _totp.DeleteEntryAsync(_first.Id);
        Assert.Null(_links.GetCode(_a));
        Assert.NotNull(_links.GetCode(_b));
        Assert.Null((await _vault.GetEntriesAsync()).Single(p => p.Id == _a.Id).AuthenticatorEntryId);
    }

    [Fact]
    public async Task OverdueClipboardCleanupRetriesOnResumeAndLeavesForeignTextAlone()
    {
        Assert.True(await _links.ReleaseAsync(_a, null, default));
        _time.Now = _time.Now.AddMilliseconds(970);
        Clipboard.Default.Accessible = false;
        Assert.True(await _links.CopyAsync(_a, default));
        await Task.Delay(100);
        Assert.Equal("94287082", Clipboard.Default.Text);
        Clipboard.Default.Accessible = true;
        await SensitiveClipboard.ClearExpiredAsync();
        Assert.Null(Clipboard.Default.Text);

        Assert.True(await _links.CopyAsync(_a, default));
        Clipboard.Default.Text = "another app";
        await Task.Delay(100);
        await SensitiveClipboard.ClearExpiredAsync();
        Assert.Equal("another app", Clipboard.Default.Text);
    }
}
