using System.Security.Cryptography;
using System.Text;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Password_Phrase_Producer.Services.Synchronization;
using Password_Phrase_Producer.Services.Vault;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

[Collection("Vault storage")]
public sealed class AutofillAccessTests : IDisposable
{
    private const string AppPassword = "test application password";
    private const string VaultPassword = "test password vault";
    private const string AuthPassword = "test authenticator password";
    private readonly string _previous = FileSystem.AppDataDirectory;
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ppp-autofill-");
    private readonly MemorySyncFiles _sync = new();
    private readonly UnlockAttemptGate _gate = new(new SecureUnlockAttemptStore());
    private readonly AppLockService _app;
    private readonly TotpEncryptionService _encryption;
    private readonly TotpService _totp;
    private readonly PasswordVaultService _vault;
    private readonly AutofillAccessService _service;
    private readonly DeviceCipher _device = new();
    private readonly List<ProtectedAccess> _prompts = [];
    private readonly TotpEntry _code = new() { Secret = [1, 2, 3, 4], Issuer = "Issuer", AccountName = "me" };

    // Model hardware-backed encryption with a per-test key. All vault and gate
    // calls still exercise the actual password wrappers and on-disk files.
    private sealed class DeviceCipher : IAutofillCipher
    {
        private readonly byte[] _deviceKey = RandomNumberGenerator.GetBytes(32);
        internal int Prompts;
        internal BiometricAuthOutcome? Fail;
        internal Action? DuringPrompt;
        internal byte[]? LastPlaintext;
        public Task<byte[]> EncryptAsync(byte[] plaintext, CancellationToken token)
        {
            LastPlaintext = plaintext;
            return Task.FromResult(PasswordVaultService.EncryptWithKey(plaintext, _deviceKey));
        }
        public Task<byte[]> DecryptAsync(byte[] ciphertext, CancellationToken token)
        {
            Prompts++;
            DuringPrompt?.Invoke();
            if (Fail.HasValue) throw new BiometricAuthenticationException(Fail.Value, "test");
            LastPlaintext = PasswordVaultService.DecryptWithKey(ciphertext, _deviceKey);
            return Task.FromResult(LastPlaintext);
        }
    }

    public AutofillAccessTests()
    {
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _directory.FullName;
        var bio = new TransferBiometrics();
        _app = new AppLockService(bio, _gate);
        var files = new SecureFileService(_app);
        var merge = new VaultMergeService();
        var sync = new SynchronizationService(_app, merge, _sync);
        _encryption = new TotpEncryptionService(files, bio, _gate);
        _totp = new TotpService(_encryption, merge, sync);
        _vault = new PasswordVaultService(bio, files, merge, sync, _gate);
        _service = new AutofillAccessService(_app, _vault, _totp, _encryption, _gate);
    }

    private Task<string?> Password(ProtectedAccess area, int attempts)
    {
        _prompts.Add(area);
        return Task.FromResult<string?>(area switch
        {
            ProtectedAccess.App => AppPassword,
            ProtectedAccess.PasswordVault => VaultPassword,
            ProtectedAccess.Authenticator => AuthPassword,
            _ => throw new InvalidOperationException()
        });
    }

    private async Task SetupAsync(bool app = true, bool vault = true, bool auth = true)
    {
        await _app.SetupAsync(AppPassword, app);
        await _encryption.SetupPasswordAsync(AuthPassword);
        if (auth) await _encryption.SetBiometricUnlockAsync(true);
        await _totp.MergeEntriesAsync([_code, new TotpEntry { Secret = [8, 9] }]);
        await _vault.SetMasterPasswordAsync(VaultPassword, vault);
        await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry
        {
            Label = "account", Username = "login", Password = "current", PreviousPassword = "previous",
            PendingPassword = "next", Notes = "note", BackupCodes = ["private"], AuthenticatorEntryId = _code.Id
        });
        _vault.Lock();
        _encryption.Lock();
        _app.Lock();
        if (app || vault || auth)
        {
            await _service.ConfigureAsync(_device, Password, default);
            var stored = (await SecureStorage.Default.GetAsync("AndroidAutofill_V1"))!;
            var sealedKeys = Convert.FromBase64String(stored.Split('.')[1]);
            Assert.Equal(AutofillAccessService.EnrollmentLength, sealedKeys.Length);
            Assert.Equal(new[] { !app, !vault, !auth },
                sealedKeys.Chunk(60).Skip(1).Select(slot => slot.All(b => b == 0)).ToArray());
            Assert.Equal(32, _device.LastPlaintext!.Length);
            Assert.All(_device.LastPlaintext!, b => Assert.Equal(0, b));
        }
        _prompts.Clear();
    }

    public void Dispose()
    {
        _app.Lock();
        _vault.Lock();
        _encryption.Lock();
        SecureStorage.Default.Clear();
        Preferences.Clear();
        FileSystem.AppDataDirectory = _previous;
        _directory.Delete(true);
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, false, true)]
    [InlineData(false, true, false)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    [InlineData(true, true, true)]
    public async Task RespectsEveryBiometricPolicyWithoutPublishingKeys(bool app, bool vault, bool auth)
    {
        await SetupAsync(app, vault, auth);
        var previousAccesses = _sync.Accesses;
        Assert.Equal((app || vault, auth, true), await _service.OptionsAsync());
        Assert.Equal(auth, await _service.CanIncludeAuthenticatorAsync());
        using var access = await _service.OpenAsync(_device, true, Password, default);
        Assert.True(await _service.IsCurrentAsync(access.Generation, true));
        Assert.Equal(app || vault || auth ? 1 : 0, _device.Prompts);
        Assert.Equal(!app, _prompts.Contains(ProtectedAccess.App));
        Assert.Equal(!vault, _prompts.Contains(ProtectedAccess.PasswordVault));
        Assert.Equal(!auth, _prompts.Contains(ProtectedAccess.Authenticator));
        Assert.False(_app.IsUnlocked);
        Assert.False(_vault.IsUnlocked);
        Assert.False(_totp.IsUnlocked);
        Assert.Equal(previousAccesses, _sync.Accesses);
        var account = Assert.Single(access.Passwords);
        Assert.Equal("current", account.Password);
        Assert.Empty(account.PreviousPassword);
        Assert.Empty(account.PendingPassword);
        Assert.Empty(account.Notes);
        Assert.Empty(account.BackupCodes);
        var secret = Assert.Single(access.Authenticators).Secret;
        Assert.Equal(_code.Secret, secret);
        access.Dispose();
        Assert.Empty(account.Password);
        Assert.All(secret!, b => Assert.Equal(0, b));
        if (_device.LastPlaintext is not null) Assert.All(_device.LastPlaintext, b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task OptionsDistinguishMissingAuthenticatorFromPasswordOnlyAndRevokedEnrollment()
    {
        await _app.SetupAsync(AppPassword, true);
        await _vault.SetMasterPasswordAsync(VaultPassword, true);
        await _service.ConfigureAsync(_device, Password, default);
        Assert.Equal((true, false, false), await _service.OptionsAsync());
        await _encryption.SetupPasswordAsync(AuthPassword);
        Assert.Equal((false, false, true), await _service.OptionsAsync());
        await _service.ConfigureAsync(_device, Password, default);
        Assert.Equal((true, false, true), await _service.OptionsAsync());
        _service.Disable();
        Assert.Equal((false, false, true), await _service.OptionsAsync());
        Assert.Equal(0, _device.Prompts);
    }

    [Fact]
    public async Task InvalidOrDuplicateLinkedIdsDoNotBlockValidAccounts()
    {
        await SetupAsync();
        Assert.True(await _app.UnlockAsync(AppPassword));
        Assert.True(await _encryption.UnlockWithPasswordAsync(AuthPassword));
        Assert.True(await _vault.UnlockWithoutSyncAsync(VaultPassword));
        var duplicate = Guid.NewGuid();
        var deleted = Guid.NewGuid();
        var malformed = Guid.NewGuid();
        var unknownAlgorithm = Guid.NewGuid();
        var absentSecret = Guid.NewGuid();
        var unrelated = Guid.NewGuid();
        foreach (var id in new[] { duplicate, deleted, malformed, unknownAlgorithm, absentSecret })
            await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Label = id.ToString(), AuthenticatorEntryId = id });
        var bytes = Encoding.UTF8.GetBytes($$"""
            {"entries":[
                {"id":"{{duplicate}}","secret":"AQID"},
                {"id":"{{duplicate}}","isDeleted":true},
                {"id":"{{deleted}}","secret":"AQID","isDeleted":true},
                {"id":"{{malformed}}","secret":"%"},
                {"id":"{{unknownAlgorithm}}","secret":"AQID","algorithm":"unsupported"},
                {"id":"{{absentSecret}}"},
                {"id":"{{unrelated}}","secret":"AQID"},
                {"id":"{{_code.Id}}","secret":"AQIDBA=="}
            ]}
            """);
        var path = Path.Combine(_directory.FullName, "totp_data.json.enc");
        var ciphertext = _encryption.Encrypt(bytes);
        await File.WriteAllBytesAsync(path, ciphertext);
        _vault.Lock();
        _encryption.Lock();
        _app.Lock();
        using var access = await _service.OpenAsync(_device, true, Password, default);
        Assert.Equal(6, access.Passwords.Count);
        var account = Assert.Single(access.Authenticators);
        Assert.Equal(_code.Id, account.Id);
        Assert.Equal(_code.Secret, account.Secret);
        Assert.Equal(ciphertext, await File.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task PasswordOnlyRetriesJustTheWrongAreaAndDoesNotTouchAuthenticator()
    {
        await SetupAsync();
        var attempts = new List<int>();
        using var result = await _service.OpenAsync(_device, false, (area, remaining) =>
        {
            if (area == ProtectedAccess.PasswordVault)
            {
                attempts.Add(remaining);
                if (attempts.Count == 1) return Task.FromResult<string?>("incorrect password");
            }
            return Password(area, remaining);
        }, default, passwordOnly: true);
        Assert.Equal(new[] { 4, 3 }, attempts);
        Assert.Equal(0, _device.Prompts);
        Assert.False(result.AuthenticatorAuthorized);
        Assert.False(await _service.IsCurrentAsync(result.Generation, true));
        Assert.Empty(result.Authenticators);
        Assert.DoesNotContain(ProtectedAccess.Authenticator, _prompts);
        Assert.True(await _service.IsCurrentAsync(result.Generation, false));
    }

    [Fact]
    public async Task DisablingAuthenticatorRevokesActiveGrantAndEnrollmentImmediately()
    {
        await SetupAsync();
        using var result = await _service.OpenAsync(_device, true, Password, default);
        Assert.True(await _service.IsCurrentAsync(result.Generation, true));
        await _encryption.SetBiometricUnlockAsync(false);
        Assert.False(await _service.IsCurrentAsync(result.Generation, true));
        Assert.False(await _service.IsConfiguredAsync());
        Assert.False(await _service.CanIncludeAuthenticatorAsync());
    }

    [Fact]
    public async Task ChangingAppPasswordOrSavingAnEntryInvalidatesExistingGrants()
    {
        await SetupAsync();
        using var first = await _service.OpenAsync(_device, true, Password, default);
        Assert.True(await _app.UnlockAsync(AppPassword));
        Assert.True(await _vault.UnlockWithoutSyncAsync(VaultPassword));
        await _vault.AddOrUpdateEntryAsync(new PasswordVaultEntry { Label = "new", Password = "new" });
        Assert.False(await _service.IsCurrentAsync(first.Generation, true));
        using var second = await _service.OpenAsync(_device, true, Password, default);
        Assert.True(await _service.IsCurrentAsync(second.Generation, true));
        await _app.ChangePasswordAsync(AppPassword, "a different application password");
        Assert.False(await _service.IsCurrentAsync(second.Generation, true));
        Assert.False(await _service.IsConfiguredAsync());
    }

    [Fact]
    public async Task RevocationDuringPromptDiscardsResultAndReturnsReservedAttempts()
    {
        await SetupAsync();
        _device.DuringPrompt = _service.Disable;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _service.OpenAsync(_device, true, Password, default));
        Assert.All(_device.LastPlaintext!, b => Assert.Equal(0, b));
        foreach (var area in new[] { ProtectedAccess.App, ProtectedAccess.PasswordVault, ProtectedAccess.Authenticator })
            Assert.Equal(4, (await _gate.GetStatusAsync(area)).PasswordAttemptsRemaining);
        Assert.False(_vault.IsUnlocked);
        Assert.Empty(_prompts);
    }

    [Fact]
    public async Task ReplacedEnrollmentOrBiometricWrapperCannotAuthorizeOldSessions()
    {
        await SetupAsync();
        using var first = await _service.OpenAsync(_device, true, Password, default);
        const string enrollment = "AndroidAutofill_V1";
        var stored = (await SecureStorage.Default.GetAsync(enrollment))!;
        await SecureStorage.Default.SetAsync(enrollment, stored[..(stored.IndexOf('.') + 1)] + "AQID");
        Assert.False(await _service.IsCurrentAsync(first.Generation, true));

        // Simulate stale system storage without running a change event, e.g.
        // when an update restarted the process between credential writes.
        await SecureStorage.Default.SetAsync(enrollment, stored);
        SecureStorage.Default.Remove(TotpEncryptionService.BiometricKeyStorageKey);
        Assert.False(await _service.IsConfiguredAsync());
        Assert.False(await _service.IsCurrentAsync(first.Generation, true));
        using var second = await _service.OpenAsync(_device, true, Password, default);
        Assert.Equal(1, _device.Prompts);
        Assert.Equal(3, _prompts.Count);
        Assert.True(await _service.IsCurrentAsync(second.Generation, true));
    }

    [Fact]
    public async Task LoginWithoutOtpLeavesAuthenticatorSlotSealedAndTamperingCannotUnlockIt()
    {
        await SetupAsync();
        const string enrollment = "AndroidAutofill_V1";
        var stored = (await SecureStorage.Default.GetAsync(enrollment))!.Split('.');
        var sealedKeys = Convert.FromBase64String(stored[1]);
        sealedKeys[^1] ^= 1; // corrupt only the authenticator's authentication tag
        await SecureStorage.Default.SetAsync(enrollment, stored[0] + "." + Convert.ToBase64String(sealedKeys));

        using var access = await _service.OpenAsync(_device, false, Password, default);
        Assert.Single(access.Passwords);
        Assert.Empty(access.Authenticators);
        Assert.Empty(_prompts);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _service.OpenAsync(_device, true, (_, _) => Task.FromResult<string?>(null), default));
        Assert.False(await _service.IsCurrentAsync(access.Generation, false));
        Assert.All(_device.LastPlaintext!, b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task LockedAuthenticatorCannotBeAddedToAnOtherwiseAllowedPasswordLogin()
    {
        await SetupAsync();
        for (var i = 0; i < 4; i++)
            await _gate.RunPasswordAsync(ProtectedAccess.Authenticator, () => Task.FromResult(false));
        Assert.Equal((true, false, false), await _service.OptionsAsync());
        Assert.False(await _service.CanIncludeAuthenticatorAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => _service.OpenAsync(_device, true, Password, default));
        Assert.Equal(0, _device.Prompts);
        using var access = await _service.OpenAsync(_device, false, Password, default);
        Assert.Single(access.Passwords);
        Assert.Empty(access.Authenticators);
        Assert.False(await _service.IsCurrentAsync(access.Generation, true));
        Assert.True((await _gate.GetStatusAsync(ProtectedAccess.Authenticator)).IsLocked);
    }

    [Fact]
    public async Task CancellationIsFreeButRejectionsCountForEveryParticipatingGate()
    {
        await SetupAsync();
        _device.Fail = BiometricAuthOutcome.Cancelled;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _service.OpenAsync(_device, true, Password, default));
        Assert.Empty(_prompts);
        Assert.Equal(4, (await _gate.GetStatusAsync(ProtectedAccess.App)).PasswordAttemptsRemaining);
        _device.Fail = BiometricAuthOutcome.Rejected;
        for (var i = 0; i < 2; i++)
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                _service.OpenAsync(_device, true, (_, _) => Task.FromResult<string?>(null), default));
        foreach (var area in new[] { ProtectedAccess.App, ProtectedAccess.PasswordVault, ProtectedAccess.Authenticator })
        {
            var status = await _gate.GetStatusAsync(area);
            Assert.False(status.CanUseBiometrics);
            Assert.Equal(2, status.PasswordAttemptsRemaining);
        }
        Assert.False(await _service.CanIncludeAuthenticatorAsync());
        Assert.Equal((false, false, true), await _service.OptionsAsync());
        using var result = await _service.OpenAsync(_device, true, Password, default);
        Assert.Equal(3, _device.Prompts);
        Assert.Equal(3, _prompts.Count);
    }
}
