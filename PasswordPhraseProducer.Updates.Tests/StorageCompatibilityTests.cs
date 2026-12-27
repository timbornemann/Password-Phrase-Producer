using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

// Stand-in for the OS secure store. The production encryption services themselves are linked unmodified.
internal static class SecureStorage
{
    public static TestSecureStore Default { get; } = new();
    internal sealed class TestSecureStore
    {
        private readonly ConcurrentDictionary<string, string> _values = new();
        public Task<string?> GetAsync(string key) => Task.FromResult(_values.GetValueOrDefault(key));
        public Task SetAsync(string key, string value) { _values[key] = value; return Task.CompletedTask; }
        public void Remove(string key) => _values.TryRemove(key, out _);
        public void Clear() => _values.Clear();
    }
}

[Collection("Vault storage")]
public sealed class StorageCompatibilityTests
{
    [Fact]
    public async Task SecureFilesNeverFallBackToPlaintextWithoutAppLock()
    {
        SecureStorage.Default.Clear();
        var path = Path.Combine(Path.GetTempPath(), "ppp-no-plaintext-" + Guid.NewGuid().ToString("N"));
        try
        {
            var files = new SecureFileService(new AppLockService(new DisabledBiometrics()));
            await Assert.ThrowsAsync<InvalidOperationException>(() => files.WriteAllBytesAsync(path, new byte[] { 1, 2, 3 }));
            Assert.False(File.Exists(path));
            await File.WriteAllBytesAsync(path, new byte[] { 1, 2, 3 });
            await Assert.ThrowsAsync<InvalidOperationException>(() => files.ReadAllBytesAsync(path));
        }
        finally { File.Delete(path); SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task PasswordVerificationDoesNotUnlockTheApp()
    {
        SecureStorage.Default.Clear();
        try
        {
            var appLock = new AppLockService(new DisabledBiometrics());
            await appLock.SetupAsync("sufficiently long app password", false);
            appLock.Lock();

            Assert.False(await appLock.VerifyPasswordAsync("wrong password"));
            Assert.False(appLock.IsUnlocked);
            Assert.True(await appLock.VerifyPasswordAsync("sufficiently long app password"));
            Assert.False(appLock.IsUnlocked);
        }
        finally { SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task OptionalBiometricFailureDoesNotInvalidateAppPasswordSetup()
    {
        SecureStorage.Default.Clear();
        try
        {
            var appLock = new AppLockService(new DisabledBiometrics());
            await appLock.SetupAsync("sufficiently long app password", true);
            Assert.True(await appLock.IsConfiguredAsync());
            Assert.False(await appLock.IsBiometricConfiguredAsync());
            appLock.Lock();
            Assert.True(await appLock.UnlockAsync("sufficiently long app password"));
        }
        finally { SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task ExistingAppPasswordAndEncryptedFilesSurviveReplacementOfServiceInstances()
    {
        SecureStorage.Default.Clear();
        var directory = Path.Combine(Path.GetTempPath(), "ppp-storage-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var biometrics = new DisabledBiometrics();
            var appLock = new AppLockService(biometrics);
            await appLock.SetupAsync("persisted-master-password", false);
            var metadataJson = await SecureStorage.Default.GetAsync("AppLockMetadata_V1");
            using (var metadataDocument = System.Text.Json.JsonDocument.Parse(metadataJson!))
                Assert.Equal(600_000, metadataDocument.RootElement.GetProperty("Iterations").GetInt32());
            var files = new SecureFileService(appLock);
            var fixtures = StartupDataGuard.DataFiles.ToDictionary(n => n, _ => RandomNumberGenerator.GetBytes(150));
            foreach (var fixture in fixtures) await files.WriteAllBytesAsync(Path.Combine(directory, fixture.Key), fixture.Value);
            var ciphertext = fixtures.Keys.ToDictionary(n => n, n => File.ReadAllBytes(Path.Combine(directory, n)));
            await SecureStorage.Default.SetAsync("TotpPasswordSalt", "existing-totp-salt");
            await SecureStorage.Default.SetAsync("TotpPasswordVerifier", "existing-totp-verifier");
            for (var version = 0; version < 3; version++)
            {
                appLock.Lock();
                appLock = new AppLockService(biometrics);
                await StartupDataGuard.VerifyAsync(directory, SecureStorage.Default.GetAsync);
                Assert.False(await appLock.UnlockAsync("wrong-password"));
                Assert.True(await appLock.UnlockAsync("persisted-master-password"));
                files = new SecureFileService(appLock);
                foreach (var fixture in fixtures)
                {
                    Assert.Equal(fixture.Value, await files.ReadAllBytesAsync(Path.Combine(directory, fixture.Key)));
                    Assert.Equal(ciphertext[fixture.Key], File.ReadAllBytes(Path.Combine(directory, fixture.Key)));
                }
            }
            await Assert.ThrowsAsync<InvalidOperationException>(() => appLock.SetupAsync("replacement", false));
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => appLock.ChangePasswordAsync("wrong-password", "new-master-password"));
            await appLock.ChangePasswordAsync("persisted-master-password", "new-master-password");
            appLock.Lock();
            Assert.False(await appLock.UnlockAsync("persisted-master-password"));
            Assert.True(await appLock.UnlockAsync("new-master-password"));
            foreach (var fixture in fixtures)
                Assert.Equal(fixture.Value, await files.ReadAllBytesAsync(Path.Combine(directory, fixture.Key)));
            File.Delete(Path.Combine(directory, "totp.key"));
            await Assert.ThrowsAsync<InvalidDataException>(() => StartupDataGuard.VerifyAsync(directory, SecureStorage.Default.GetAsync));
            Assert.Equal(ciphertext["totp_data.json.enc"], File.ReadAllBytes(Path.Combine(directory, "totp_data.json.enc")));
        }
        finally { Directory.Delete(directory, true); SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task CorruptAppPasswordMetadataDoesNotSpendAttemptsOrOverwriteData()
    {
        SecureStorage.Default.Clear();
        try
        {
            const string password = "a sufficiently long app password";
            const string storageKey = AppLockService.AppLockStorageKey;
            var biometrics = new CorruptibleBiometrics();
            var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
            var app = new AppLockService(biometrics, gate);
            await app.SetupAsync(password, true);
            var encrypted = app.EncryptWithMasterKey([1, 2, 3]);
            app.Lock();
            Assert.False(await app.UnlockAsync("wrong password"));
            var before = await gate.GetStatusAsync(ProtectedAccess.App);
            Assert.Equal(3, before.PasswordAttemptsRemaining);
            var original = (await SecureStorage.Default.GetAsync(storageKey))!;
            string With(string field, JsonNode? value)
            {
                var metadata = JsonNode.Parse(original)!;
                metadata[field] = value;
                return metadata.ToJsonString();
            }

            var damagedWrapper = Convert.FromBase64String(JsonNode.Parse(original)!["EncryptedMasterKey"]!.GetValue<string>());
            damagedWrapper[12] ^= 1; // Change only the authentication tag, leaving the password verifier intact.
            foreach (var damaged in new[]
            {
                "{", "null", "{}",
                With("Salt", null), With("Salt", Convert.ToBase64String(new byte[15])),
                With("Verifier", "not-base64"), With("Verifier", Convert.ToBase64String(new byte[31])),
                With("Iterations", 9_999), With("Iterations", 1_000_001),
                With("EncryptedMasterKey", Convert.ToBase64String(new byte[59])),
                With("EncryptedMasterKey", Convert.ToBase64String(damagedWrapper))
            })
            {
                await SecureStorage.Default.SetAsync(storageKey, damaged);
                app = new AppLockService(biometrics, gate);
                await Assert.ThrowsAsync<InvalidDataException>(() => app.UnlockAsync(password));
                await Assert.ThrowsAsync<InvalidDataException>(() => app.VerifyPasswordAsync(password));
                Assert.Throws<InvalidDataException>(() => AppLockService.UnwrapForAutofill(damaged, password));
                Assert.False(app.IsUnlocked);
                Assert.Equal(before, await gate.GetStatusAsync(ProtectedAccess.App));
                Assert.Equal(damaged, await SecureStorage.Default.GetAsync(storageKey));
            }

            // An independently verified biometric wrapper still works.
            Assert.Null(await app.UnlockWithBiometricsDetailedAsync());
            Assert.Equal(new byte[] { 1, 2, 3 }, app.DecryptWithMasterKey(encrypted));
            app.Lock();
        }
        finally { SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task BrokenBiometricWrapperRequiresEnrollmentAndLeavesPasswordUsable()
    {
        SecureStorage.Default.Clear();
        try
        {
            const string password = "a sufficiently long app password";
            const string storageKey = AppLockService.AppLockStorageKey;
            var biometrics = new CorruptibleBiometrics();
            var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
            var app = new AppLockService(biometrics, gate);
            await app.SetupAsync(password, true);
            var encrypted = app.EncryptWithMasterKey([1, 2, 3]);
            app.Lock();
            var before = await gate.GetStatusAsync(ProtectedAccess.App);
            var original = (await SecureStorage.Default.GetAsync(storageKey))!;
            foreach (var field in new[] { "BiometricEncryptedMasterKey", "MasterKeyVerifier" })
            {
                var metadata = JsonNode.Parse(original)!;
                metadata[field] = "not-base64";
                await SecureStorage.Default.SetAsync(storageKey, metadata.ToJsonString());
                app = new AppLockService(biometrics, gate);
                Assert.Equal(BiometricAuthOutcome.RequiresEnrollment, await app.UnlockWithBiometricsDetailedAsync());
                Assert.Equal(0, biometrics.Prompts);
                Assert.False(app.IsUnlocked);
                Assert.Equal(before, await gate.GetStatusAsync(ProtectedAccess.App));
                Assert.True(await app.UnlockAsync(password));
                Assert.Equal(new byte[] { 1, 2, 3 }, app.DecryptWithMasterKey(encrypted));
                app.Lock();
            }
        }
        finally { SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task BiometricUnlockReportsEachOutcomeAndChargesOnlyRejectedScans()
    {
        SecureStorage.Default.Clear();
        try
        {
            var biometrics = new CorruptibleBiometrics();
            var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
            var app = new AppLockService(biometrics, gate);
            await app.SetupAsync("a sufficiently long app password", true);
            app.Lock();
            var before = await gate.GetStatusAsync(ProtectedAccess.App);
            foreach (var outcome in Enum.GetValues<BiometricAuthOutcome>().Where(o => o != BiometricAuthOutcome.Rejected))
            {
                biometrics.Failure = new BiometricAuthenticationException(outcome, "test");
                Assert.Equal(outcome, await app.UnlockWithBiometricsDetailedAsync());
                Assert.False(app.IsUnlocked);
                Assert.Equal(before, await gate.GetStatusAsync(ProtectedAccess.App));
            }
            biometrics.Failure = new OperationCanceledException();
            Assert.Equal(BiometricAuthOutcome.Cancelled, await app.UnlockWithBiometricsDetailedAsync());
            biometrics.Failure = new InvalidOperationException();
            Assert.Equal(BiometricAuthOutcome.Unavailable, await app.UnlockWithBiometricsDetailedAsync());
            Assert.Equal(before, await gate.GetStatusAsync(ProtectedAccess.App));

            biometrics.Failure = new BiometricAuthenticationException(BiometricAuthOutcome.Rejected, "test");
            Assert.Equal(BiometricAuthOutcome.Rejected, await app.UnlockWithBiometricsDetailedAsync());
            Assert.False(await app.UnlockWithBiometricsAsync());
            var prompts = biometrics.Prompts;
            Assert.Equal(BiometricAuthOutcome.LockedOut, await app.UnlockWithBiometricsDetailedAsync());
            Assert.Equal(prompts, biometrics.Prompts);
            var after = await gate.GetStatusAsync(ProtectedAccess.App);
            Assert.Equal(2, after.PasswordAttemptsRemaining);
            Assert.Equal(2, after.BiometricFailures);
            Assert.False(app.IsUnlocked);
        }
        finally { SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task BiometricUnlockRejectsCorruptKeyAndMigratesLegacyMetadata()
    {
        SecureStorage.Default.Clear();
        try
        {
            var biometrics = new CorruptibleBiometrics();
            var appLock = new AppLockService(biometrics);
            await appLock.SetupAsync("a sufficiently long app password", true);
            appLock.Lock();

            biometrics.Corrupt = true;
            Assert.Equal(BiometricAuthOutcome.RequiresEnrollment, await appLock.UnlockWithBiometricsDetailedAsync());
            Assert.False(appLock.IsUnlocked);

            biometrics.Corrupt = false;
            Assert.True(await appLock.UnlockWithBiometricsAsync());
            appLock.Lock();

            var stored = await SecureStorage.Default.GetAsync("AppLockMetadata_V1");
            var metadata = System.Text.Json.Nodes.JsonNode.Parse(stored!)!;
            metadata.AsObject().Remove("MasterKeyVerifier");
            await SecureStorage.Default.SetAsync("AppLockMetadata_V1", metadata.ToJsonString());
            appLock = new AppLockService(biometrics);
            Assert.False(await appLock.UnlockWithBiometricsAsync());
            Assert.True(await appLock.UnlockAsync("a sufficiently long app password"));
            appLock.Lock();
            Assert.True(await appLock.UnlockWithBiometricsAsync());

            stored = await SecureStorage.Default.GetAsync("AppLockMetadata_V1");
            metadata = System.Text.Json.Nodes.JsonNode.Parse(stored!)!;
            metadata["MasterKeyVerifier"] = Convert.ToBase64String(new byte[32]);
            await SecureStorage.Default.SetAsync("AppLockMetadata_V1", metadata.ToJsonString());
            appLock = new AppLockService(biometrics);
            Assert.False(await appLock.UnlockWithBiometricsAsync());
            Assert.True(await appLock.UnlockAsync("a sufficiently long app password"));
            appLock.Lock();
            Assert.True(await appLock.UnlockWithBiometricsAsync());
        }
        finally { SecureStorage.Default.Clear(); }
    }

    [Fact]
    public async Task AuthenticatorLockCancelsQueuedUnlocksWithoutChangingAttemptCounters()
    {
        SecureStorage.Default.Clear();
        var previousDirectory = FileSystem.AppDataDirectory;
        var directory = Directory.CreateTempSubdirectory("ppp-totp-lock-");
        try
        {
            FileSystem.AppDataDirectory = directory.FullName;
            const string password = "a sufficiently long authenticator password";
            var biometrics = new CorruptibleBiometrics();
            var appLock = new AppLockService(biometrics);
            await appLock.SetupAsync("a sufficiently long app password", false);
            var gate = new UnlockAttemptGate(new SecureUnlockAttemptStore());
            var service = new TotpEncryptionService(new SecureFileService(appLock), biometrics, gate);
            await service.SetupPasswordAsync(password);
            await service.SetBiometricUnlockAsync(true);
            service.Lock();
            Assert.False(await service.UnlockWithPasswordAsync("wrong password"));
            var before = await gate.GetStatusAsync(ProtectedAccess.Authenticator);
            Assert.Equal(3, before.PasswordAttemptsRemaining);

            // Hold the real gate until the page has closed with both unlock methods queued.
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var blocker = gate.RunBiometricAsync(ProtectedAccess.Authenticator, () => release.Task);
            var queuedPassword = service.UnlockWithPasswordAsync(password);
            var queuedBiometrics = service.UnlockWithBiometricsAsync();
            service.Lock();
            release.SetResult(false);

            Assert.False(await blocker);
            Assert.False(await queuedPassword);
            Assert.False(await queuedBiometrics);
            Assert.False(service.IsUnlocked);
            Assert.Equal(before, await gate.GetStatusAsync(ProtectedAccess.Authenticator));

            Assert.True(await service.UnlockWithBiometricsAsync());
            service.Lock();
            Assert.True(await service.UnlockWithPasswordAsync(password));
        }
        finally
        {
            FileSystem.AppDataDirectory = previousDirectory;
            SecureStorage.Default.Clear();
            directory.Delete(true);
        }
    }

    [Fact]
    public async Task LockInvalidatesBiometricUnlockAlreadyInProgress()
    {
        SecureStorage.Default.Clear();
        try
        {
            var biometrics = new DelayedBiometrics();
            var appLock = new AppLockService(biometrics);
            await appLock.SetupAsync("a sufficiently long app password", true);
            appLock.Lock();

            var pendingUnlock = appLock.UnlockWithBiometricsAsync();
            await biometrics.DecryptStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            appLock.Lock();
            biometrics.ReleaseDecrypt.SetResult();

            Assert.False(await pendingUnlock);
            Assert.False(appLock.IsUnlocked);
        }
        finally { SecureStorage.Default.Clear(); }
    }

    private sealed class DisabledBiometrics : IBiometricAuthenticationService
    {
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> AuthenticateAsync(string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<byte[]> EncryptAsync(byte[] data, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<byte[]> DecryptAsync(byte[] data, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CorruptibleBiometrics : IBiometricAuthenticationService
    {
        public bool Corrupt { get; set; }
        public Exception? Failure { get; set; }
        public int Prompts { get; private set; }
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<bool> AuthenticateAsync(string reason, CancellationToken ct = default) => Task.FromResult(true);
        public Task<byte[]> EncryptAsync(byte[] data, CancellationToken ct = default) => Task.FromResult(data.ToArray());
        public Task<byte[]> DecryptAsync(byte[] data, CancellationToken ct = default)
        {
            Prompts++;
            if (Failure is not null) throw Failure;
            var output = data.ToArray();
            if (Corrupt) output[0] ^= 1;
            return Task.FromResult(output);
        }
    }

    private sealed class DelayedBiometrics : IBiometricAuthenticationService
    {
        public TaskCompletionSource DecryptStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseDecrypt { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<bool> AuthenticateAsync(string reason, CancellationToken ct = default) => Task.FromResult(true);
        public Task<byte[]> EncryptAsync(byte[] data, CancellationToken ct = default) => Task.FromResult(data.ToArray());
        public async Task<byte[]> DecryptAsync(byte[] data, CancellationToken ct = default)
        {
            DecryptStarted.SetResult();
            await ReleaseDecrypt.Task;
            return data.ToArray();
        }
    }
}
