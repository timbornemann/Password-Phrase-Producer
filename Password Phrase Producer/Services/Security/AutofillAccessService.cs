using System.Security.Cryptography;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Vault;
using PasswordPhraseProducer.Updates;

namespace Password_Phrase_Producer.Services.Security;

// This object belongs to a single Android request. The caller must copy only the
// chosen account's OTP secret if it is needed for a subsequent, verified step.
public sealed class AutofillAccess : IDisposable
{
    private readonly List<PasswordVaultEntry> _passwords;
    private readonly List<TotpEntry> _authenticators;

    internal AutofillAccess(long generation, List<PasswordVaultEntry> passwords, List<TotpEntry> authenticators,
        bool authenticatorAuthorized)
    {
        Generation = generation;
        _passwords = passwords;
        _authenticators = authenticators;
        AuthenticatorAuthorized = authenticatorAuthorized;
    }

    public long Generation { get; }
    public bool AuthenticatorAuthorized { get; }
    public IReadOnlyList<PasswordVaultEntry> Passwords => _passwords;
    public IReadOnlyList<TotpEntry> Authenticators => _authenticators;

    public void Dispose()
    {
        foreach (var item in _authenticators)
        {
            if (item.Secret is not null) CryptographicOperations.ZeroMemory(item.Secret);
            item.Secret = null;
        }
        foreach (var entry in _passwords)
            entry.Password = entry.Username = entry.Label = string.Empty;
        _authenticators.Clear();
        _passwords.Clear();
    }
}

internal interface IAutofillCipher
{
    Task<byte[]> EncryptAsync(byte[] plaintext, CancellationToken token);
    Task<byte[]> DecryptAsync(byte[] ciphertext, CancellationToken token);
}

/// <summary>
/// Read-only access for one fill request. Never publishes keys through the app
/// singletons, opens a vault session, writes a snapshot or starts synchronization.
/// </summary>
public sealed partial class AutofillAccessService
{
    private const string Enrollment = "AndroidAutofill_V1";
    private static readonly ProtectedAccess[] Areas =
        [ProtectedAccess.App, ProtectedAccess.PasswordVault, ProtectedAccess.Authenticator];
    private readonly PasswordVaultService _vault;
    private readonly TotpService _totp;
    private readonly TotpEncryptionService _encryption;
    private readonly IUnlockAttemptGate _gate;
    private readonly SemaphoreSlim _operation = new(1, 1);
    private long _generation;
    private volatile bool _disabled;
    private volatile Authorization? _authorization;
    private long Generation => Interlocked.Read(ref _generation);
    public event Action? Invalidated;

    public AutofillAccessService(IAppLockService app, PasswordVaultService vault, TotpService totp,
        TotpEncryptionService encryption, IUnlockAttemptGate gate)
    {
        _vault = vault;
        _totp = totp;
        _encryption = encryption;
        _gate = gate;
        app.Locked += Invalidate;
        vault.Locked += (_, _) => Invalidate();
        encryption.Locked += (_, _) => Invalidate();
        vault.SnapshotSaved += _ => Invalidate();
        totp.SnapshotSaved += _ => Invalidate();
        if (app is AppLockService appLock) appLock.CredentialsChanging += Disable;
        vault.CredentialsChanging += Disable;
        encryption.CredentialsChanging += Disable;
        gate.LockedOut += area => { if (area != ProtectedAccess.DataVault) Invalidate(); };
    }

    private void Invalidate()
    {
        Interlocked.Increment(ref _generation);
        _authorization = null;
        Invalidated?.Invoke();
    }

    public void Disable()
    {
        _disabled = true;
        Invalidate();
        // These are independent revocation mechanisms. Enrollment also binds to
        // the actual credential records, including after a restart or restore.
        try { SecureStorage.Default.Remove(Enrollment); } catch { }
#if ANDROID
        AndroidAutofillCipher.RemoveKey();
#endif
    }

    private void Check(long generation, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (generation != Generation) throw new OperationCanceledException("Die Freigabe wurde widerrufen.");
    }

    private sealed record Authorization(long Generation, string Binding, bool IncludesAuthenticator,
        ProtectedAccess[] BiometricAreas, byte[]? EnrollmentHash);

    // Hash the *wrappers*, not just the key bytes. Password changes may retain
    // the same master key, and a previously provisioned device must not work then.
    private sealed record Policy(string AppMetadata, string Binding, ProtectedAccess[] Enabled)
    {
        internal static async Task<Policy> ReadAsync()
        {
            var storage = SecureStorage.Default;
            var app = await storage.GetAsync(AppLockService.AppLockStorageKey).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Bitte richte zuerst die App-Sperre ein.");
            var password = await storage.GetAsync(PasswordVaultService.BiometricKeyStorageKey).ConfigureAwait(false);
            var auth = await storage.GetAsync(TotpEncryptionService.BiometricKeyStorageKey).ConfigureAwait(false);
            var path = Path.Combine(FileSystem.AppDataDirectory, TotpEncryptionService.KeyFileName);
            byte[]? fileHash = null;
            if (File.Exists(path))
            {
                await using var stream = File.OpenRead(path);
                fileHash = await SHA256.HashDataAsync(stream).ConfigureAwait(false);
            }
            var enabled = new List<ProtectedAccess>();
            if (AppLockService.HasBiometricWrapper(app)) enabled.Add(ProtectedAccess.App);
            if (!string.IsNullOrEmpty(password)) enabled.Add(ProtectedAccess.PasswordVault);
            if (fileHash is not null && TotpBiometricKeyRecord.TryParse(auth, out _))
                enabled.Add(ProtectedAccess.Authenticator);
            string?[] wrappers =
            [
                app, password, auth, fileHash is null ? null : Convert.ToBase64String(fileHash),
                await storage.GetAsync(PasswordVaultService.PasswordSaltStorageKey).ConfigureAwait(false),
                await storage.GetAsync(PasswordVaultService.PasswordVerifierStorageKey).ConfigureAwait(false),
                await storage.GetAsync(PasswordVaultService.PasswordIterationsStorageKey).ConfigureAwait(false)
            ];
            var bytes = JsonSerializer.SerializeToUtf8Bytes(wrappers);
            try { return new Policy(app, Convert.ToBase64String(SHA256.HashData(bytes)), enabled.ToArray()); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
    }

    private async Task<byte[]?> GetEnrollmentAsync(Policy policy, bool probeKey = false)
    {
        if (_disabled) return null;
        var encoded = await SecureStorage.Default.GetAsync(Enrollment).ConfigureAwait(false);
        if (encoded is null || encoded.Length > 1024 || !encoded.StartsWith(policy.Binding + ".", StringComparison.Ordinal))
            return null;
        byte[] ciphertext;
        try { ciphertext = Convert.FromBase64String(encoded[(policy.Binding.Length + 1)..]); }
        catch (FormatException) { return null; }
        if (ciphertext.Length != EnrollmentLength) return null;
#if ANDROID
        if (!AndroidAutofillCipher.IsUsable(ciphertext, probeKey)) return null;
#endif
        return ciphertext;
    }

    public async Task<bool> IsConfiguredAsync()
    {
        try
        {
            var policy = await Policy.ReadAsync().ConfigureAwait(false);
            return policy.Enabled.Length > 0 &&
                await GetEnrollmentAsync(policy, probeKey: true).ConfigureAwait(false) is { Length: > 0 };
        }
        catch { return false; }
    }

    public async Task<bool> CanIncludeAuthenticatorAsync() =>
        (await OptionsAsync().ConfigureAwait(false)).AuthenticatorBiometrics;

    // The UI can offer an authenticator password independently of biometric
    // enrollment. OpenAsync rechecks all constraints after the user chooses.
    public async Task<(bool LoginBiometrics, bool AuthenticatorBiometrics, bool AuthenticatorAvailable)> OptionsAsync()
    {
        var available = false;
        try
        {
            var generation = Generation;
            var auth = await _gate.GetStatusAsync(ProtectedAccess.Authenticator).ConfigureAwait(false);
            available = !auth.IsLocked && await _encryption.HasPasswordAsync().ConfigureAwait(false);
            var app = await _gate.GetStatusAsync(ProtectedAccess.App).ConfigureAwait(false);
            var vault = await _gate.GetStatusAsync(ProtectedAccess.PasswordVault).ConfigureAwait(false);
            if (app.IsLocked || vault.IsLocked) return (false, false, available);
            var policy = await Policy.ReadAsync().ConfigureAwait(false);
            if (await GetEnrollmentAsync(policy, probeKey: true).ConfigureAwait(false) is null)
                return (false, false, available);
#if ANDROID
            if (!await new BiometricAuthenticationService().IsAvailableAsync().ConfigureAwait(false))
                return (false, false, available);
#endif
            if (generation != Generation) return default;
            var login = (app.CanUseBiometrics && policy.Enabled.Contains(ProtectedAccess.App)) ||
                        (vault.CanUseBiometrics && policy.Enabled.Contains(ProtectedAccess.PasswordVault));
            var otp = available && auth.CanUseBiometrics && policy.Enabled.Contains(ProtectedAccess.Authenticator);
            return (login, otp, available);
        }
        catch { return (false, false, available); }
    }

    public async Task<bool> IsCurrentAsync(long generation, bool includeAuthenticator)
    {
        var grant = _authorization;
        if (grant is null || grant.Generation != generation || generation != Generation ||
            includeAuthenticator && !grant.IncludesAuthenticator) return false;
        try
        {
            var policy = await Policy.ReadAsync().ConfigureAwait(false);
            if (policy.Binding != grant.Binding) return false;
            if (grant.EnrollmentHash is not null)
            {
                var sealedKeys = await GetEnrollmentAsync(policy, probeKey: true).ConfigureAwait(false);
                if (sealedKeys is null || !CryptographicOperations.FixedTimeEquals(
                        SHA256.HashData(sealedKeys), grant.EnrollmentHash)) return false;
            }
            foreach (var area in Areas)
            {
                if (!includeAuthenticator && area == ProtectedAccess.Authenticator) continue;
                var status = await _gate.GetStatusAsync(area).ConfigureAwait(false);
                if (status.IsLocked || grant.BiometricAreas.Contains(area) && !status.CanUseBiometrics)
                    return false;
            }
            return generation == Generation && ReferenceEquals(grant, _authorization);
        }
        catch { return false; }
    }

    private sealed class Keys : Dictionary<ProtectedAccess, byte[]>, IDisposable
    {
        public void Dispose()
        {
            foreach (var key in Values) CryptographicOperations.ZeroMemory(key);
            Clear();
        }

        // One biometric operation recovers a random wrapping key, not the
        // vault keys themselves. Opening only the requested slots keeps a
        // locked or unrequested authenticator key encrypted throughout.
        private const int KeyLength = 32;
        private const int NonceLength = 12;
        private const int TagLength = 16;
        internal const int SlotLength = NonceLength + KeyLength + TagLength;

        internal byte[] Wrap(Policy policy, byte[] wrappingKey)
        {
            using var aes = new AesGcm(wrappingKey, TagLength);
            var slots = new byte[Areas.Length * SlotLength];
            foreach (var area in policy.Enabled)
            {
                var slot = slots.AsSpan(SlotLength * Array.IndexOf(Areas, area), SlotLength);
                var nonce = slot[..NonceLength];
                RandomNumberGenerator.Fill(nonce);
                aes.Encrypt(nonce, this[area], slot.Slice(NonceLength, KeyLength), slot[^TagLength..],
                    AssociatedData(policy, area));
            }
            return slots;
        }

        internal bool Unwrap(byte[] wrappingKey, byte[] payload, Policy policy, ProtectedAccess[] requested)
        {
            if (wrappingKey.Length != KeyLength || payload.Length != EnrollmentLength) return false;
            using var aes = new AesGcm(wrappingKey, TagLength);
            foreach (var area in requested)
            {
                var slot = payload.AsSpan(SlotLength * (1 + Array.IndexOf(Areas, area)), SlotLength);
                var key = this[area] = new byte[KeyLength];
                aes.Decrypt(slot[..NonceLength], slot.Slice(NonceLength, KeyLength), slot[^TagLength..], key,
                    AssociatedData(policy, area));
            }
            return true;
        }

        // Bind each encrypted slot both to this credential revision and to
        // its purpose. A moved or replayed slot cannot authorize another area.
        private static byte[] AssociatedData(Policy policy, ProtectedAccess area) =>
            [.. Convert.FromBase64String(policy.Binding), (byte)area];
    }

    // The device seals one 32-byte random key with AES-GCM (12-byte IV,
    // 16-byte tag), followed by three separately authenticated key slots.
    internal const int EnrollmentLength = 4 * Keys.SlotLength;

    internal async Task ConfigureAsync(IAutofillCipher cipher, Func<ProtectedAccess, int, Task<string?>> password,
        CancellationToken ct)
    {
        await _operation.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var operation = AppDataOperations.Shared.BeginOperation();
            var generation = Generation;
            var policy = await Policy.ReadAsync().ConfigureAwait(false);
            if (policy.Enabled.Length == 0)
                throw new InvalidOperationException("Aktiviere zuerst die Biometrie für die App oder einen der Tresore.");
            using var keys = new Keys();
            foreach (var area in Areas)
            {
                // App protection wraps both vault files. Its password is required
                // for setup even if its key must be omitted from biometric access.
                if (area != ProtectedAccess.App && !policy.Enabled.Contains(area)) continue;
                await VerifyPasswordAsync(area, policy, keys, password, generation, true, ct).ConfigureAwait(false);
            }
            Check(generation, ct);
            var wrappingKey = RandomNumberGenerator.GetBytes(32);
            try
            {
                var slots = keys.Wrap(policy, wrappingKey);
                keys.Dispose();
                byte[] sealedKey;
                try { sealedKey = await cipher.EncryptAsync(wrappingKey, ct).ConfigureAwait(false); }
                finally { CryptographicOperations.ZeroMemory(wrappingKey); }
                if (sealedKey.Length != Keys.SlotLength) throw new CryptographicException();
                byte[] encrypted = [.. sealedKey, .. slots];
                if ((await Policy.ReadAsync().ConfigureAwait(false)).Binding != policy.Binding)
                    throw new OperationCanceledException();
                Check(generation, ct);
                await SecureStorage.Default.SetAsync(Enrollment, policy.Binding + "." + Convert.ToBase64String(encrypted))
                    .ConfigureAwait(false);
                _disabled = false;
                Check(generation, ct);
            }
            catch
            {
                // Key generation may already have superseded the previous alias.
                CryptographicOperations.ZeroMemory(wrappingKey);
                Disable();
                throw;
            }
            Invalidate();
        }
        finally { _operation.Release(); }
    }

    private async Task VerifyPasswordAsync(ProtectedAccess area, Policy policy, Keys keys,
        Func<ProtectedAccess, int, Task<string?>> prompt, long generation, bool configuring, CancellationToken ct)
    {
        while (true)
        {
            var status = await _gate.GetStatusAsync(area).ConfigureAwait(false);
            if (status.IsLocked) throw Locked(area);
            Check(generation, ct);
            var password = await prompt(area, status.PasswordAttemptsRemaining).ConfigureAwait(false)
                ?? throw new OperationCanceledException();
            Check(generation, ct);
            var accepted = await _gate.RunPasswordAsync(area, async () =>
            {
                Check(generation, ct);
                var key = await Task.Run(async () => area switch
                {
                    ProtectedAccess.App => AppLockService.UnwrapForAutofill(policy.AppMetadata, password),
                    ProtectedAccess.PasswordVault => await _vault.VerifyForAutofillAsync(keys[ProtectedAccess.App],
                        password, ct).ConfigureAwait(false),
                    ProtectedAccess.Authenticator => await _encryption.ReadAutofillKeyAsync(keys[ProtectedAccess.App],
                        password, null, configuring, ct).ConfigureAwait(false),
                    _ => throw new InvalidOperationException()
                }, ct).ConfigureAwait(false);
                if (key is null) return false;
                keys.Add(area, key);
                Check(generation, ct);
                return true;
            }).ConfigureAwait(false);
            if (accepted) return;
        }
    }

    private static InvalidOperationException Locked(ProtectedAccess area) => new(area switch
    {
        ProtectedAccess.App => "Die App ist vorübergehend gesperrt.",
        ProtectedAccess.PasswordVault => "Der Passworttresor ist vorübergehend gesperrt.",
        _ => "Der Authenticator ist vorübergehend gesperrt."
    });

    private async Task<bool> VerifyBiometricsAsync(IAutofillCipher cipher, byte[] encrypted, Policy policy,
        ProtectedAccess[] areas, Keys keys, long generation, CancellationToken ct)
    {
        // Acquire gate reservations in a fixed order. The existing gate consumes
        // rejection exceptions, so propagate the same outcome to each outer gate.
        BiometricAuthenticationException? outcome = null;
        Task<bool> EnterAsync(int index) => _gate.RunBiometricAsync(areas[index], async () =>
        {
            Check(generation, ct);
            if (index + 1 < areas.Length)
            {
                var accepted = await EnterAsync(index + 1).ConfigureAwait(false);
                if (outcome is not null) throw outcome;
                return accepted;
            }
            try
            {
                var wrappingKey = await cipher.DecryptAsync(encrypted[..Keys.SlotLength], ct).ConfigureAwait(false);
                try
                {
                    Check(generation, ct);
                    return keys.Unwrap(wrappingKey, encrypted, policy, areas);
                }
                finally { CryptographicOperations.ZeroMemory(wrappingKey); }
            }
            catch (BiometricAuthenticationException ex)
            {
                outcome = ex;
                throw;
            }
        });
        var result = await EnterAsync(0).ConfigureAwait(false);
        Check(generation, ct);
        if (outcome?.Outcome == BiometricAuthOutcome.Cancelled) throw new OperationCanceledException();
        if (!result) keys.Dispose();
        return result;
    }

    internal async Task<AutofillAccess> OpenAsync(IAutofillCipher cipher, bool includeAuthenticator,
        Func<ProtectedAccess, int, Task<string?>> password, CancellationToken ct, bool passwordOnly = false)
    {
        // A fresh user request can never inherit a prior generation, even if
        // the previous call ended without publishing a result.
        var generation = Interlocked.Increment(ref _generation);
        _authorization = null;
        await _operation.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var operation = AppDataOperations.Shared.BeginOperation();
            using var keys = new Keys();
            Check(generation, ct);
            var policy = await Policy.ReadAsync().ConfigureAwait(false);
            var required = Areas.Take(includeAuthenticator ? 3 : 2).ToArray();
            var eligible = new List<ProtectedAccess>();
            foreach (var area in required)
            {
                var status = await _gate.GetStatusAsync(area).ConfigureAwait(false);
                if (status.IsLocked) throw Locked(area);
                if (status.CanUseBiometrics && policy.Enabled.Contains(area)) eligible.Add(area);
            }
            var biometricAreas = eligible.ToArray();
            var encrypted = passwordOnly || eligible.Count == 0 ? null
                : await GetEnrollmentAsync(policy).ConfigureAwait(false);
            if (encrypted is null || !await VerifyBiometricsAsync(cipher, encrypted, policy, biometricAreas,
                    keys, generation, ct).ConfigureAwait(false))
                biometricAreas = [];

            foreach (var area in required)
            {
                if (!keys.ContainsKey(area))
                    await VerifyPasswordAsync(area, policy, keys, password, generation, false, ct).ConfigureAwait(false);
            }
            Check(generation, ct);
            var appKey = keys[ProtectedAccess.App];
            if (biometricAreas.Contains(ProtectedAccess.Authenticator))
            {
                var verified = await _encryption.ReadAutofillKeyAsync(appKey, null, keys[ProtectedAccess.Authenticator],
                    true, ct).ConfigureAwait(false) ?? throw new InvalidOperationException("Ungültige Authenticator-Freigabe.");
                CryptographicOperations.ZeroMemory(verified);
            }
            var entries = await _vault.ReadForAutofillAsync(appKey, keys[ProtectedAccess.PasswordVault], ct)
                .ConfigureAwait(false);
            var linked = entries.Select(e => e.AuthenticatorEntryId).OfType<Guid>().ToHashSet();
            List<TotpEntry> codes = includeAuthenticator
                ? await _totp.ReadForAutofillAsync(keys[ProtectedAccess.Authenticator], linked, ct).ConfigureAwait(false)
                : [];
            var access = new AutofillAccess(generation, entries, codes, includeAuthenticator);
            try
            {
                Check(generation, ct);
                _authorization = new Authorization(generation, policy.Binding, includeAuthenticator, biometricAreas,
                    biometricAreas.Length > 0 ? SHA256.HashData(encrypted!) : null);
                if (!await IsCurrentAsync(generation, includeAuthenticator).ConfigureAwait(false))
                    throw new OperationCanceledException("Die Freigabe wurde widerrufen.");
                Check(generation, ct);
                return access;
            }
            catch
            {
                access.Dispose();
                throw;
            }
        }
        finally { _operation.Release(); }
    }
}
