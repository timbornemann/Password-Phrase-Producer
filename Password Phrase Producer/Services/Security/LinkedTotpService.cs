using System.Security.Cryptography;
using OtpNet;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Services.Security;

internal sealed record LinkedTotpAccount(Guid Id, string Issuer, string AccountName, string Category);
internal sealed class LinkedTotpException(string message) : InvalidOperationException(message);

/// <summary>Owns temporary keys for individual password/account pairs in one vault session.</summary>
internal sealed class LinkedTotpService
{
    private readonly PasswordVaultService _vault;
    private readonly TotpService _authenticator;
    private readonly TotpEncryptionService _encryption;
    private readonly IBiometricAuthenticationService _biometrics;
    private readonly IUnlockAttemptGate _attempts;
    private readonly TimeProvider _clock;
    private readonly object _gate = new();
    private readonly Dictionary<Guid, Grant> _grants = [];
    private CancellationTokenSource _session = new();
    private long _revision;

    public event EventHandler? Changed;

    public LinkedTotpService(PasswordVaultService vault, TotpService authenticator,
        TotpEncryptionService encryption, IBiometricAuthenticationService biometrics,
        IUnlockAttemptGate attempts, IAppLockService app, TimeProvider? clock = null)
    {
        _vault = vault;
        _authenticator = authenticator;
        _encryption = encryption;
        _biometrics = biometrics;
        _attempts = attempts;
        _clock = clock ?? TimeProvider.System;
        app.Locked += EndSession;
        vault.Locked += (_, _) => EndSession();
        encryption.Locked += (_, _) => EndSession();
        vault.SnapshotSaved += PasswordsSaved;
        authenticator.SnapshotSaved += AccountsSaved;
    }

    public CancellationToken SessionToken
    {
        get { lock (_gate) return _vault.IsUnlocked ? _session.Token : new CancellationToken(true); }
    }

    public async Task<bool> CanUseBiometricsAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var status = await CheckAvailableAsync().ConfigureAwait(false);
        try
        {
            return status.CanUseBiometrics && await _encryption.HasBiometricKeyAsync().ConfigureAwait(false) &&
                await _biometrics.IsAvailableAsync(ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            // Unavailable device credentials must still allow the password path.
            return false;
        }
    }

    private async Task<UnlockAttemptStatus> CheckAvailableAsync()
    {
        if (!await _encryption.HasPasswordAsync().ConfigureAwait(false))
            throw new LinkedTotpException("Bitte richte zuerst den Authenticator ein.");
        var status = await _attempts.GetStatusAsync(ProtectedAccess.Authenticator).ConfigureAwait(false);
        if (status.IsLocked)
            throw new LinkedTotpException("Der Authenticator ist vorübergehend gesperrt. Versuche es später erneut.");
        return status;
    }

    private async Task<bool> ReadAsync(string? password, Action<IReadOnlyList<TotpEntry>> read, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        await CheckAvailableAsync().ConfigureAwait(false);
        var accepted = password is null
            ? await _authenticator.ReadForLinkAsync(null, read, ct).ConfigureAwait(false)
            : await Task.Run(() => _authenticator.ReadForLinkAsync(password, read, ct), ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        if (!accepted) await CheckAvailableAsync().ConfigureAwait(false);
        return accepted;
    }

    public async Task<IReadOnlyList<LinkedTotpAccount>?> GetAccountsAsync(string? password, CancellationToken ct)
    {
        using var request = CancellationTokenSource.CreateLinkedTokenSource(ct, SessionToken);
        LinkedTotpAccount[]? accounts = null;
        var accepted = await ReadAsync(password, entries =>
        {
            accounts = entries.Where(IsUsable)
                .Select(e => new LinkedTotpAccount(e.Id, e.Issuer, e.AccountName, e.DisplayCategory))
                .OrderBy(e => e.Issuer, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(e => e.AccountName, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }, request.Token).ConfigureAwait(false);
        request.Token.ThrowIfCancellationRequested();
        return accepted ? accounts : null;
    }

    public async Task<bool> ReleaseAsync(PasswordVaultEntry entry, string? password, CancellationToken ct)
    {
        using var request = CancellationTokenSource.CreateLinkedTokenSource(ct, SessionToken);
        var token = request.Token;
        token.ThrowIfCancellationRequested();
        if (entry.IsDeleted || entry.AuthenticatorEntryId is not Guid accountId || accountId == Guid.Empty)
            throw new LinkedTotpException("Dieser Eintrag ist nicht mehr verknüpft.");

        var passwordId = entry.Id;
        long revision;
        lock (_gate) revision = _revision;

        // A stale editor or detail page must not be able to request a different account.
        if (!await _vault.HasAuthenticatorLinkAsync(passwordId, accountId, token).ConfigureAwait(false))
            throw new LinkedTotpException("Die Verknüpfung hat sich geändert. Öffne den Eintrag erneut.");

        Grant? candidate = null;
        bool deleted = false;
        try
        {
            var accepted = await ReadAsync(password, entries =>
            {
                var account = entries.SingleOrDefault(a => a.Id == accountId);
                deleted = account?.IsDeleted == true;
                if (account is not null && IsUsable(account)) candidate = new Grant(account);
            }, token).ConfigureAwait(false);
            if (!accepted) return false;
            if (candidate is null)
            {
                if (deleted)
                {
                    // A legacy or restored snapshot may not have had a local deletion index yet.
                    await _vault.HasAuthenticatorLinkAsync(passwordId, accountId, token).ConfigureAwait(false);
                    throw new LinkedTotpException("Der verknüpfte Authenticator-Eintrag wurde gelöscht.");
                }
                throw new LinkedTotpException("Das Konto ist auf diesem Gerät nicht verfügbar. Synchronisiere den Authenticator oder prüfe die Verknüpfung.");
            }

            lock (_gate)
            {
                token.ThrowIfCancellationRequested();
                if (!_vault.IsUnlocked || revision != _revision || entry.Id != passwordId ||
                    entry.IsDeleted || entry.AuthenticatorEntryId != accountId)
                    throw new OperationCanceledException();
                RemoveGrant(passwordId);
                _grants.Add(passwordId, candidate);
                candidate = null;
            }
        }
        finally { candidate?.Dispose(); }
        Changed?.Invoke(this, EventArgs.Empty);
        return true;
    }

    public TotpCode? GetCode(PasswordVaultEntry entry)
    {
        lock (_gate) return FindGrant(entry)?.Generate(_clock.GetUtcNow());
    }

    public Task<bool> CopyAsync(PasswordVaultEntry entry, CancellationToken ct)
    {
        Grant? expected;
        lock (_gate) expected = FindGrant(entry);
        if (expected is null) return Task.FromResult(false);

        // Clipboard operations may be queued. Revalidate and compute on the UI thread
        // as the write starts, never from the text last rendered in a recycled cell.
        return SensitiveClipboard.TryCopyCurrentAsync(() =>
        {
            lock (_gate)
            {
                if (ct.IsCancellationRequested || FindGrant(entry) != expected) return null;
                var now = _clock.GetUtcNow();
                var current = expected.Generate(now);
                var expiry = DateTimeOffset.FromUnixTimeSeconds(now.ToUnixTimeSeconds() + current.RemainingSeconds);
                return (current.Code, expiry - now);
            }
        }, ct);
    }

    public bool Revoke(PasswordVaultEntry entry)
    {
        lock (_gate)
        {
            if (FindGrant(entry) is null) return false;
            RemoveGrant(entry.Id);
        }
        Changed?.Invoke(this, EventArgs.Empty);
        return true;
    }

    private Grant? FindGrant(PasswordVaultEntry entry) =>
        _vault.IsUnlocked && !entry.IsDeleted && _grants.TryGetValue(entry.Id, out var grant)
        && grant.AccountId == entry.AuthenticatorEntryId ? grant : null;

    internal static bool IsUsable(TotpEntry entry) =>
        !entry.IsDeleted && entry.Id != Guid.Empty && entry.Secret is { Length: > 0 } &&
        entry.Period is >= 1 and <= 3600 && entry.Digits is >= 6 and <= 10 && Enum.IsDefined(entry.Algorithm);

    private void RemoveGrant(Guid id)
    {
        if (_grants.Remove(id, out var grant)) grant.Dispose();
    }

    private void PasswordsSaved(IList<PasswordVaultEntry> passwords) =>
        Invalidate((id, grant) => !passwords.Any(p => p.Id == id && !p.IsDeleted && p.AuthenticatorEntryId == grant.AccountId));

    private void AccountsSaved(IReadOnlyList<TotpEntry> accounts) =>
        Invalidate((_, grant) => !accounts.Any(a => a.Id == grant.AccountId && grant.Matches(a)));

    private void Invalidate(Func<Guid, Grant, bool> invalid)
    {
        bool changed;
        lock (_gate)
        {
            // Invalidate any approval that read an older snapshot, even if a link was
            // removed and re-added while the OS biometric dialog was on screen.
            _revision++;
            var stale = _grants.Where(p => invalid(p.Key, p.Value)).Select(p => p.Key).ToArray();
            foreach (var id in stale) RemoveGrant(id);
            changed = stale.Length != 0;
        }
        if (changed) Changed?.Invoke(this, EventArgs.Empty);
    }

    private void EndSession()
    {
        CancellationTokenSource previous;
        lock (_gate)
        {
            _revision++;
            previous = _session;
            _session = new();
            foreach (var grant in _grants.Values) grant.Dispose();
            _grants.Clear();
        }
        previous.Cancel();
        previous.Dispose();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    // Avoid a second long-lived key copy in the OTP library. The provider owns
    // the one buffer which we can erase as soon as the grant ends.
    internal sealed class Grant : IKeyProvider, IDisposable
    {
        private readonly byte[] _key;
        private readonly Totp _totp;
        public Guid AccountId { get; }

        public Grant(TotpEntry entry)
        {
            AccountId = entry.Id;
            _totp = new Totp(this, entry.Period, Mode(entry.Algorithm), entry.Digits);
            _key = entry.Secret!.ToArray();
        }

        public bool Matches(TotpEntry entry) => IsUsable(entry) && _totp.Step == entry.Period &&
            _totp.TotpSize == entry.Digits && _totp.HashMode == Mode(entry.Algorithm) &&
            CryptographicOperations.FixedTimeEquals(_key, entry.Secret!);

        public TotpCode Generate(DateTimeOffset now) =>
            new(_totp.ComputeTotp(now.UtcDateTime), _totp.RemainingSeconds(now.UtcDateTime), _totp.Step);

        private static OtpHashMode Mode(TotpAlgorithm algorithm) => algorithm switch
        {
            TotpAlgorithm.Sha1 => OtpHashMode.Sha1,
            TotpAlgorithm.Sha256 => OtpHashMode.Sha256,
            TotpAlgorithm.Sha512 => OtpHashMode.Sha512,
            _ => throw new InvalidDataException()
        };

        public byte[] ComputeHmac(OtpHashMode mode, byte[] data) => mode switch
        {
            OtpHashMode.Sha1 => HMACSHA1.HashData(_key, data),
            OtpHashMode.Sha256 => HMACSHA256.HashData(_key, data),
            OtpHashMode.Sha512 => HMACSHA512.HashData(_key, data),
            _ => throw new InvalidDataException()
        };

        public void Dispose() => CryptographicOperations.ZeroMemory(_key);
    }
}
