using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Security;

// Android must return both the opaque client state and the original fill context.
// Matching the URL or the requesting package alone never identifies a login.
internal sealed record AutofillLogin(string Token, int RequestId, string Target, string Activity);

internal sealed class AutofillContinuation(TimeProvider clock) : IDisposable
{
    internal static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);
    private readonly object _gate = new();
    private LinkedTotpService.Grant? _grant;
    private PasswordVaultEntry? _binding;
    private AutofillLogin? _login;
    private long _generation;
    private long _started;
    private ITimer? _timeout;

    public void Start(AutofillLogin login, long generation, PasswordVaultEntry password, TotpEntry account)
    {
        lock (_gate)
        {
            Clear();
            if (string.IsNullOrEmpty(login.Token) || string.IsNullOrEmpty(login.Target) ||
                string.IsNullOrEmpty(login.Activity) || password.IsDeleted || password.Id == Guid.Empty ||
                password.AuthenticatorEntryId != account.Id || !LinkedTotpService.IsUsable(account)) return;

            // Keep only the selected binding and its erasable OTP key. No password,
            // username, backup codes, or keys for opening either vault survive here.
            _binding = new PasswordVaultEntry
            {
                Id = password.Id, AuthenticatorEntryId = account.Id, Url = password.Url,
                AdditionalWebsites = [.. password.AdditionalWebsites],
                AndroidApps = password.AndroidApps.Select(app =>
                    new AndroidAppBinding(app.PackageName, [.. app.CertificateSha256])).ToArray()
            };
            _started = clock.GetTimestamp();
            _login = login;
            _generation = generation;
            _grant = new LinkedTotpService.Grant(account);
            _timeout = clock.CreateTimer(Expire, _grant, Lifetime, Timeout.InfiniteTimeSpan);
        }
    }

    private void Expire(object? expected)
    {
        lock (_gate)
            if (ReferenceEquals(expected, _grant)) Clear();
    }

    public bool Matches(AutofillLogin login)
    {
        lock (_gate)
            return _grant is not null && _login == login && clock.GetElapsedTime(_started) < Lifetime;
    }

    public long? PendingGeneration(AutofillLogin? login)
    {
        lock (_gate)
        {
            if (login != null && Matches(login))
                return _generation;
            Clear();
            return null;
        }
    }

    public string? Consume(AutofillLogin login, long generation, Func<PasswordVaultEntry, bool> stillMatches)
    {
        lock (_gate)
        {
            try
            {
                if (_binding is null || _grant is null || _generation != generation ||
                    _login != login || !stillMatches(_binding) ||
                    clock.GetElapsedTime(_started) >= Lifetime) return null;
                return _grant.Generate(clock.GetUtcNow()).Code;
            }
            finally { Clear(); }
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _timeout?.Dispose();
            _timeout = null;
            _grant?.Dispose();
            _grant = null;
            _binding = null;
            _login = null;
        }
    }

    public void Dispose() => Clear();
}
