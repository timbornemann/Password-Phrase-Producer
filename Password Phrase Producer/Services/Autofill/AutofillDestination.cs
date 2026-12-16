using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Autofill;

/// <summary>One parsed request. Never keeps a vault entry or its credentials.</summary>
internal sealed class AutofillDestination
{
    private readonly AndroidAppBinding _app;
    private readonly string? _webHost;
    private readonly HashSet<string> _candidates = new(StringComparer.Ordinal);
    private readonly AppLinksVerifier _links;
    private readonly HashSet<string> _requestOnly = new(StringComparer.Ordinal);

    internal AutofillDestination(AndroidAppBinding app, string? webHost, IEnumerable<string> declaredHosts,
        AppLinksVerifier? links = null)
    {
        _app = app;
        _webHost = webHost;
        _links = links ?? AppLinksVerifier.Shared;
        if (webHost is null)
            foreach (var host in declaredHosts)
                if (AutofillTargets.TryNormalizeHost(host, out var canonical)) _candidates.Add(canonical);
    }

    private bool BoundManually(PasswordVaultEntry entry) =>
        entry.AndroidApps.Any(bound => AutofillTargets.SameApp(bound, _app));

    internal bool IsMatch(PasswordVaultEntry entry)
    {
        if (entry.IsDeleted) return false;
        if (_webHost != null)
            return AutofillTargets.IsTrustedBrowser(_app) &&
                   AutofillTargets.Origins(entry).Any(o => AutofillTargets.HostOf(o) == _webHost);
        if (AutofillTargets.BrowserCertificate(_app.PackageName) != null) return false;
        if (BoundManually(entry)) return true;
        return AutofillTargets.Origins(entry).Any(o => _candidates.Contains(AutofillTargets.HostOf(o)) &&
            (_requestOnly.Contains(o) || _links.IsVerified(o, _app)));
    }

    internal async Task<IReadOnlyList<PasswordVaultEntry>> MatchAsync(IEnumerable<PasswordVaultEntry> entries,
        Func<string, Task<bool>> confirmWebsite, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        _requestOnly.Clear();
        var saved = entries.Where(e => !e.IsDeleted).ToList();
        if (_webHost is null && _candidates.Count > 0 &&
            AutofillTargets.BrowserCertificate(_app.PackageName) is null)
        {
            var checkedOrigins = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in saved)
            {
                if (IsMatch(entry)) continue;
                foreach (string origin in AutofillTargets.Origins(entry))
                {
                    if (!_candidates.Contains(AutofillTargets.HostOf(origin)) || !checkedOrigins.Add(origin)) continue;
                    bool declined = false;
                    var result = await _links.VerifyAsync(origin, _app, async site =>
                    {
                        declined = !await confirmWebsite(site);
                        return !declined;
                    }, ct);
                    ct.ThrowIfCancellationRequested();
                    if (declined) return saved.Where(IsMatch).ToArray();
                    if (result == AppLinksVerifier.Result.CurrentRequestOnly) _requestOnly.Add(origin);
                    if (result != AppLinksVerifier.Result.Unverified) break;
                }
            }
        }
        return saved.Where(IsMatch).ToArray();
    }
}
