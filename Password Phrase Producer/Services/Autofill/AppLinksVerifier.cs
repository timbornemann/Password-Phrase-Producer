using System.Net;
using System.Text.Json;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Autofill;

/// <summary>Device-local, positive proofs for one HTTPS origin, package and set of signers.</summary>
internal sealed class AppLinksVerifier(HttpClient client, TimeProvider clock)
{
    private static readonly TimeSpan MaximumLifetime = TimeSpan.FromDays(1);
    internal static readonly AppLinksVerifier Shared = new(new HttpClient(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false
    })
    {
        Timeout = TimeSpan.FromSeconds(8),
        MaxResponseContentBufferSize = 256 * 1024
    }, TimeProvider.System);

    private readonly Dictionary<(string Origin, string Package, string Certificates), Proof> _cache = new();
    private sealed record Proof(DateTimeOffset Received, long Started, TimeSpan Lifetime);

    private static (string, string, string) Key(string origin, AndroidAppBinding app) =>
        (origin, app.PackageName, string.Join(":", app.CertificateSha256));

    internal bool IsVerified(string origin, AndroidAppBinding app)
    {
        var key = Key(origin, app);
        lock (_cache)
        {
            if (!_cache.TryGetValue(key, out var proof)) return false;
            var elapsed = clock.GetUtcNow() - proof.Received;
            if (elapsed >= TimeSpan.Zero && elapsed < proof.Lifetime &&
                clock.GetElapsedTime(proof.Started) < proof.Lifetime) return true;
            _cache.Remove(key);
            return false;
        }
    }

    internal enum Result { Unverified, CurrentRequestOnly, Verified }

    internal async Task<Result> VerifyAsync(string origin, AndroidAppBinding app,
        Func<string, Task<bool>> confirmWebsite, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!AutofillTargets.TryNormalizeWebsite(origin, out var normalized) || normalized != origin)
            return Result.Unverified;
        if (IsVerified(origin, app)) return Result.Verified;
        // Even DNS resolution must wait for the user to confirm this exact address.
        if (!await confirmWebsite(origin)) return Result.Unverified;
        ct.ThrowIfCancellationRequested();
        long start = clock.GetTimestamp();
        try
        {
            using var response = await client.GetAsync(origin + "/.well-known/assetlinks.json", ct);
            if (response.StatusCode != HttpStatusCode.OK ||
                !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json",
                    StringComparison.OrdinalIgnoreCase)) return Result.Unverified;

            var bytes = await response.Content.ReadAsByteArrayAsync(ct);
            if (!Authorizes(bytes, app)) return Result.Unverified;
            ct.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            var lifetime = Lifetime(response, now);
            if (lifetime <= TimeSpan.Zero) return Result.CurrentRequestOnly;
            lock (_cache)
            {
                if (_cache.Count >= 256) _cache.Remove(_cache.Keys.First());
                _cache[Key(origin, app)] = new Proof(now, start, lifetime);
            }
            return Result.Verified;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return Result.Unverified; }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or FormatException)
        {
            return Result.Unverified;
        }
    }

    private static TimeSpan Lifetime(HttpResponseMessage response, DateTimeOffset now)
    {
        var policy = response.Headers.CacheControl;
        if (policy is { NoStore: true } or { NoCache: true } ||
            policy is null && response.Headers.Contains("Cache-Control") ||
            response.Headers.Pragma.Any(v => v.Name.Equals("no-cache", StringComparison.OrdinalIgnoreCase)))
            return TimeSpan.Zero;

        TimeSpan limit = policy?.MaxAge is { } max && max < MaximumLifetime ? max : MaximumLifetime;
        var age = response.Headers.Age ?? TimeSpan.Zero;
        if (response.Headers.Date is { } date && now - date > age) age = now - date;
        if (age >= limit) return TimeSpan.Zero;
        limit -= age;
        if (response.Content.Headers.Expires is { } expiration && expiration - now < limit)
            limit = expiration - now;
        return limit;
    }

    internal static bool Authorizes(ReadOnlyMemory<byte> data, AndroidAppBinding app)
    {
        using var document = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 12 });
        if (document.RootElement.ValueKind != JsonValueKind.Array || app.CertificateSha256.Length == 0)
            return false;
        foreach (var statement in document.RootElement.EnumerateArray())
        {
            // Only a direct grant is evidence. Do not follow include links or combine
            // a package from one statement with a relation or signer from another.
            if (!IsUnambiguousObject(statement) || statement.TryGetProperty("include", out _) ||
                !statement.TryGetProperty("relation", out var relations) || relations.ValueKind != JsonValueKind.Array ||
                !relations.EnumerateArray().Any(v => v.ValueKind == JsonValueKind.String &&
                    v.ValueEquals("delegate_permission/common.get_login_creds")) ||
                !statement.TryGetProperty("target", out var target) || !IsUnambiguousObject(target) ||
                !HasString(target, "namespace", "android_app") ||
                !HasString(target, "package_name", app.PackageName) ||
                !target.TryGetProperty("sha256_cert_fingerprints", out var fingerprints) ||
                fingerprints.ValueKind != JsonValueKind.Array) continue;

            var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var field in fingerprints.EnumerateArray())
            {
                if (field.ValueKind != JsonValueKind.String || field.GetString() is not { Length: 95 } value) continue;
                var parts = value.Split(':');
                if (parts.Length == 32 && parts.All(p => p.Length == 2 && p.All(char.IsAsciiHexDigit)))
                    allowed.Add(string.Concat(parts));
            }
            if (app.CertificateSha256.All(allowed.Contains)) return true;
        }
        return false;
    }

    private static bool IsUnambiguousObject(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) return false;
        var names = new HashSet<string>(StringComparer.Ordinal);
        return element.EnumerateObject().All(p => names.Add(p.Name));
    }

    private static bool HasString(JsonElement element, string property, string expected) =>
        element.TryGetProperty(property, out var v) && v.ValueKind == JsonValueKind.String && v.ValueEquals(expected);
}
