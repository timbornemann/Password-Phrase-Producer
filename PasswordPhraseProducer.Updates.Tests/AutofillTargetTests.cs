using System.Net;
using System.Text;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Autofill;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class AutofillTargetTests
{
    private static readonly AndroidAppBinding App = new("org.example.client", [new string('A', 64)]);
    private static readonly AndroidAppBinding Chrome = new("com.android.chrome",
        ["F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"]);
    private static readonly string Fingerprint = string.Join(":", Enumerable.Repeat("AA", 32));
    private static string ValidJson => $$$"""
        [{"relation":["delegate_permission/common.get_login_creds"],
          "target":{"namespace":"android_app","package_name":"org.example.client",
          "sha256_cert_fingerprints":["{{{Fingerprint}}}"]}}]
        """;

    [Theory]
    [InlineData("EXAMPLE.org", "https://example.org")]
    [InlineData("example.org/login", "https://example.org")]
    [InlineData("https://example.org:443/login?token=hidden", "https://example.org")]
    [InlineData("https://login.example.org:8443/path", "https://login.example.org:8443")]
    [InlineData("https://bücher.example", "https://xn--bcher-kva.example")]
    [InlineData("https://xn--bcher-kva.example", "https://xn--bcher-kva.example")]
    [InlineData("https://192.0.2.1:9443/", "https://192.0.2.1:9443")]
    [InlineData("https://[2001:db8::1]:9443/login", "https://[2001:db8::1]:9443")]
    public void NormalizesOriginsAndDropsSecrets(string input, string expected)
    {
        Assert.True(AutofillTargets.TryNormalizeWebsite(input, out var origin));
        Assert.Equal(expected, origin);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    [InlineData("http://example.org")]
    [InlineData("ftp://example.org")]
    [InlineData("//example.org")]
    [InlineData("https:///example.org")]
    [InlineData("https://example.org@other.org")]
    [InlineData("example.org\\other.org")]
    [InlineData("example.org,other.org")]
    [InlineData("https://example.org/login,https://other.org")]
    [InlineData("example.org other.org")]
    [InlineData("example.org\nother.org")]
    [InlineData("example.org:")]
    [InlineData("example.org:65536")]
    [InlineData("example.org:0")]
    [InlineData("example.org.")]
    [InlineData("*.example.org")]
    [InlineData("example%2Eorg")]
    [InlineData("example\u200B.org")]
    [InlineData("example\u3002org")]
    [InlineData("example..org")]
    [InlineData("https://127.1")]
    [InlineData("https://0x7f000001")]
    public void RejectsAmbiguousOrInsecureAddresses(string? input)
        => Assert.False(AutofillTargets.TryNormalizeWebsite(input, out _));

    [Theory]
    [InlineData("2faAppOTPCode", "", "number")]
    [InlineData("one-time-code", "Verifizierungscode", "tel")]
    [InlineData("one-time-code", "login_otp", "text")]
    [InlineData("", "TOTP", "text")]
    [InlineData("", "Authenticator-Code", "text")]
    public void RecognizesExplicitOrGeneralOneTimeCodeFields(string hint, string description, string type)
        => Assert.Equal(AutofillFieldKind.Authenticator, AutofillFields.Classify([hint], description, type,
            false, false, type == "number", 6));

    [Theory]
    [InlineData("", "123456", "number", 6)]
    [InlineData("", "Code", "tel", 6)]
    [InlineData("one-time-code", "Code", "number", 1)]
    [InlineData("one-time-code", "SMS-Code", "text", 6)]
    [InlineData("one-time-code", "E-Mail Code", "number", 6)]
    [InlineData("one-time-code", "Telefon", "number", 6)]
    [InlineData("one-time-code", "Transaktion", "text", 6)]
    [InlineData("one-time-code", "mTAN", "text", 6)]
    [InlineData("one-time-code", "Your PIN", "text", 6)]
    [InlineData("2faAppOTPCode", "backup_code", "text", 8)]
    [InlineData("smsOTPCode", "Einmalcode", "number", 6)]
    [InlineData("emailOTPCode", "Einmalcode", "text", 6)]
    [InlineData("one-time-code", "Wiederherstellungscode", "text", 8)]
    [InlineData("one-time-code", "Recovery-Key", "text", 8)]
    [InlineData("one-time-code username", "Code", "text", 6)]
    [InlineData("one-time-code", "Code", "password", 6)]
    [InlineData("password", "PIN", "password", 6)]
    [InlineData("password", "", "number", 6)]
    public void NeverTreatsAmbiguousFieldsAsCredentials(string hint, string description, string type, int length)
        => Assert.Equal(AutofillFieldKind.Unknown, AutofillFields.Classify([hint], description, type,
            type == "password", false, type == "number", length));

    [Fact]
    public void LoginRecognitionExcludesNewPasswordAndAmbiguousForms()
    {
        Assert.Equal(AutofillFieldKind.Username,
            AutofillFields.Classify(["username"], "login_field", "text", false, false, false, 100));
        Assert.Equal(AutofillFieldKind.Email,
            AutofillFields.Classify(["emailAddress"], "e-mail", "", false, true, false, 100));
        Assert.Equal(AutofillFieldKind.Password,
            AutofillFields.Classify(["current-password"], "login_password", "password", true, false, false, 100));
        Assert.Equal(AutofillFieldKind.NewPassword,
            AutofillFields.Classify(["newPassword"], "Password", "password", true, false, false, 100));
        Assert.Equal(AutofillFieldKind.NewPassword,
            AutofillFields.Classify(["new-password"], "Password", "password", true, false, false, 100));
        Assert.True(AutofillFields.CanFillLogin(1, 1, true, false));
        Assert.True(AutofillFields.CanFillLogin(1, 0, false, false));
        Assert.True(AutofillFields.CanFillLogin(0, 1, false, false));
        Assert.False(AutofillFields.CanFillLogin(1, 0, true, false));
        Assert.False(AutofillFields.CanFillLogin(1, 1, false, true));
        Assert.False(AutofillFields.CanFillLogin(2, 1, true, false));
        Assert.False(AutofillFields.CanFillLogin(1, 2, false, false));
    }

    [Fact]
    public async Task BrowserRequiresRealSignatureAndExactHostEvenForManualBindings()
    {
        var entry = new PasswordVaultEntry { Url = "https://example.org:8443/login", AndroidApps = [Chrome] };
        var browser = new AutofillDestination(Chrome, "example.org", []);
        Assert.True(browser.IsMatch(entry));
        Assert.Single(await browser.MatchAsync([entry], _ => throw new InvalidOperationException(), default));
        Assert.False(new AutofillDestination(Chrome, null, []).IsMatch(entry));
        Assert.False(new AutofillDestination(App, "example.org", []).IsMatch(entry));
        Assert.False(new AutofillDestination(Chrome with { CertificateSha256 = App.CertificateSha256 },
            "example.org", []).IsMatch(entry));
        foreach (var other in new[] { "www.example.org", "login.example.org", "example.org.other.org", "examp1e.org" })
            Assert.False(new AutofillDestination(Chrome, other, []).IsMatch(entry));
        entry.AdditionalWebsites = ["https://login.example.org"];
        Assert.True(new AutofillDestination(Chrome, "login.example.org", []).IsMatch(entry));
        entry.Url = "http://example.org";
        Assert.False(browser.IsMatch(entry));
        entry.IsDeleted = true;
        Assert.False(new AutofillDestination(Chrome, "login.example.org", []).IsMatch(entry));
    }

    [Fact]
    public async Task ManualAppsAreOfflineAndMatchAllCurrentSigners()
    {
        var destination = new AutofillDestination(App, null, ["example.org"]);
        var entry = new PasswordVaultEntry { Url = "https://example.org", AndroidApps = [App] };
        Assert.Single(await destination.MatchAsync([entry], _ => throw new InvalidOperationException(), default));
        entry.AndroidApps = [App with { PackageName = "org.example.other" }];
        Assert.False(destination.IsMatch(entry));
        entry.AndroidApps = [App with { CertificateSha256 = [new string('B', 64)] }];
        Assert.False(destination.IsMatch(entry));
        entry.AndroidApps = [App with { CertificateSha256 = [.. App.CertificateSha256, new string('B', 64)] }];
        Assert.False(destination.IsMatch(entry));
        entry.AndroidApps = [];
        Assert.False(destination.IsMatch(entry));
    }

    [Fact]
    public async Task NoNetworkUntilExplicitConsentAndNoUnrelatedVaultTargets()
    {
        using var handler = new Handler();
        using var client = new HttpClient(handler);
        var links = new AppLinksVerifier(client, TimeProvider.System);
        var destination = new AutofillDestination(App, null, ["example.org"], links);
        var entry = new PasswordVaultEntry { Url = "https://example.org:8443/login?token=hidden" };
        var unrelated = new PasswordVaultEntry { Url = "https://other.org" };
        int confirmations = 0;
        Task<bool> Decline(string origin)
        {
            Assert.Empty(handler.Urls);
            Assert.Equal("https://example.org:8443", origin);
            confirmations++;
            return Task.FromResult(false);
        }
        Assert.Empty(await destination.MatchAsync([unrelated, entry], Decline, default));
        Assert.Equal(1, confirmations);
        Assert.Empty(handler.Urls);
        Assert.Equal(2, (await destination.MatchAsync([entry, entry.Clone(), unrelated], _ => Task.FromResult(true), default)).Count);
        Assert.Equal("https://example.org:8443/.well-known/assetlinks.json", Assert.Single(handler.Urls));
        Assert.True(destination.IsMatch(entry));
        Assert.False(destination.IsMatch(new PasswordVaultEntry { Url = "https://example.org" }));
        Assert.False(new AutofillDestination(App, null, [], links).IsMatch(entry));
        Assert.False(new AutofillDestination(App with { CertificateSha256 = [new string('B', 64)] },
            null, ["example.org"], links).IsMatch(entry));
        Assert.False(new AutofillDestination(App with { PackageName = "org.example.changed" },
            null, ["example.org"], links).IsMatch(entry));
    }

    [Theory]
    [InlineData(null, 86400)]
    [InlineData("max-age=90000", 86400)]
    [InlineData("max-age=15", 15)]
    [InlineData("max-age=0", 0)]
    [InlineData("no-store", 0)]
    [InlineData("no-cache", 0)]
    public async Task HonorsShorterLifetimesAndRenewsConsent(string? policy, int seconds)
    {
        var clock = new Clock();
        using var handler = new Handler { CachePolicy = policy };
        using var client = new HttpClient(handler);
        var links = new AppLinksVerifier(client, clock);
        AutofillDestination Create() => new(App, null, ["example.org"], links);
        var entry = new PasswordVaultEntry { Url = "example.org" };
        var initial = Create();
        Assert.Single(await initial.MatchAsync([entry], _ => Task.FromResult(true), default));
        Assert.True(initial.IsMatch(entry));
        if (seconds > 0)
        {
            clock.Seconds = seconds - 1;
            Assert.Single(await Create().MatchAsync([entry], _ => throw new InvalidOperationException(), default));
        }
        clock.Seconds = seconds;
        Assert.False(Create().IsMatch(entry));
        int asked = 0;
        Assert.Empty(await Create().MatchAsync([entry], _ => { asked++; return Task.FromResult(false); }, default));
        Assert.Equal(1, asked);
        Assert.Single(handler.Urls);
    }

    [Fact]
    public async Task RejectsRedirectsWrongMimeTypesAndMalformedProofs()
    {
        using var handler = new Handler();
        using var client = new HttpClient(handler);
        var links = new AppLinksVerifier(client, TimeProvider.System);
        var destination = new AutofillDestination(App, null, ["example.org"], links);
        var entry = new PasswordVaultEntry { Url = "https://example.org" };
        Task<IReadOnlyList<PasswordVaultEntry>> Check() =>
            destination.MatchAsync([entry], _ => Task.FromResult(true), default);
        handler.Status = HttpStatusCode.Redirect;
        Assert.Empty(await Check());
        handler.Status = HttpStatusCode.OK;
        handler.MediaType = "text/html";
        Assert.Empty(await Check());
        handler.MediaType = "application/json";
        foreach (string json in new[]
        {
            "{",
            """[{"include":"https://other.org/other.json"}]""",
            ValidJson.Replace("get_login_creds", "handle_all_urls"),
            ValidJson.Replace("org.example.client", "org.example.other"),
            ValidJson.Replace("android_app", "other"),
            ValidJson.Replace(Fingerprint, new string('A', 64)),
            ValidJson.Replace("AA", "BB"),
            ValidJson.Replace("\"namespace\":", "\"namespace\":\"web\",\"namespace\":")
        })
        {
            handler.Content = json;
            Assert.Empty(await Check());
        }
        Assert.False(AppLinksVerifier.Authorizes(Encoding.UTF8.GetBytes(ValidJson),
            App with { CertificateSha256 = [.. App.CertificateSha256, new string('B', 64)] }));
    }

    private sealed class Clock : TimeProvider
    {
        public int Seconds;
        public override long GetTimestamp() => TimestampFrequency * Seconds;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddSeconds(Seconds);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public List<string> Urls { get; } = [];
        public string? CachePolicy;
        public string Content = ValidJson;
        public string MediaType = "application/json";
        public HttpStatusCode Status = HttpStatusCode.OK;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Null(request.Content);
            Assert.Null(request.Headers.Authorization);
            Assert.False(request.Headers.Contains("Cookie"));
            Urls.Add(request.RequestUri!.AbsoluteUri);
            var response = new HttpResponseMessage(Status) { Content = new StringContent(Content, Encoding.UTF8, MediaType) };
            if (CachePolicy != null) response.Headers.Add("Cache-Control", CachePolicy);
            return Task.FromResult(response);
        }
    }
}
