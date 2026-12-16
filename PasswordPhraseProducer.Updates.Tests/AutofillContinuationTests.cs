using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class AutofillContinuationTests
{
    private sealed class Clock : TimeProvider
    {
        public int Seconds { get; set; }
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => Seconds;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(Seconds);
    }

    private static readonly AutofillLogin Login = new("test-state", 41, "test-app|signature|login.example.com", "Login");
    private readonly Clock _clock = new();
    private readonly TotpEntry _otp = new()
    {
        Secret = "12345678901234567890"u8.ToArray(), Period = 30, Digits = 8
    };

    private AutofillContinuation Begin()
    {
        var continuation = new AutofillContinuation(_clock);
        var password = new PasswordVaultEntry
        {
            Label = "example", Url = "https://login.example.com", Username = "test", Password = "test",
            AuthenticatorEntryId = _otp.Id
        };
        continuation.Start(Login, 9, password, _otp);
        return continuation;
    }

    [Fact]
    public void RecomputesAtDelivery_NotAtLogin_OnlyOnce()
    {
        using var continuation = Begin();
        Array.Clear(_otp.Secret!);
        _clock.Seconds = 59;
        Assert.Equal(9L, continuation.PendingGeneration(Login));
        // RFC 6238, SHA-1 test vector for the second 30-second step.
        Assert.Equal("94287082", continuation.Consume(Login, 9, entry =>
        {
            Assert.Empty(entry.Password);
            Assert.Empty(entry.Username);
            Assert.Empty(entry.Label);
            Assert.Empty(entry.BackupCodes);
            return entry.AuthenticatorEntryId == _otp.Id && entry.Url == "https://login.example.com";
        }));
        Assert.Null(continuation.Consume(Login, 9, _ => true));
    }

    [Fact]
    public void ExpiryIsExclusiveAndIndependentOfClockAdjustments()
    {
        using var continuation = Begin();
        _clock.Seconds = 60;
        Assert.Null(continuation.Consume(Login, 9, _ => true));
        _clock.Seconds = 2;
        Assert.Null(continuation.PendingGeneration(Login));
    }

    [Fact]
    public void NoReuseAcrossRequestsOrWhenBindingChanges()
    {
        foreach (var other in new AutofillLogin?[]
        {
            Login with { Activity = "Other" }, Login with { Target = "Other" },
            Login with { Token = "new-tab" }, Login with { RequestId = 42 }, null
        })
        {
            using var continuation = Begin();
            Assert.Null(continuation.PendingGeneration(other));
            Assert.Null(continuation.PendingGeneration(Login));
        }
        using var changed = Begin();
        Assert.Null(changed.Consume(Login, 10, _ => true));
        using var revoked = Begin();
        Assert.Null(revoked.Consume(Login, 9, _ => false));
        Assert.Null(revoked.Consume(Login, 9, _ => true));
        using var locked = Begin();
        locked.Clear();
        Assert.Null(locked.Consume(Login, 9, _ => true));
    }

    [Fact]
    public async Task CompetingRequestsCannotBothConsume()
    {
        using var continuation = Begin();
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ =>
            Task.Run(() => continuation.Consume(Login, 9, entry => true))));
        Assert.Single(results, value => value != null);
    }
}
