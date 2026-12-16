using System.Security.Cryptography;
using Android.App;
using Android.Content;
using Android.OS;
using Android.Service.Autofill;
using Android.Views.Autofill;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;

namespace Password_Phrase_Producer.Platforms.Android.Autofill;

internal sealed record FillChallenge(
    string Action, AutofillRequest Form, AutofillLogin? Login, long CreatedAt)
{
    internal long Remaining => 120_000 - (SystemClock.ElapsedRealtime() - CreatedAt);
}

// Shared by the service and its private activity. Android may disconnect the
// service between a suggestion, its authentication, and a subsequent FillRequest.
[System.Runtime.Versioning.SupportedOSPlatform("android36.0")]
internal sealed class AutofillSession
{
    internal const string StateKey = "ppp.login";
    private readonly object _gate = new();
    private readonly AutofillContinuation _continuation = new(TimeProvider.System);
    private FillChallenge? _current;
    private long _sequence;
    private readonly ScreenReceiver _receiver;

    public AutofillSession(AutofillAccessService access)
    {
        access.Invalidated += Reset;
        _receiver = new ScreenReceiver(this);
        global::Android.App.Application.Context.RegisterReceiver(_receiver,
            new IntentFilter(Intent.ActionScreenOff), ReceiverFlags.NotExported);
    }

    private sealed class ScreenReceiver(AutofillSession owner) : BroadcastReceiver
    {
        public override void OnReceive(Context? context, Intent? intent)
        {
            if (intent?.Action == Intent.ActionScreenOff) owner.Reset();
        }
    }

    public static bool Enabled(Context context) =>
        OperatingSystem.IsAndroidVersionAtLeast(36) &&
        context.GetSystemService("autofill") is AutofillManager { HasEnabledAutofillServices: true } &&
        context.GetSystemService(Context.KeyguardService) is KeyguardManager { IsDeviceLocked: false };

    public void Reset()
    {
        lock (_gate)
        {
            _sequence++;
            _current = null;
            _continuation.Clear();
        }
    }

    public long BeginRequest()
    {
        lock (_gate)
        {
            _current = null;
            return ++_sequence;
        }
    }

    public FillChallenge? Register(long sequence, FillRequest request, AutofillRequest? form)
    {
        lock (_gate)
        {
            if (sequence != _sequence) return null;
            if (form is null)
            {
                _continuation.Clear();
                return null;
            }
            var action = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            AutofillLogin? login = null;
            if (!form.IsOtp && form.PasswordId is not null)
            {
                login = new AutofillLogin(action, request.Id, form.TargetKey, form.ActivityName);
            }
            else if (form.IsOtp && request.ClientState?.GetString(StateKey) is { } state)
            {
                // A fresh tab with the same host is not evidence of continuity.
                // Require the framework to echo the previous request as well.
                foreach (var context in request.FillContexts.SkipLast(1))
                {
                    var previous = new AutofillLogin(state, context.RequestId,
                        form.TargetKey, form.ActivityName);
                    if (_continuation.Matches(previous))
                    {
                        login = previous;
                        break;
                    }
                }
            }
            _continuation.PendingGeneration(form.IsOtp ? login : null);
            return _current = new FillChallenge(action, form, login, SystemClock.ElapsedRealtime());
        }
    }

    public FillChallenge? Claim(string? action)
    {
        lock (_gate)
        {
            if (_current is not { } challenge || challenge.Action != action || !IsCurrent(challenge))
                return null;
            // Each activation of the same neutral suggestion supersedes the last.
            return _current = challenge with { };
        }
    }

    public bool IsCurrent(FillChallenge challenge)
    {
        lock (_gate)
            return ReferenceEquals(_current, challenge) && challenge.Remaining > 0;
    }

    public void Abort(FillChallenge challenge)
    {
        lock (_gate)
            if (ReferenceEquals(_current, challenge)) _continuation.Clear();
    }

    public long? Pending(FillChallenge challenge)
    {
        lock (_gate)
            return IsCurrent(challenge) ? _continuation.PendingGeneration(challenge.Login) : null;
    }

    public string? Consume(FillChallenge challenge, long generation)
    {
        lock (_gate)
            return IsCurrent(challenge) && challenge.Form.IsOtp && challenge.Login is { } login
                ? _continuation.Consume(login, generation, challenge.Form.IsMatch) : null;
    }

    public bool Finish(FillChallenge challenge, long generation, PasswordVaultEntry? password,
        TotpEntry? account, Action deliver)
    {
        lock (_gate)
        {
            if (!IsCurrent(challenge)) return false;
            _continuation.Clear();
            if (!challenge.Form.IsOtp && challenge.Login is { } login && password != null && account != null)
                _continuation.Start(login, generation, password, account);
            deliver();
            return true;
        }
    }
}
