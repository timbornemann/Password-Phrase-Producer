using Android.App;
using Android.App.Assist;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Service.Autofill;
using Android.Views;
using Android.Views.Autofill;
using AndroidX.Fragment.App;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Field = Android.Service.Autofill.Field;
using OperationCanceledException = System.OperationCanceledException;

namespace Password_Phrase_Producer.Platforms.Android.Autofill;

[System.Runtime.Versioning.SupportedOSPlatform("android36.0")]
[Activity(Exported = false, ExcludeFromRecents = true, Theme = "@android:style/Theme.Material.NoActionBar",
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.KeyboardHidden,
    WindowSoftInputMode = SoftInput.AdjustResize)]
public sealed partial class AutofillApprovalActivity : FragmentActivity
{
    private readonly CancellationTokenSource _lifetime = new();
    private AutofillSession _session = null!;
    private AutofillAccessService _access = null!;
    private FillChallenge? _challenge;
    private bool _delivered;
    private bool _started;

    protected override void OnCreate(Bundle? state)
    {
        base.OnCreate(state);
        SetResult(Result.Canceled);
        Window!.AddFlags(WindowManagerFlags.Secure);
        Window.DecorView.ImportantForAutofill = ImportantForAutofill.NoExcludeDescendants;
        if (state is not null || !AutofillSession.Enabled(this))
        {
            Finish();
            return;
        }

        _session = VaultAutofillService.Resolve<AutofillSession>();
        _access = VaultAutofillService.Resolve<AutofillAccessService>();
        _challenge = _session.Claim(Intent?.Action);
        if (_challenge is null)
        {
            Finish();
            return;
        }
        _access.Invalidated += OnRevoked;
        // Clear any account choices and temporary snapshot even if a dialog
        // is left open without interacting with the screen.
        _lifetime.CancelAfter(TimeSpan.FromMilliseconds(Math.Max(1, _challenge.Remaining)));
        CreatePanel();
        Busy("Anfrage wird geprüft …");
    }

    protected override void OnResume()
    {
        base.OnResume();
        if (_started || _challenge is null || IsFinishing) return;
        _started = true;
        _ = RunAsync(_challenge, _lifetime.Token);
    }

    protected override void OnStop()
    {
        Cancel();
        if (!IsFinishing) Finish();
        base.OnStop();
    }

    protected override void OnDestroy()
    {
        if (_access != null) _access.Invalidated -= OnRevoked;
        Cancel();
        base.OnDestroy();
    }

    private void OnRevoked() => RunOnUiThread(() =>
    {
        if (!IsDestroyed && !IsFinishing)
        {
            Cancel();
            Finish();
        }
    });

    private void Cancel()
    {
        if (!_lifetime.IsCancellationRequested) _lifetime.Cancel();
        if (!_delivered && _challenge is { } challenge) _session.Abort(challenge);
    }

    private void Check(FillChallenge challenge, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (IsFinishing || IsDestroyed || !AutofillSession.Enabled(this) ||
            !_session.IsCurrent(challenge) || !challenge.Form.IsCurrent(this))
            throw new OperationCanceledException();
    }

    private async Task RunAsync(FillChallenge challenge, CancellationToken ct)
    {
        try
        {
            var form = challenge.Form;
            using var structureType = Java.Lang.Class.FromType(typeof(AssistStructure));
            var structure = Intent?.GetParcelableExtra(AutofillManager.ExtraAssistStructure, structureType) as AssistStructure;
            var actual = structure == null ? null : await Task.Run(() => AutofillRequest.Parse(this, structure, form.FocusedId), ct);
            if (actual == null || !form.SameForm(actual))
                throw new OperationCanceledException();

            // A no-store result belongs only to this authentication attempt.
            form = actual;
            Check(challenge, ct);
            if (form.IsOtp && _session.Pending(challenge) is long prior &&
                await _access.IsCurrentAsync(prior, true))
            {
                Check(challenge, ct);
                if (_session.Consume(challenge, prior) is { } code)
                {
                    Deliver(challenge, prior, null, null, code);
                    return;
                }
            }

            _session.Abort(challenge);
            var options = await _access.OptionsAsync();
            Check(challenge, ct);
            var choice = await ChooseAccessAsync(form, options, ct);
            Check(challenge, ct);
            using var access = await _access.OpenAsync(this, choice.IncludeOtp,
                (area, remaining) => MainThread.InvokeOnMainThreadAsync(() =>
                    AskPasswordAsync(area, remaining, ct)), ct, choice.PasswordOnly);

            Check(challenge, ct);
            Busy("Passende Konten werden gesucht …");
            var linkedAccounts = access.Authenticators.Where(LinkedTotpService.IsUsable).ToDictionary(a => a.Id);
            var eligible = access.Passwords.Where(p => !p.IsDeleted &&
                (form.IsOtp ? p.AuthenticatorEntryId is Guid accountId && linkedAccounts.ContainsKey(accountId) :
                    (form.PasswordId == null || !string.IsNullOrEmpty(p.Password)) &&
                    (form.UsernameId == null || !string.IsNullOrEmpty(p.Username))));
            var matches = await form.MatchAsync(eligible, origin => MainThread.InvokeOnMainThreadAsync(
                () => ConfirmWebsiteAsync(form, origin, ct)), ct);
            Check(challenge, ct);
            if (matches.Count == 0)
            {
                Notice("Kein passendes Konto", form.IsOtp
                    ? "Prüfe die Website oder App und die Authenticator-Verknüpfung im Passworttresor."
                    : "Prüfe die Anmeldeadresse oder App-Zuordnung im Passworttresor.");
                return;
            }

            var selected = matches.Count == 1 ? matches[0] : await SelectAsync(form, matches, ct);
            var otp = access.AuthenticatorAuthorized && selected.AuthenticatorEntryId is Guid id
                ? linkedAccounts.GetValueOrDefault(id) : null;
            if (!await _access.IsCurrentAsync(access.Generation, otp != null))
                throw new OperationCanceledException();
            Check(challenge, ct);
            if (!form.IsMatch(selected)) throw new OperationCanceledException();

            if (form.IsOtp)
            {
                if (otp == null) throw new OperationCanceledException();
                using var grant = new LinkedTotpService.Grant(otp);
                Deliver(challenge, access.Generation, null, null, grant.Generate(DateTimeOffset.UtcNow).Code);
            }
            else Deliver(challenge, access.Generation, selected, otp, null);
        }
        catch (OperationCanceledException)
        {
            if (!IsDestroyed && !IsFinishing) Finish();
        }
        catch (Exception ex)
        {
            _session.Abort(challenge);
            if (!ct.IsCancellationRequested && !IsDestroyed && !IsFinishing)
                Notice("Freigabe nicht möglich", ex is InvalidOperationException
                    ? ex.Message : "Öffne den Passworttresor und prüfe die Autofill-Einstellungen.");
        }
    }

    private void Deliver(FillChallenge challenge, long generation, PasswordVaultEntry? password,
        TotpEntry? account, string? code)
    {
        var request = challenge.Form;
        var result = new Dataset.Builder(VaultAutofillService.Presentation(this, request.IsOtp));
        void Add(AutofillId? id, string? value)
        {
            if (id is null || string.IsNullOrEmpty(value)) return;
            result.SetField(id, new Field.Builder().SetValue(AutofillValue.ForText(value)!).Build());
        }

        if (request.IsOtp) Add(request.OtpId, code);
        else
        {
            Add(request.UsernameId, password?.Username);
            Add(request.PasswordId, password?.Password);
        }

        using var data = new Intent();
        data.PutExtra(AutofillManager.ExtraAuthenticationResult, result.Build());
        data.PutExtra(AutofillManager.ExtraAuthenticationResultEphemeralDataset, true);
        _delivered = _session.Finish(challenge, generation, password, account, () => SetResult(Result.Ok, data));
        Finish();
    }
}
