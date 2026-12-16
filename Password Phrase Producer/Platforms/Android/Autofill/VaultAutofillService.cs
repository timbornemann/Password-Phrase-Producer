using Android.App;
using Android.Content;
using Android.OS;
using Android.Service.Autofill;
using Android.Views.Autofill;
using Android.Widget;
using Microsoft.Extensions.DependencyInjection;
using Field = Android.Service.Autofill.Field;

namespace Password_Phrase_Producer.Platforms.Android.Autofill;

// Permission, SDK-specific enabled resource and metadata are in AndroidManifest.xml.
[System.Runtime.Versioning.SupportedOSPlatform("android36.0")]
[Service(Name = "com.companyname.passwordphraseproducer.VaultAutofillService")]
public sealed class VaultAutofillService : AutofillService
{
    internal static T Resolve<T>() where T : notnull =>
        IPlatformApplication.Current!.Services.GetRequiredService<T>();

    public override void OnFillRequest(FillRequest request, CancellationSignal cancellationSignal, FillCallback callback)
    {
        // A password field inside our approval UI can trigger its own framework
        // request. Ignore it before replacing the pending external login.
        if (!OperatingSystem.IsAndroidVersionAtLeast(36) ||
            request.FillContexts.LastOrDefault()?.Structure.ActivityComponent?.PackageName == PackageName)
        {
            callback.OnSuccess(null);
            return;
        }

        // Reading AssistStructure can require IPC with the client. Never block
        // the main thread, open a vault or contact a website to make a suggestion.
        var session = Resolve<AutofillSession>();
        var sequence = session.BeginRequest();
        _ = Task.Run(() =>
        {
            FillResponse? response = null;
            try
            {
                var form = !cancellationSignal.IsCanceled && AutofillSession.Enabled(this)
                    ? AutofillRequest.Parse(this, request) : null;
                if (!cancellationSignal.IsCanceled && session.Register(sequence, request, form) is { } challenge)
                    response = Suggest(challenge);
            }
            catch (Exception)
            {
                // Invalid structures and package visibility failures reveal nothing.
                session.Register(sequence, request, null);
            }
            if (cancellationSignal.IsCanceled) session.Register(sequence, request, null);
            else callback.OnSuccess(response);
        });
    }

    private FillResponse Suggest(FillChallenge challenge)
    {
        var request = challenge.Form;
        // The framework appends the AssistStructure. Only this concrete, private
        // activity can receive it. Its action must also match the in-memory request.
        var intent = new Intent(this, typeof(AutofillApprovalActivity)).SetAction(challenge.Action);
        var pending = PendingIntent.GetActivity(this, 0, intent, PendingIntentFlags.Mutable)!;
        var locked = new Dataset.Builder(Presentation(this, request.IsOtp)).SetAuthentication(pending.IntentSender);
        foreach (var id in Fields(request))
            locked.SetField(id, new Field.Builder().Build());

        var state = new Bundle();
        if (!request.IsOtp && challenge.Login is { } login)
            state.PutString(AutofillSession.StateKey, login.Token);
        return new FillResponse.Builder().AddDataset(locked.Build()).SetClientState(state).Build();
    }

    internal static Presentations Presentation(Context context, bool otp)
    {
        var views = new RemoteViews(context.PackageName!, Resource.Layout.vault_autofill_suggestion);
        views.SetTextViewText(Resource.Id.autofill_action, otp
            ? "Authenticator-Code einsetzen" : "Mit Passworttresor ausfüllen");
        return new Presentations.Builder().SetMenuPresentation(views).Build();
    }

    private static IEnumerable<AutofillId> Fields(AutofillRequest request)
    {
        if (request.IsOtp)
        {
            if (request.OtpId is { } otp) yield return otp;
            yield break;
        }
        if (request.UsernameId is { } name) yield return name;
        if (request.PasswordId is { } password) yield return password;
    }

    public override void OnSaveRequest(SaveRequest request, SaveCallback callback) => callback.OnSuccess();
}
