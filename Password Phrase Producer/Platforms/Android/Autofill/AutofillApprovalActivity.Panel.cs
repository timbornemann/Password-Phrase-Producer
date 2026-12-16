using Android.Graphics.Drawables;
using Android.Text;
using Android.Views;
using Android.Views.InputMethods;
using Android.Widget;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Color = Android.Graphics.Color;
using View = Android.Views.View;
using Button = Android.Widget.Button;
using CheckBox = Android.Widget.CheckBox;
using ScrollView = Android.Widget.ScrollView;
using ProgressBar = Android.Widget.ProgressBar;
using Layout = Android.Widget.LinearLayout.LayoutParams;

namespace Password_Phrase_Producer.Platforms.Android.Autofill;

public sealed partial class AutofillApprovalActivity
{
    private LinearLayout _body = null!;
    private ScrollView _panel = null!;
    private ProtectedAccess? _lastPasswordArea;
    private int Dp(int value) => (int)(Resources!.DisplayMetrics!.Density * value + .5f);

    private void CreatePanel()
    {
        _panel = new ScrollView(this)
        {
            FillViewport = true, ImportantForAutofill = ImportantForAutofill.NoExcludeDescendants,
            SaveEnabled = false, FilterTouchesWhenObscured = true
        };
        _panel.SetBackgroundColor(Color.ParseColor("#101419"));
        _panel.SetPadding(Dp(22), Dp(48), Dp(22), Dp(40));
        _body = new LinearLayout(this) { Orientation = Orientation.Vertical, SaveEnabled = false };
        _body.SetGravity(GravityFlags.CenterVertical);
        _panel.AddView(_body, new ScrollView.LayoutParams(-1, -2));
        SetContentView(_panel);
    }

    private void Append(View view, int top = 10)
    {
        view.SaveEnabled = false;
        view.FilterTouchesWhenObscured = true;
        _body.AddView(view, new Layout(-1, -2) { TopMargin = Dp(top) });
    }

    private void Text(string text, int size = 15, string color = "#BBCCD9", bool bold = false)
    {
        var label = new TextView(this) { Text = text, TextSize = size };
        label.SetTextColor(Color.ParseColor(color));
        if (bold) label.SetTypeface(null, global::Android.Graphics.TypefaceStyle.Bold);
        Append(label);
    }

    private void Header(string title, string? subtitle = null)
    {
        _body.RemoveAllViews();
        _panel.ScrollTo(0, 0);
        Text("PASSWORD PHRASE PRODUCER", 12, "#90BADC", true);
        Text(title, 24, "#FFFFFF", true);
        if (_challenge is { } current)
            Text(current.Form.TargetLabel, 17, "#D5E9FA", true);
        if (subtitle != null) Text(subtitle);
    }

    private GradientDrawable Surface(string fill)
    {
        var background = new GradientDrawable();
        background.SetColor(Color.ParseColor(fill));
        background.SetCornerRadius(Dp(9));
        background.SetStroke(Dp(1), Color.ParseColor("#405464"));
        return background;
    }

    private Button ActionButton(string title, Action run, bool primary = false)
    {
        var button = new Button(this)
        {
            Text = title, TextSize = 15, Background = Surface(primary ? "#385D79" : "#1C252E")
        };
        button.SetAllCaps(false);
        button.SetMinHeight(Dp(50));
        button.SetTextColor(Color.White);
        button.SetPadding(Dp(12), Dp(10), Dp(12), Dp(10));
        button.Click += (_, _) => { if (!IsFinishing && !IsDestroyed) run(); };
        Append(button, primary ? 20 : 10);
        return button;
    }

    private void Busy(string message)
    {
        Header(message);
        Append(new ProgressBar(this), 24);
        ActionButton("Abbrechen", Finish);
    }

    private void Notice(string title, string detail)
    {
        Header(title, detail);
        ActionButton("Schließen", Finish, true);
    }

    private async Task<T> WaitAsync<T>(TaskCompletionSource<T> response, CancellationToken ct)
    {
        var result = await response.Task.WaitAsync(ct);
        Busy("Freigabe wird geprüft …");
        return result;
    }

    private Task<(bool IncludeOtp, bool PasswordOnly)> ChooseAccessAsync(AutofillRequest request,
        (bool LoginBiometrics, bool AuthenticatorBiometrics, bool AuthenticatorAvailable) options, CancellationToken ct)
    {
        var response = new TaskCompletionSource<(bool, bool)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var canInclude = !request.IsOtp && request.PasswordId != null && options.AuthenticatorAvailable;
        var biometric = options.LoginBiometrics || ((request.IsOtp || canInclude) && options.AuthenticatorBiometrics);
        Header(request.IsOtp ? "Authenticator-Code einsetzen" : "Anmeldedaten ausfüllen",
            biometric ? "Es gelten die Sicherheitseinstellungen deiner Tresore."
                      : "Bestätige den Zugriff mit deinen bestehenden Passwörtern.");
        var include = new CheckBox(this)
        {
            Text = "Verknüpften Code mit freigeben",
            Checked = canInclude && options.AuthenticatorBiometrics
        };
        if (canInclude)
        {
            include.SetTextColor(Color.White);
            Append(include, 18);
            Text("Einmalig für diese Anmeldung, höchstens 60 Sekunden. Der Code wird erst auf deinen Tipp eingesetzt.", 13);
        }
        void Choose(bool passwordOnly) =>
            response.TrySetResult((request.IsOtp || (request.PasswordId != null && include.Checked), passwordOnly));
        if (biometric)
        {
            var useBiometrics = ActionButton("Mit Biometrie fortfahren", () => Choose(false), true);
            if (!options.LoginBiometrics && canInclude)
                include.CheckedChange += (_, _) => useBiometrics.Visibility =
                    include.Checked ? ViewStates.Visible : ViewStates.Gone;
        }
        ActionButton("Mit Passwörtern fortfahren", () => Choose(true), !biometric);
        ActionButton("Abbrechen", Finish);
        return WaitAsync(response, ct);
    }

    private Task<string?> AskPasswordAsync(ProtectedAccess area, int attempts, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var response = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var title = area switch
        {
            ProtectedAccess.App => "App-Passwort",
            ProtectedAccess.PasswordVault => "Passworttresor",
            ProtectedAccess.Authenticator => "Authenticator",
            _ => throw new OperationCanceledException()
        };
        Header(title, (_lastPasswordArea == area ? "Das Passwort war falsch." : "Gib dein Passwort ein.") +
            $" Verbleibende Versuche: {attempts}");
        _lastPasswordArea = area;
        var input = new EditText(this)
        {
            Hint = "Passwort", Background = Surface("#171C21"), TextSize = 17,
            ImportantForAutofill = ImportantForAutofill.No,
            InputType = InputTypes.ClassText | InputTypes.TextVariationPassword | InputTypes.TextFlagNoSuggestions,
            ImeOptions = ImeAction.Done | (ImeAction)0x01000000 // IME_FLAG_NO_PERSONALIZED_LEARNING
        };
        input.SetSingleLine(true);
        input.SetTextColor(Color.White);
        input.SetHintTextColor(Color.ParseColor("#9EAAB5"));
        input.SetPadding(Dp(14), Dp(14), Dp(14), Dp(14));
        Append(input, 20);
        void Submit()
        {
            if (string.IsNullOrEmpty(input.Text) || !response.TrySetResult(input.Text)) return;
            input.Text = string.Empty;
            (GetSystemService(InputMethodService) as InputMethodManager)?.HideSoftInputFromWindow(
                input.WindowToken, HideSoftInputFlags.None);
        }
        input.EditorAction += (_, e) => { if (e.ActionId == ImeAction.Done) { Submit(); e.Handled = true; } };
        input.RequestFocus();
        ActionButton("Bestätigen", Submit, true);
        ActionButton("Abbrechen", Finish);
        return WaitAsync(response, ct);
    }

    private Task<bool> ConfirmWebsiteAsync(AutofillRequest form, string origin, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var response = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Header("Website prüfen?", $"Darf {form.PackageName} deine Anmeldedaten empfangen? Die folgende Website kann das bestätigen.");
        Text(origin, 18, "#FFFFFF", true);
        Text("Die Website sieht deine IP-Adresse und den Zeitpunkt. Es werden keine Kontodaten gesendet. Eine Bestätigung gilt auf diesem Gerät höchstens 24 Stunden.");
        ActionButton("Website prüfen", () => response.TrySetResult(true), true);
        ActionButton("Abbrechen", Finish);
        return WaitAsync(response, ct);
    }

    private Task<PasswordVaultEntry> SelectAsync(AutofillRequest form, IReadOnlyList<PasswordVaultEntry> matches,
        CancellationToken ct)
    {
        var response = new TaskCompletionSource<PasswordVaultEntry>(TaskCreationOptions.RunContinuationsAsynchronously);
        Header("Konto auswählen", form.IsOtp ? "Aktuellen Authenticator-Code einsetzen" : "Anmeldedaten ausfüllen");
        foreach (var item in matches.OrderBy(p => p.Label).ThenBy(p => p.Username))
            ActionButton($"{item.Label}\n{item.Username}", () => response.TrySetResult(item));
        ActionButton("Abbrechen", Finish);
        return WaitAsync(response, ct);
    }
}
