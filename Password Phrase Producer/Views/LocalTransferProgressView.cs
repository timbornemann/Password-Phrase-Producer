using Microsoft.Maui.Controls;
using Microsoft.Maui.Controls.Shapes;
using Microsoft.Maui.Devices;
using Microsoft.Maui.Graphics;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Views.Controls;

namespace Password_Phrase_Producer.Views;

internal sealed class LocalTransferProgressView : ContentView, ILocalTransferProgress
{
    private static readonly Color Input = Color.FromArgb("#20272E");
    private static readonly Color Primary = Color.FromArgb("#536D81");
    private static readonly Color SecondaryText = Color.FromArgb("#9EAAB5");

    private readonly Label _step = new() { FontSize = 13, TextColor = SecondaryText, IsVisible = false };
    private readonly Label _vault = new()
    {
        FontSize = 20, FontAttributes = FontAttributes.Bold, TextColor = Colors.White, IsVisible = false
    };
    private readonly ActivityIndicator _spinner = new()
    {
        Color = Color.FromArgb("#A9BBC9"), HorizontalOptions = LayoutOptions.Center,
        WidthRequest = 44, HeightRequest = 44
    };
    private readonly Label _message = new() { FontSize = 14, TextColor = SecondaryText };
    private readonly Border _senderNotice = new()
    {
        AutomationId = "LocalTransferSenderNotice", IsVisible = false,
        BackgroundColor = Color.FromArgb("#1C2A34"), Stroke = new SolidColorBrush(Primary),
        StrokeShape = new RoundRectangle { CornerRadius = 6 }, Padding = 16,
        Content = new VerticalStackLayout
        {
            Spacing = 8,
            Children =
            {
                new Label { Text = "Jetzt am Sender bestätigen", TextColor = Colors.White,
                    FontAttributes = FontAttributes.Bold, FontSize = 18 },
                new Label { Text = "Wechsle zum sendenden Gerät und tippe dort auf „Freigeben“. " +
                    "Der Empfang startet danach automatisch.", TextColor = Color.FromArgb("#DDE2E6"),
                    FontSize = 15, LineBreakMode = LineBreakMode.WordWrap }
            }
        }
    };
    private readonly Label _error = new() { FontSize = 13, TextColor = Color.FromArgb("#E88B91") };
    private readonly Entry _password = PasswordField("LocalTransferPassword");
    private readonly Entry _confirmation = PasswordField("LocalTransferConfirmation");
    private readonly PasswordStrengthMeter _strength = new();
    private readonly Button _submit = new()
    {
        AutomationId = "LocalTransferSubmit", BackgroundColor = Primary, TextColor = Colors.White,
        FontAttributes = FontAttributes.Bold, CornerRadius = 4, HeightRequest = 44
    };
    private readonly Button _biometrics = new()
    {
        AutomationId = "LocalTransferBiometrics", BackgroundColor = Input, TextColor = Colors.White,
        Text = DeviceInfo.Platform == DevicePlatform.WinUI ? "Mit Windows Hello entsperren" : "Mit Biometrie entsperren",
        BorderColor = Primary, BorderWidth = 1, CornerRadius = 4, HeightRequest = 44
    };
    private readonly Button _cancel = new()
    {
        AutomationId = "LocalTransferCancel", Text = "Abbrechen", BackgroundColor = Input,
        TextColor = Colors.White, CornerRadius = 4, HeightRequest = 44
    };
    private readonly VerticalStackLayout _form;
    private TaskCompletionSource<LocalTransferInput>? _pending;
    private bool _setup;

    public LocalTransferProgressView(bool sending, Action cancel)
    {
        BackgroundColor = Color.FromArgb("#0D1013");
        _confirmation.Placeholder = "Master-Passwort wiederholen";
        _password.TextChanged += (_, e) =>
        {
            if (_setup) _strength.Password = e.NewTextValue;
        };
        _password.Completed += (_, _) =>
        {
            if (_setup) _confirmation.Focus();
            else SubmitPassword();
        };
        _confirmation.Completed += (_, _) => SubmitPassword();
        _submit.Clicked += (_, _) => SubmitPassword();
        _biometrics.Clicked += (_, _) =>
        {
            if (_biometrics.IsVisible) Complete(new LocalTransferInput(null, UseBiometrics: true));
        };
        _cancel.Clicked += (_, _) =>
        {
            _cancel.IsEnabled = false;
            cancel();
        };

        var heading = new VerticalStackLayout
        {
            Spacing = 6,
            Children =
            {
                new Label { Text = sending ? "Senden" : "Empfangen", FontSize = 28, TextColor = Colors.White,
                    FontAttributes = FontAttributes.Bold, Margin = new Thickness(0, 0, 0, 8) },
                _step, _vault
            }
        };
        _form = new VerticalStackLayout
        {
            Spacing = 12, IsVisible = false,
            Children = { _biometrics, _password, _strength, _confirmation, _error, _submit }
        };
        var body = new ScrollView
        {
            Content = new VerticalStackLayout { Spacing = 16, Children = { _senderNotice, _spinner, _message, _form } }
        };
        var layout = new Grid
        {
            Padding = new Thickness(24, 30, 24, 20), RowSpacing = 18, MaximumWidthRequest = 480,
            RowDefinitions =
            {
                new RowDefinition(GridLength.Auto),
                new RowDefinition(GridLength.Star),
                new RowDefinition(GridLength.Auto)
            }
        };
        layout.Add(heading);
        layout.Add(body, 0, 1);
        layout.Add(_cancel, 0, 2);
        Content = layout;
    }

    public void ShowBusy(string message, bool canCancel = true)
    {
        _senderNotice.IsVisible = false;
        _message.Text = message;
        _message.HorizontalTextAlignment = TextAlignment.Center;
        _spinner.IsVisible = _spinner.IsRunning = true;
        _cancel.IsEnabled = canCancel;
    }

    internal void ShowWaitingForSender()
    {
        ShowBusy("Warte auf Freigabe …");
        _senderNotice.IsVisible = true;
    }

    public void ShowStep(string vaultName, int step, int total)
    {
        _step.Text = $"Schritt {step} von {total}";
        _vault.Text = vaultName;
        _step.IsVisible = _vault.IsVisible = true;
    }

    public void ClearStep()
    {
        _step.IsVisible = _vault.IsVisible = false;
        _step.Text = _vault.Text = string.Empty;
    }

    public async Task<LocalTransferInput> PromptAsync(bool setup, bool allowBiometrics, string? error, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (_pending is not null) throw new InvalidOperationException("Eine Eingabe steht bereits aus.");

        var pending = new TaskCompletionSource<LocalTransferInput>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending = pending;
        try
        {
            using var registration = token.Register(() => pending.TrySetCanceled(token));
            _setup = setup;
            _spinner.IsRunning = _spinner.IsVisible = false;
            _message.HorizontalTextAlignment = TextAlignment.Start;
            _message.Text = setup
                ? "Lege ein neues Master-Passwort für dieses Gerät fest."
                : allowBiometrics ? "Wähle, wie du diesen Tresor entsperren möchtest."
                                  : "Gib dein lokales Master-Passwort ein.";
            _password.Placeholder = setup ? "Neues Master-Passwort" : "Master-Passwort";
            _password.ReturnType = setup ? ReturnType.Next : ReturnType.Go;
            _strength.IsVisible = _confirmation.IsVisible = setup;
            _biometrics.IsVisible = !setup && allowBiometrics;
            _submit.Text = setup ? "Weiter" : "Entsperren";
            ShowError(error);
            _cancel.IsEnabled = true;
            _form.IsEnabled = _form.IsVisible = true;
            if (!allowBiometrics || error is not null) _password.Focus();
            return await pending.Task;
        }
        finally
        {
            _pending = null;
            _form.IsVisible = false;
            _password.Text = _confirmation.Text = string.Empty;
            _strength.Password = null;
            ShowError(null);
        }
    }

    private void SubmitPassword()
    {
        if (_pending is null || _pending.Task.IsCompleted) return;
        var password = _password.Text;
        if (_setup)
        {
            try { NewPasswordPolicy.Validate(password, string.Empty); }
            catch (ArgumentException ex)
            {
                ShowError(ex.Message);
                _password.Focus();
                return;
            }
            if (!string.Equals(password, _confirmation.Text, StringComparison.Ordinal))
            {
                ShowError("Die Passwörter stimmen nicht überein.");
                _confirmation.Focus();
                return;
            }
        }
        else if (string.IsNullOrWhiteSpace(password))
        {
            ShowError("Bitte gib dein Master-Passwort ein.");
            _password.Focus();
            return;
        }
        Complete(new LocalTransferInput(password));
    }

    private void Complete(LocalTransferInput input)
    {
        if (_pending?.TrySetResult(input) == true)
            _form.IsEnabled = false;
    }

    private void ShowError(string? error)
    {
        _error.Text = error;
        _error.IsVisible = !string.IsNullOrWhiteSpace(error);
    }

    private static FramedEntry PasswordField(string id) => new()
    {
        AutomationId = id, IsPassword = true, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false,
        TextColor = Colors.White, PlaceholderColor = Color.FromArgb("#8797A4"), BackgroundColor = Input,
        ReturnType = ReturnType.Go, HeightRequest = 44, FontSize = 14
    };
}
