using Camera.MAUI;
using Camera.MAUI.ZXingHelper;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Graphics;
using Password_Phrase_Producer.PasswordGenerationTechniques.DicewareTechnique;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Qr;
using Password_Phrase_Producer.Views.Controls;
using System.Net.Sockets;
using System.Security.Authentication;
using ZXing.Common;
using ZXing.QrCode;
using static Password_Phrase_Producer.Views.DeviceForm;

namespace Password_Phrase_Producer.Views;

internal static class DeviceForm
{
    internal static readonly Color Subtle = Color.FromArgb("#AEBCC8");
    internal static readonly Color Panel = Color.FromArgb("#20272E");
    internal static readonly Color Focused = Color.FromArgb("#436884");

    internal static Label Caption(string text, double size = 14, bool strong = false) => new()
    {
        Text = text, FontSize = size, TextColor = strong ? Colors.White : Subtle,
        FontAttributes = strong ? FontAttributes.Bold : FontAttributes.None, LineBreakMode = LineBreakMode.WordWrap
    };

    internal static Button ActionButton(string text, Action action, bool primary = false)
    {
        var button = new Button
        {
            Text = text, TextColor = Colors.White, MinimumHeightRequest = 46, CornerRadius = 6,
            BackgroundColor = primary ? Focused : Panel, LineBreakMode = LineBreakMode.WordWrap,
            Padding = new Thickness(12, 10)
        };
        button.Clicked += (_, _) => action();
        return button;
    }

    internal static ScrollView Form(VerticalStackLayout content)
    {
        content.MaximumWidthRequest = 580;
        content.Padding = new Thickness(22, 30);
        content.Spacing = 14;
        return new ScrollView { Content = content };
    }

    internal static string ConnectionError(Exception error) => error switch
    {
        SocketException => "Keine Verbindung möglich. Prüfe WLAN, IP-Adresse, Port und Firewall.",
        InvalidDataException invalid when invalid.Message == LocalTransferTicket.UnsupportedVersion =>
            LocalTransferTicket.UnsupportedVersion,
        AuthenticationException => "Sitzungswörter, QR-Code oder Geräteidentität stimmen nicht überein. " +
            "Starte eine neue Verbindung und vergleiche die Angaben auf beiden Geräten.",
        IOException => "Die Verbindung wurde unterbrochen. Verbinde die Geräte erneut.",
        OperationCanceledException => "Die Verbindung wurde beendet oder ist abgelaufen.",
        _ => "Die Verbindung konnte nicht hergestellt werden. Prüfe, ob beide Geräte dieselbe App-Version verwenden."
    };
}

internal sealed class DeviceSyncPage : ContentPage, IDeviceSessionView
{
    private readonly bool _host;
    private readonly LocalTransferActivity _activity;
    private readonly LocalTransferVaults _vaults;
    private readonly SyncWorkspace _workspace;
    private readonly LocalTransferProgressView _progress;
    private CancellationTokenSource? _active;
    private bool _started;
    private bool _saving;
    private DateTimeOffset _deadline;

    internal DeviceSyncPage(bool host, SyncWorkspace workspace, LocalTransferActivity activity, LocalTransferVaults vaults)
    {
        _host = host;
        _activity = activity;
        _vaults = vaults;
        _workspace = workspace;
        _progress = new LocalTransferProgressView(Cancel);
        Title = "Geräteabgleich";
        Shell.SetNavBarIsVisible(this, false);
        BackgroundColor = Color.FromArgb("#0D1013");
        Content = _progress;
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        if (_started) return;
        _started = true;
        _active = _activity.Begin();
        _ = RunAsync(_active);
    }

    private void Cancel()
    {
        if (!_saving) _active?.Cancel();
    }

    protected override bool OnBackButtonPressed()
    {
        Cancel();
        return true;
    }

    protected override void OnDisappearing()
    {
        _active?.Cancel();
        base.OnDisappearing();
    }

    private async Task RunAsync(CancellationTokenSource activity)
    {
        var token = activity.Token;
        var session = new DeviceSession(_workspace, this);
        var title = "Abgleich abgeschlossen";
        var detail = "Beide Geräte haben den gemeinsamen Stand gespeichert und bestätigt.";
        try
        {
            try
            {
                await using var channel = _host ? await HostAsync(token) : await JoinAsync(token);
                _deadline = DateTimeOffset.UtcNow.Add(DeviceSession.ReviewLimit);
                await session.RunAsync(channel, token);
            }
            catch (Exception ex)
            {
                title = session.Saved ? "Abschluss noch offen" : "Abgleich unterbrochen";
                detail = ex is InvalidOperationException or InvalidDataException && !string.IsNullOrWhiteSpace(ex.Message)
                    ? ex.Message : ConnectionError(ex);
                if (session.Approved)
                    detail += (session.Saved
                        ? "\n\nDieses Gerät hat seinen Stand gespeichert. Die gegenseitige Bestätigung steht noch aus."
                        : "\n\nDie bestätigte Auswahl wurde vorgemerkt.") +
                        " Verbinde dieselben Geräte erneut, um den Stand zu prüfen und fortzufahren.";
            }
            finally
            {
                _saving = false;
                _vaults.Dispose();
            }
            if (token.IsCancellationRequested) return;
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Content = Form(new VerticalStackLayout
            {
                Children = { Caption(title, 24, true), Caption(detail, 16),
                    ActionButton("Schließen", () => done.TrySetResult(), true) }
            });
            await done.Task.WaitAsync(token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            Content = null;
            _active = null;
            _activity.End(activity);
            if (Navigation.ModalStack.LastOrDefault() == this)
                await Navigation.PopModalAsync();
        }
    }

    private async Task<DeviceChannel> HostAsync(CancellationToken token)
    {
        Status("Suche die lokale Netzwerkadresse …");
        var addresses = await Task.Run(LocalTransferAddresses.Find, token);
        if (addresses.Count == 0)
            throw new InvalidOperationException("Keine private LAN-Adresse gefunden. " +
                "Verbinde beide Geräte mit demselben lokalen Netzwerk.");
        var address = addresses[0];
        if (addresses.Count > 1)
        {
            var selection = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var menu = new VerticalStackLayout
            {
                Children = { Caption("Netzwerk wählen", 24, true),
                    Caption("Wähle die IP-Adresse des Netzwerks, mit dem auch dein anderes Gerät verbunden ist.") }
            };
            foreach (var (candidate, index) in addresses.Select((ip, index) => (ip, index)))
                menu.Add(ActionButton(candidate.ToString(), () => selection.TrySetResult(index)));
            menu.Add(ActionButton("Abbrechen", Cancel));
            Content = Form(menu);
            address = addresses[await selection.Task.WaitAsync(token)];
        }
        Status("Erstelle die einmalige Einladung …");
        await using var host = await Task.Run(() => LocalTransferProtocol.Host(address,
            AdaptiveDicewareTechnique.GenerateSessionPhrase(), token), token);
        token.ThrowIfCancellationRequested();

        var matrix = new QRCodeWriter().encode(host.Ticket.ToQrText(), ZXing.BarcodeFormat.QR_CODE, 0, 0);
        var qr = new GraphicsView
        {
            WidthRequest = 250, HeightRequest = 250, HorizontalOptions = LayoutOptions.Center,
            BackgroundColor = Colors.White, Drawable = new TransferQrDrawable(matrix)
        };
        var words = Caption(host.Ticket.Phrase, 18, true);
        var countdown = Caption("");
        Content = Form(new VerticalStackLayout
        {
            Children =
            {
                Caption("Verbindung erstellen", 25, true),
                Caption("Öffne auf deinem anderen Gerät „Verbindung beitreten“. Scanne den Code oder gib dort " +
                    "die folgenden Angaben ein. Bestätige anschließend auf beiden Geräten."),
                countdown, qr, Caption("Zeige den QR-Code und die Wörter nur deinem eigenen Gerät.", 13),
                Caption("IP-Adresse und Port"), Caption($"{host.Ticket.Address}   ·   {host.Ticket.Port}", 18, true),
                Caption("Sechs Sitzungswörter"), words, ActionButton("Abbrechen", Cancel)
            }
        });
        var accept = host.AcceptAsync();
        bool Tick()
        {
            if (token.IsCancellationRequested || accept.IsCompleted) return false;
            var remaining = host.ExpiresAt - DateTimeOffset.UtcNow;
            countdown.Text = remaining > TimeSpan.Zero
                ? $"Einladung noch {remaining.Minutes:00}:{remaining.Seconds:00} gültig"
                : "Einladung abgelaufen";
            return remaining > TimeSpan.Zero;
        }
        if (Tick()) Dispatcher.StartTimer(TimeSpan.FromSeconds(1), Tick);
        try { return await accept; }
        finally
        {
            words.Text = "";
            qr.Drawable = null;
            qr.Invalidate();
        }
    }

    private async Task<DeviceChannel> JoinAsync(CancellationToken token)
    {
        var form = new DeviceJoinView(token, Cancel);
        Content = form;
        return await form.JoinAsync();
    }

    public void Status(string message, bool waiting = false, bool saving = false)
    {
        _saving = saving;
        if (Content != _progress) Content = _progress;
        _progress.IsVisible = true;
        if (waiting) _progress.ShowWaiting(message);
        else _progress.ShowBusy(message, !saving);
    }

    public async Task<bool> AllowAsync(string peer, string verification, CancellationToken token)
    {
        var response = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Content = Form(new VerticalStackLayout
        {
            Children =
            {
                Caption("Verbindung freigeben?", 24, true),
                Caption($"Anderes Gerät · {peer}", 18, true),
                Caption("Vergleiche den Prüfcode auf beiden Geräten. Gib die Verbindung nur frei, " +
                    "wenn die Codes übereinstimmen und du den Abgleich selbst gestartet hast."),
                new Label { Text = verification, FontSize = 34, CharacterSpacing = 5, TextColor = Colors.White,
                    HorizontalTextAlignment = TextAlignment.Center, FontAttributes = FontAttributes.Bold },
                Caption("Beide Geräte tauschen nach dem Entsperren die benötigten Einträge, Papierkörbe und Berichte " +
                    "verschlüsselt aus. Die Auswahl wird auf dem Gerät mit dem QR-Code bestätigt. " +
                    $"Für die Prüfung stehen {DeviceSession.ReviewLimit.TotalMinutes:0} Minuten zur Verfügung."),
                ActionButton("Verbindung freigeben", () => response.TrySetResult(true), true),
                ActionButton("Ablehnen", Cancel)
            }
        });
        return await response.Task.WaitAsync(token);
    }

    public Task<LocalBackupContents> ConfiguredAsync(CancellationToken token) => _vaults.ConfiguredAsync(token);
    public Task PrepareAsync(LocalBackupContents required, CancellationToken token) =>
        _vaults.PrepareAsync(required, _progress, token);
    public Task CreateMissingAsync(CancellationToken token) => _vaults.CreateMissingAsync(token);

    public async Task<bool> UsePeerChoicesAsync(string peer, int count, CancellationToken token)
    {
        var response = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Content = Form(new VerticalStackLayout
        {
            Children =
            {
                Caption("Vorauswahl wiederherstellen?", 24, true),
                Caption($"Nur {peer} hat deine Auswahl vor der Unterbrechung gespeichert. " +
                    (count == 1 ? "Dort ist eine Entscheidung vorgemerkt." :
                        $"Dort sind {count} Entscheidungen vorgemerkt."), 16),
                Caption("Die Vorschau übernimmt nur Entscheidungen zu unveränderten Fassungen. " +
                    "Du kannst jede Auswahl ändern. Beide Geräte speichern erst nach deiner Bestätigung."),
                ActionButton("Mit Vorauswahl prüfen", () => response.TrySetResult(true), true),
                ActionButton("Ohne Vorauswahl prüfen", () => response.TrySetResult(false)),
                ActionButton("Abbrechen", Cancel)
            }
        });
        return await response.Task.WaitAsync(token);
    }

    public async Task<Dictionary<string, MergeChoice>?> ReviewAsync(MergePreview preview, string host,
        string peer, bool resuming, CancellationToken token)
    {
        var review = new DeviceReviewView(preview, host, peer, resuming, _deadline);
        Content = review;
        var result = await review.Choice.WaitAsync(token);
        if (result == null) Cancel();
        return result;
    }

    private sealed class TransferQrDrawable(BitMatrix matrix) : IDrawable
    {
        public void Draw(ICanvas canvas, RectF dirtyRect)
        {
            canvas.FillColor = Colors.White;
            canvas.FillRectangle(dirtyRect);
            var modules = Math.Max(matrix.Width, matrix.Height) + 8;
            var size = MathF.Min(dirtyRect.Width, dirtyRect.Height) / modules;
            var left = (dirtyRect.Width - size * modules) / 2 + 4 * size;
            var top = (dirtyRect.Height - size * modules) / 2 + 4 * size;
            canvas.FillColor = Colors.Black;
            for (var y = 0; y < matrix.Height; y++)
                for (var x = 0; x < matrix.Width; x++)
                    if (matrix[x, y]) canvas.FillRectangle(left + x * size, top + y * size, size + .15f, size + .15f);
        }
    }
}

internal sealed class DeviceJoinView : ContentView
{
    private readonly TaskCompletionSource<DeviceChannel> _result =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationToken _token;
    private readonly Entry _address = Field("192.168.1.10");
    private readonly Entry _port = Field("Port");
    private readonly Entry _phrase = Field("Sechs Wörter");
    private readonly Label _status = Caption("Scanne den QR-Code des anderen Geräts oder gib die Angaben von dort ein.");
    private readonly CameraView _camera = new() { HeightRequest = 270, IsVisible = false };
    private readonly VerticalStackLayout _fields;
    private bool _busy;
    private bool _scanHandled;
    private bool _starting;

    internal DeviceJoinView(CancellationToken token, Action cancel)
    {
        _token = token;
        _port.Keyboard = Keyboard.Numeric;
        _phrase.AutomationId = "LocalTransferWords";
        _phrase.IsSpellCheckEnabled = false;
        _phrase.IsTextPredictionEnabled = false;
        _phrase.IsPassword = true;
        _phrase.Completed += async (_, _) => await ConnectAsync();
        _camera.BarCodeDecoder = new CameraQrDecoder();
        _camera.BarCodeDetectionFrameRate = 3;
        _camera.BarCodeDetectionMaxThreads = 2;
        _camera.BarcodeDetected += OnBarcodeDetected;
        _fields = new VerticalStackLayout
        {
            Spacing = 12,
            Children =
            {
                ActionButton("QR-Code scannen", async () => await StartCameraAsync()), _camera,
                Caption("IP-Adresse"), _address, Caption("Port"), _port, Caption("Sitzungswörter"), _phrase,
                ActionButton("Verbinden", async () => await ConnectAsync(), true)
            }
        };
        Content = Form(new VerticalStackLayout
        {
            Children = { Caption("Verbindung beitreten", 25, true), _status, _fields, ActionButton("Abbrechen", cancel) }
        });
    }

    internal async Task<DeviceChannel> JoinAsync()
    {
        using var registration = _token.Register(() => _result.TrySetCanceled(_token));
        try { return await _result.Task; }
        finally
        {
            _phrase.Text = string.Empty;
            _camera.BarcodeDetected -= OnBarcodeDetected;
            if (_camera.IsVisible) await StopCameraAsync();
        }
    }

    private static Entry Field(string placeholder) => new FramedEntry
    {
        Placeholder = placeholder,
        BackgroundColor = Color.FromArgb("#20272E"),
        TextColor = Colors.White,
        PlaceholderColor = Color.FromArgb("#8797A4"),
        HeightRequest = 44
    };

    private async Task StartCameraAsync()
    {
        if (_busy || _starting || _token.IsCancellationRequested) return;
        _starting = true;
        _scanHandled = false;
        try
        {
            var permission = await Permissions.RequestAsync<Permissions.Camera>();
            if (_token.IsCancellationRequested || _busy) return;
            if (permission != PermissionStatus.Granted)
                throw new InvalidOperationException("Kamerazugriff fehlt. IP und Wörter können manuell eingegeben werden.");
            _camera.IsVisible = true;
            if (_camera.Cameras.Count == 0)
            {
                var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                void Loaded(object? sender, EventArgs args) => ready.TrySetResult();
                _camera.CamerasLoaded += Loaded;
                try { await Task.WhenAny(ready.Task, Task.Delay(5000)); }
                finally { _camera.CamerasLoaded -= Loaded; }
            }
            if (_token.IsCancellationRequested || _busy) return;
            var camera = _camera.Cameras.FirstOrDefault();
            if (camera is null) throw new InvalidOperationException("Keine Kamera gefunden.");
            _camera.Camera = camera;
            if (await _camera.StartCameraAsync(default) != CameraResult.Success)
                throw new InvalidOperationException("Kamera konnte nicht gestartet werden.");
            if (_token.IsCancellationRequested || _busy)
            {
                await StopCameraAsync();
                return;
            }
            _camera.BarCodeDetectionEnabled = true;
            _status.Text = "QR-Code scannen …";
        }
        catch (Exception ex)
        {
            await StopCameraAsync();
            _status.Text = ex is InvalidOperationException ? ex.Message : "Kamera nicht verfügbar. Verwende die manuelle Eingabe.";
        }
        finally { _starting = false; }
    }

    private void OnBarcodeDetected(object? sender, BarcodeEventArgs args)
    {
        var text = args.Result?.Select(result => result.Text)
            .FirstOrDefault(value => value?.StartsWith(LocalTransferTicket.FamilyPrefix, StringComparison.Ordinal) == true);
        if (text is null) return;
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            if (_busy || _token.IsCancellationRequested || _scanHandled || !_camera.IsVisible) return;
            _scanHandled = true;
            try
            {
                var ticket = LocalTransferTicket.ParseQrText(text);
                _address.Text = ticket.Address.ToString();
                _port.Text = ticket.Port.ToString();
                await ConnectAsync(ticket);
            }
            catch (InvalidDataException ex)
            {
                _status.Text = ex.Message;
                await StopCameraAsync();
                _scanHandled = false;
            }
        });
    }

    private async Task StopCameraAsync()
    {
        _camera.BarCodeDetectionEnabled = false;
        try { await _camera.StopCameraAsync(); }
        catch { /* Camera may already be stopped during page teardown. */ }
        _camera.IsVisible = false;
    }

    private async Task ConnectAsync(LocalTransferTicket? ticket = null)
    {
        if (_busy || _token.IsCancellationRequested) return;
        _busy = true;
        try
        {
            ticket ??= LocalTransferTicket.ParseManual(_address.Text, _port.Text, _phrase.Text);
            _phrase.Unfocus();
            _phrase.Text = "";
            if (_camera.IsVisible) await StopCameraAsync();
            _token.ThrowIfCancellationRequested();
            _fields.IsVisible = false;
            _status.Text = "Stelle die verschlüsselte Verbindung her …";
            var channel = await LocalTransferProtocol.JoinAsync(ticket, _token);
            if (!_result.TrySetResult(channel)) await channel.DisposeAsync();
        }
        catch (OperationCanceledException) when (_token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            _status.Text = ex is InvalidDataException ? ex.Message : ConnectionError(ex);
            _fields.IsVisible = true;
            _busy = false;
        }
    }
}
