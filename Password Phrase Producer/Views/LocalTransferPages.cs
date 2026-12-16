using Camera.MAUI;
using Camera.MAUI.ZXingHelper;
using CommunityToolkit.Maui.Views;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Graphics;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Qr;
using Password_Phrase_Producer.Views.Controls;
using Password_Phrase_Producer.Views.Dialogs;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using ZXing;
using ZXing.Common;
using ZXing.QrCode;

namespace Password_Phrase_Producer.Views;

internal sealed record LocalReceivedBackup(byte[] Bytes, string Phrase);

internal abstract class LocalTransferPage : ContentPage
{
    private readonly CancellationTokenSource _activity;
    private bool _importing;

    protected LocalTransferPage(bool sending, CancellationTokenSource activity)
    {
        _activity = activity;
        Token = activity.Token;
        Title = "Lokaler Transfer";
        BackgroundColor = Color.FromArgb("#0D1013");
        Progress = new LocalTransferProgressView(sending, Cancel);
    }

    internal CancellationToken Token { get; }
    internal LocalTransferProgressView Progress { get; }

    internal async Task<object?> ShowTransferPopupAsync(Popup popup, CancellationToken token)
    {
        if (token.IsCancellationRequested) return null;
        var result = this.ShowPopupAsync(popup);
        try
        {
            var choice = await result.WaitAsync(token);
            return token.IsCancellationRequested ? null : choice;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // End the dialog as well as the wait when the app locks or the session expires.
            if (!result.IsCompleted && popup.Handler is not null)
                await popup.CloseAsync(null);
            return null;
        }
    }

    internal void BeginImport()
    {
        // Once we start writing stores the user can no longer safely cancel the merge.
        _importing = true;
        Progress.ShowBusy("Führe Tresore zusammen …", canCancel: false);
    }

    protected void Cancel()
    {
        if (!_importing && !Token.IsCancellationRequested)
            _activity.Cancel();
    }

    protected override bool OnBackButtonPressed()
    {
        Cancel();
        return true;
    }

    protected override void OnDisappearing()
    {
        if (!Token.IsCancellationRequested) _activity.Cancel();
        base.OnDisappearing();
    }
}

internal sealed class LocalSendPage : LocalTransferPage
{
    private readonly Label _endpoint = new() { FontSize = 18, TextColor = Colors.White };
    private readonly Label _code = new() { FontSize = 18, TextColor = Colors.White };
    private readonly Label _countdown = new() { FontSize = 13, TextColor = Color.FromArgb("#9EAAB5") };
    private readonly Label _status = new() { FontSize = 13, TextColor = Color.FromArgb("#9EAAB5") };
    private readonly GraphicsView _qr = new() { HeightRequest = 250, WidthRequest = 250,
        BackgroundColor = Colors.White, HorizontalOptions = LayoutOptions.Center };
    private bool _declined;

    internal LocalSendPage(CancellationTokenSource activity) : base(true, activity)
    {
        Progress.ShowBusy("Suche lokale Netzwerkadresse …");
        Content = Progress;
    }

    internal async Task SendAsync(IPAddress address, string phrase, byte[] backup)
    {
        Progress.ShowBusy("Starte verschlüsselte Übertragung …");
        using var approval = CancellationTokenSource.CreateLinkedTokenSource(Token);
        var approvalToken = approval.Token;
        await using var session = await Task.Run(() =>
            LocalTransferProtocol.StartSend(address, phrase, backup, () => ApproveAsync(approvalToken), Token), Token);
        Token.ThrowIfCancellationRequested();
        _endpoint.Text = $"{session.Ticket.Address}:{session.Ticket.Port}";
        _code.Text = phrase;
        var matrix = new QRCodeWriter().encode(session.Ticket.ToQrText(), ZXing.BarcodeFormat.QR_CODE, 0, 0);
        _qr.Drawable = new TransferQrDrawable(matrix);
        _status.Text = "Verbinde das andere Gerät. Bestätige die Anfrage anschließend hier mit „Freigeben“.";
        var close = new Button { Text = "Schließen", BackgroundColor = Color.FromArgb("#20272E"),
            TextColor = Colors.White, CornerRadius = 4 };
        close.Clicked += (_, _) => Cancel();
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = new Thickness(24, 30), Spacing = 18,
            Children =
            {
                new Label { Text = "Senden", FontSize = 28, FontAttributes = FontAttributes.Bold,
                    TextColor = Colors.White },
                _status, _countdown,
                _qr,
                new Label { Text = "QR-Code und Wörter nur dem Empfänger zeigen.", FontSize = 12,
                    TextColor = Color.FromArgb("#8797A4"), HorizontalTextAlignment = TextAlignment.Center },
                new Label { Text = "Adresse", FontSize = 12, TextColor = Color.FromArgb("#8797A4") },
                _endpoint,
                new Label { Text = "Sitzungswörter", FontSize = 12, TextColor = Color.FromArgb("#8797A4") },
                _code,
                close
            }
        }};
        Dispatcher.StartTimer(TimeSpan.FromSeconds(1), () =>
        {
            if (Token.IsCancellationRequested || session.Completion.IsCompleted) return false;
            var remaining = session.ExpiresAt - DateTimeOffset.UtcNow;
            _countdown.Text = remaining > TimeSpan.Zero
                ? $"Verbleibend: {remaining.Minutes:00}:{remaining.Seconds:00}"
                : "Sitzung abgelaufen";
            return remaining > TimeSpan.Zero;
        });
        try
        {
            await session.Completion;
            _status.Text = "Verschlüsselte Sicherung übertragen.";
        }
        catch (OperationCanceledException) when (_declined)
        {
            // The protocol sends the rejection to the receiver before closing the session.
            Cancel();
            throw;
        }
        finally
        {
            approval.Cancel();
            _qr.Drawable = null;
            _qr.Invalidate();
            _code.Text = _endpoint.Text = _countdown.Text = string.Empty;
        }
    }

    private Task<bool> ApproveAsync(CancellationToken token) => MainThread.InvokeOnMainThreadAsync(async () =>
    {
        if (token.IsCancellationRequested) return false;
        var popup = new ConfirmationPopup("Transfer freigeben?",
            "Ein Gerät mit deinem Sitzungscode möchte die verschlüsselte Sicherung empfangen. " +
            "Gib sie nur frei, wenn du den Empfang gerade selbst gestartet hast.", "Freigeben", "Ablehnen");
        var choice = await ShowTransferPopupAsync(popup, token);
        if (token.IsCancellationRequested) return false;
        _declined = choice is not true;
        if (!_declined) _status.Text = "Sende verschlüsselte Sicherung …";
        return !_declined;
    });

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

internal sealed class LocalReceivePage : LocalTransferPage
{
    private readonly TaskCompletionSource<LocalReceivedBackup> _result = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Entry _address = Field("192.168.1.10");
    private readonly Entry _port = Field("Port");
    private readonly Entry _phrase = Field("Sechs Wörter");
    private readonly Label _status = new() { FontSize = 13, TextColor = Color.FromArgb("#9EAAB5") };
    private readonly Button _connect = new() { Text = "Empfangen", BackgroundColor = Color.FromArgb("#536D81"),
        TextColor = Colors.White, CornerRadius = 4 };
    private readonly CameraView _camera = new() { HeightRequest = 270, IsVisible = false };
    private readonly ScrollView _connection;
    private bool _busy;
    private bool _scanHandled;
    private Guid? _sessionId;

    internal LocalReceivePage(CancellationTokenSource activity) : base(false, activity)
    {
        _port.Keyboard = Keyboard.Numeric;
        _phrase.AutomationId = "LocalTransferWords";
        _phrase.Completed += async (_, _) => await ConnectAsync();
        _camera.BarCodeDecoder = new CameraQrDecoder();
        _camera.BarCodeDetectionFrameRate = 3;
        _camera.BarCodeDetectionMaxThreads = 2;
        _camera.BarcodeDetected += OnBarcodeDetected;
        var scan = new Button { Text = "QR-Code scannen", BackgroundColor = Color.FromArgb("#20272E"),
            TextColor = Colors.White, CornerRadius = 4 };
        scan.Clicked += async (_, _) => await StartCameraAsync();
        _connect.Clicked += async (_, _) => await ConnectAsync();
        var cancel = new Button { Text = "Abbrechen", BackgroundColor = Colors.Transparent,
            TextColor = Color.FromArgb("#9EAAB5") };
        cancel.Clicked += (_, _) => Cancel();
        _connection = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = new Thickness(24, 30), Spacing = 14,
            Children =
            {
                new Label { Text = "Empfangen", FontSize = 28, FontAttributes = FontAttributes.Bold,
                    TextColor = Colors.White },
                _status, scan, _camera,
                new Label { Text = "IP-Adresse", TextColor = Color.FromArgb("#9EAAB5") }, _address,
                new Label { Text = "Port", TextColor = Color.FromArgb("#9EAAB5") }, _port,
                new Label { Text = "Sitzungswörter", TextColor = Color.FromArgb("#9EAAB5") }, _phrase,
                _connect, cancel
            }
        }};
        Progress.IsVisible = false;
        Content = new Grid { Children = { _connection, Progress } };
    }

    internal async Task<LocalReceivedBackup> WaitForResultAsync()
    {
        using var registration = Token.Register(() => _result.TrySetCanceled(Token));
        return await _result.Task;
    }

    protected override void OnDisappearing()
    {
        _phrase.Text = string.Empty;
        if (_camera.IsVisible) _ = StopCameraAsync();
        base.OnDisappearing();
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
        if (_busy || Token.IsCancellationRequested) return;
        _scanHandled = false;
        try
        {
            var permission = await Permissions.RequestAsync<Permissions.Camera>();
            if (Token.IsCancellationRequested || _busy) return;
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
            if (Token.IsCancellationRequested || _busy) return;
            var camera = _camera.Cameras.FirstOrDefault();
            if (camera is null) throw new InvalidOperationException("Keine Kamera gefunden.");
            _camera.Camera = camera;
            if (await _camera.StartCameraAsync(default) != CameraResult.Success)
                throw new InvalidOperationException("Kamera konnte nicht gestartet werden.");
            if (Token.IsCancellationRequested || _busy)
            {
                await StopCameraAsync();
                return;
            }
            _camera.BarCodeDetectionEnabled = true;
            _status.Text = "QR-Code scannen …";
        }
        catch (Exception ex) { _status.Text = ex.Message; }
    }

    private void OnBarcodeDetected(object? sender, BarcodeEventArgs args)
    {
        var text = args.Result?.Select(result => result.Text)
            .FirstOrDefault(value => value?.StartsWith("ppp-transfer:v1:", StringComparison.Ordinal) == true);
        if (text is null) return;
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            if (_busy || Token.IsCancellationRequested || _scanHandled) return;
            _scanHandled = true;
            try
            {
                var ticket = LocalTransferTicket.ParseQrText(text);
                _address.Text = ticket.Address.ToString();
                _port.Text = ticket.Port.ToString();
                _phrase.Text = ticket.Phrase;
                _sessionId = ticket.SessionId;
                await StopCameraAsync();
                await ConnectAsync();
            }
            catch (Exception ex) { _status.Text = ex.Message; _scanHandled = false; }
        });
    }

    private async Task StopCameraAsync()
    {
        _camera.BarCodeDetectionEnabled = false;
        try { await _camera.StopCameraAsync(); }
        catch { /* Camera may already be stopped during page teardown. */ }
        _camera.IsVisible = false;
    }

    private async Task ConnectAsync()
    {
        if (_busy || Token.IsCancellationRequested) return;
        _busy = true;
        _connect.IsEnabled = false;
        try
        {
            var ticket = LocalTransferTicket.ParseManual(_address.Text, _port.Text, _phrase.Text, _sessionId);
            _phrase.Unfocus();
            if (_camera.IsVisible) await StopCameraAsync();
            Token.ThrowIfCancellationRequested();
            _connection.IsVisible = false;
            Progress.IsVisible = true;
            Progress.ShowBusy("Verbinde verschlüsselt …");
            var status = new Progress<LocalReceiveStage>(stage =>
            {
                if (_result.Task.IsCompleted || !_busy || Token.IsCancellationRequested) return;
                if (stage == LocalReceiveStage.WaitingForApproval) Progress.ShowWaitingForSender();
                else Progress.ShowBusy("Empfange verschlüsselte Sicherung …");
            });
            var bytes = await LocalTransferProtocol.ReceiveAsync(ticket, Token, status);
            _phrase.Text = string.Empty;
            // Keep this modal in place for verification, vault prompts and the import.
            if (!_result.TrySetResult(new LocalReceivedBackup(bytes, ticket.Phrase)))
                CryptographicOperations.ZeroMemory(bytes);
        }
        catch (OperationCanceledException) when (Token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            _status.Text = ex is SocketException ? "Verbindung fehlgeschlagen. IP, Port und Firewall prüfen." :
                ex is InvalidDataException ? ex.Message :
                ex is IOException ? "Die Übertragung wurde unterbrochen." :
                ex is OperationCanceledException ? "Verbindung abgebrochen oder abgelaufen." : ex.Message;
            Progress.IsVisible = false;
            _connection.IsVisible = true;
            _busy = false;
            _connect.IsEnabled = true;
        }
    }
}
