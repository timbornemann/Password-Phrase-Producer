using Microsoft.Extensions.DependencyInjection;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Views.Controls;

namespace Password_Phrase_Producer.Views.Dialogs;

/// <summary>
/// An inline modal keeps its owner's navigation and draft intact. Selecting a
/// link and releasing an existing link are separate authenticated operations.
/// </summary>
public partial class LinkedTotpDialog : ContentView
{
    private CancellationTokenSource? _request;
    private CancellationTokenRegistration _registration;
    private LinkedTotpService? _service;
    private PasswordVaultEntry? _target;
    private CancellationToken _session;
    private readonly List<VisualElement> _blocked = [];
    private Action<LinkedTotpAccount>? _onSelected;
    private IReadOnlyList<LinkedTotpAccount> _accounts = [];
    private LinkedTotpRow? _row;

    public LinkedTotpDialog() => InitializeComponent();

    internal void Pick(Action<LinkedTotpAccount> onSelected) => Open(null, onSelected);
    internal void Release(LinkedTotpRow row) => Open(row, null);

    private void Open(LinkedTotpRow? row, Action<LinkedTotpAccount>? onSelected)
    {
        if (_request is not null || Parent is not Grid parent) return;
        var service = Handler?.MauiContext?.Services.GetService<LinkedTotpService>()
            ?? Application.Current?.Handler?.MauiContext?.Services.GetService<LinkedTotpService>();
        if (service is null) return;
        var session = service.SessionToken;
        var binding = row?.BindingToken ?? CancellationToken.None;
        if (session.IsCancellationRequested || binding.IsCancellationRequested) return;

        _service = service;
        _session = session;
        _row = row;
        _target = row?.Entry;
        _onSelected = onSelected;
        foreach (var child in parent.Children.OfType<VisualElement>())
        {
            if (child == this || !child.IsEnabled) continue;
            _blocked.Add(child);
            child.IsEnabled = false;
        }

        Heading.Text = "Authenticator";
        Purpose.Text = row is null
            ? "Bestätige deinen Zugriff, um ein vorhandenes Authenticator-Konto auszuwählen."
            : "Bestätige deinen Zugriff, um den 2FA-Code für diesen Eintrag anzuzeigen und zu kopieren.";
        Submit.Text = row is null ? "Konten anzeigen" : "Freigeben und kopieren";
        Card.VerticalOptions = LayoutOptions.Center;
        // The confirmation ScrollView otherwise claims the entire available height.
        Card.MaximumHeightRequest = 336;
        Confirmation.IsVisible = true;
        PickerPanel.IsVisible = false;
        IsVisible = true;

        var request = _request = CancellationTokenSource.CreateLinkedTokenSource(session, binding);
        _registration = request.Token.Register(() => MainThread.BeginInvokeOnMainThread(() =>
        {
            if (_request == request) Cancel();
        }));
        if (_request == request) _ = AuthenticateAsync(service, request, null);
    }

    private void OnSubmit(object? sender, EventArgs e)
    {
        if (_request is not { } request || !PasswordForm.IsVisible || Working.IsRunning) return;
        var password = Password.Text;
        if (string.IsNullOrWhiteSpace(password))
        {
            ShowPassword("Bitte gib dein Authenticator-Passwort ein.");
            return;
        }

        Password.Text = string.Empty;
        if (_service is null) { Cancel(); return; }
        _ = AuthenticateAsync(_service, request, password);
    }

    private async Task AuthenticateAsync(LinkedTotpService service, CancellationTokenSource request, string? password)
    {
        var token = request.Token;
        var row = _row;
        var entry = _target;
        var biometric = password is null;
        Problem.IsVisible = PasswordForm.IsVisible = false;
        Working.IsRunning = Working.IsVisible = true;
        try
        {
            if (biometric && !await service.CanUseBiometricsAsync(token))
            {
                if (!token.IsCancellationRequested) ShowPassword();
                return;
            }

            token.ThrowIfCancellationRequested();
            if (_onSelected is not null)
            {
                var accounts = await service.GetAccountsAsync(password, token);
                token.ThrowIfCancellationRequested();
                if (accounts is not null)
                {
                    ShowPicker(accounts);
                    return;
                }
            }
            else if (row is not null && row.Entry == entry && entry?.AuthenticatorEntryId is not null)
            {
                if (await service.ReleaseAsync(entry, password, token))
                {
                    token.ThrowIfCancellationRequested();
                    Close(accepted: true);
                    await row.CopyCurrentAsync();
                    return;
                }
            }
            else { Cancel(); return; }

            if (!token.IsCancellationRequested)
                ShowPassword(biometric
                    ? "Biometrie nicht bestätigt. Bitte verwende dein Authenticator-Passwort."
                    : "Das Authenticator-Passwort ist falsch. Bitte versuche es erneut.");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (LinkedTotpException ex)
        {
            if (!token.IsCancellationRequested) ShowError(ex.Message);
        }
        catch (Exception)
        {
            if (token.IsCancellationRequested) return;
            if (biometric) ShowPassword("Die Biometrie ist nicht verfügbar. Verwende dein Authenticator-Passwort.");
            else ShowError("Der Authenticator konnte nicht geöffnet werden. Bitte versuche es erneut.");
        }
        finally
        {
            if (_request == request) Working.IsRunning = Working.IsVisible = false;
        }
    }

    private void ShowPassword(string? message = null)
    {
        Problem.Text = message;
        Problem.IsVisible = message is not null;
        PasswordForm.IsVisible = true;
        Password.Focus();
    }

    private void ShowError(string message)
    {
        Problem.Text = message;
        Problem.IsVisible = true;
        PasswordForm.IsVisible = false;
    }

    private void ShowPicker(IReadOnlyList<LinkedTotpAccount> accounts)
    {
        if (accounts.Count == 0)
        {
            ShowError("Es gibt noch keine Konten. Füge zuerst ein Konto im Authenticator hinzu.");
            return;
        }

        _accounts = accounts;
        Heading.Text = "Konto auswählen";
        Confirmation.IsVisible = false;
        Card.MaximumHeightRequest = double.PositiveInfinity;
        Card.VerticalOptions = LayoutOptions.Fill;
        PickerPanel.IsVisible = true;
        Accounts.ItemsSource = _accounts;
    }

    private void OnSearchChanged(object? sender, TextChangedEventArgs e)
    {
        if (!PickerPanel.IsVisible) return;
        var query = e.NewTextValue?.Trim() ?? string.Empty;
        bool Match(string? value) => value?.Contains(query, StringComparison.CurrentCultureIgnoreCase) == true;
        Accounts.ItemsSource = query.Length == 0 ? _accounts : _accounts
            .Where(item => Match(item.Issuer) || Match(item.AccountName) || Match(item.Category)).ToArray();
    }

    private void OnAccountSelected(object? sender, SelectionChangedEventArgs e)
    {
        if (_request is not { IsCancellationRequested: false } || _onSelected is not { } selected ||
            e.CurrentSelection.FirstOrDefault() is not LinkedTotpAccount account) return;
        Close(accepted: true);
        selected(account);
    }

    private void OnCancel(object? sender, EventArgs e) => Cancel();

    internal bool Cancel() => Close(accepted: false);

    private bool Close(bool accepted)
    {
        if (_request is not { } request) return false;
        _request = null;
        _registration.Dispose();
        request.Cancel();
        request.Dispose();
        // A grant can finish on a worker while the user presses Back on the UI
        // thread. Discard that grant without touching a later vault session.
        if (!accepted && !_session.IsCancellationRequested && _target is not null)
            _service?.Revoke(_target);
        Password.Text = string.Empty;
        Problem.Text = string.Empty;
        PickerPanel.IsVisible = false;
        Accounts.SelectedItem = null;
        Accounts.ItemsSource = null;
        Search.Text = string.Empty;
        _accounts = [];
        _onSelected = null;
        _service = null;
        _session = default;
        _target = null;
        _row = null;
        Working.IsRunning = Working.IsVisible = false;
        IsVisible = false;
        foreach (var child in _blocked) child.IsEnabled = true;
        _blocked.Clear();
        return true;
    }
}
