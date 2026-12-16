using Microsoft.Extensions.DependencyInjection;
using Microsoft.Maui.Dispatching;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;

namespace Password_Phrase_Producer.Views.Controls;

public partial class LinkedTotpRow : ContentView
{
    public static readonly BindableProperty EntryProperty = BindableProperty.Create(
        nameof(Entry), typeof(PasswordVaultEntry), typeof(LinkedTotpRow),
        propertyChanged: (owner, _, _) => ((LinkedTotpRow)owner).BindEntry());

    public PasswordVaultEntry? Entry
    {
        get => (PasswordVaultEntry?)GetValue(EntryProperty);
        set => SetValue(EntryProperty, value);
    }

    public event EventHandler? ReleaseRequested;
    internal CancellationToken BindingToken => _binding?.Token ?? new CancellationToken(true);
    private LinkedTotpService? _service;
    private IDispatcherTimer? _timer;
    private CancellationTokenSource? _binding;
    private long _feedbackUntil;

    public LinkedTotpRow()
    {
        InitializeComponent();
        Loaded += (_, _) => BindEntry();
        Unloaded += (_, _) => Detach();
    }

    // ListView recycles its cells. Never carry a code, subscription or pending
    // copy into a different entry, even if the two entries share a TOTP account.
    private void BindEntry()
    {
        Detach();
        IsVisible = Entry?.AuthenticatorEntryId is not null;
        if (!IsVisible || !IsLoaded) return;
        _service = Handler?.MauiContext?.Services.GetService<LinkedTotpService>()
            ?? Application.Current?.Handler?.MauiContext?.Services.GetService<LinkedTotpService>();
        if (_service is null) return;
        _binding = new CancellationTokenSource();
        _service.Changed += OnChanged;
        Refresh();
    }

    private void Detach()
    {
        if (_service is not null) _service.Changed -= OnChanged;
        _service = null;
        _binding?.Cancel();
        _binding?.Dispose();
        _binding = null;
        ResetCode();
    }

    private void OnChanged(object? sender, EventArgs e)
    {
        if (Dispatcher.IsDispatchRequired) Dispatcher.Dispatch(Refresh);
        else Refresh();
    }

    private void ResetCode()
    {
        _timer?.Stop();
        _feedbackUntil = 0;
        Caption.Text = "2FA";
        ActiveCode.IsVisible = false;
        CodeButton.Text = string.Empty;
        Remaining.Text = string.Empty;
        TimeBar.Progress = 0;
        ReleaseButton.IsVisible = true;
    }

    private void Refresh()
    {
        TotpCode? current;
        try { current = Entry is { } entry ? _service?.GetCode(entry) : null; }
        catch (Exception) { current = null; }
        if (current is null)
        {
            ResetCode();
            return;
        }

        var digits = current.Code;
        if (_feedbackUntil != 0 && Environment.TickCount64 >= _feedbackUntil)
        {
            Caption.Text = "2FA";
            _feedbackUntil = 0;
        }
        CodeButton.Text = digits.Insert(digits.Length / 2, " ");
        Remaining.Text = $"{current.RemainingSeconds} s";
        TimeBar.Progress = (double)current.RemainingSeconds / current.Period;
        ReleaseButton.IsVisible = false;
        ActiveCode.IsVisible = true;
        if (_timer is null)
        {
            _timer = Dispatcher.CreateTimer();
            _timer.Interval = TimeSpan.FromMilliseconds(500);
            _timer.Tick += (_, _) => Refresh();
        }
        if (!_timer.IsRunning) _timer.Start();
    }

    private void OnReleaseClicked(object? sender, EventArgs e)
    {
        if (Entry?.AuthenticatorEntryId is not null) ReleaseRequested?.Invoke(this, EventArgs.Empty);
    }

    private void OnLockClicked(object? sender, EventArgs e)
    {
        if (Entry is { } entry) _service?.Revoke(entry);
        Refresh();
    }

    private async void OnCopyClicked(object? sender, EventArgs e)
        => await CopyCurrentAsync();

    internal async Task CopyCurrentAsync()
    {
        if (_service is not { } service || Entry is not { } entry || _binding is null) return;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(_binding.Token, service.SessionToken);
        var copied = false;
        try
        {
            copied = await service.CopyAsync(entry, lifetime.Token);
        }
        catch (OperationCanceledException) { return; }
        catch (Exception) { /* Report a generic failure without exposing data. */ }
        if (lifetime.IsCancellationRequested || Entry != entry) return;
        Refresh();
        if (!ActiveCode.IsVisible) return;
        Caption.Text = copied ? "Kopiert" : "Fehler";
        _feedbackUntil = Environment.TickCount64 + 1800;
    }
}
