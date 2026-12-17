using Microsoft.Extensions.DependencyInjection;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Views.Dialogs;

// Keep only presentation data in the collection. Old secrets never become binding contexts.
public sealed record ArchiveRow(Guid Id, string Title, string Event, string Origin, string Expiry);

public partial class VaultTrashDialog : ContentView
{
    private readonly List<VisualElement> _blocked = [];
    private CancellationTokenSource? _session;
    private SyncWorkspace? _workspace;
    private VaultKind _kind;
    private Func<Task>? _refresh;
    private Action? _unsubscribe;
    private Microsoft.Maui.Dispatching.IDispatcherTimer? _timer;
    private DateTimeOffset _expiry;
    private string? _fingerprint;
    private ArchiveRow? _selected;
    private RestoreInfo? _preview;

    public VaultTrashDialog() => InitializeComponent();

    internal async Task OpenAsync(VaultKind kind, Func<Task> refresh)
    {
        if (_session != null || Parent is not Grid parent || Handler?.MauiContext?.Services is not { } services) return;
        _kind = kind;
        _refresh = refresh;
        _workspace = services.GetRequiredService<SyncWorkspace>();
        var session = _session = new CancellationTokenSource();
        void Locked(object? sender, EventArgs args) => MainThread.BeginInvokeOnMainThread(() =>
        {
            if (_session == session) Cancel();
        });
        switch (kind)
        {
            case VaultKind.Password:
                var passwords = services.GetRequiredService<PasswordVaultService>();
                passwords.Locked += Locked;
                _unsubscribe = () => passwords.Locked -= Locked;
                break;
            case VaultKind.Data:
                var data = services.GetRequiredService<DataVaultService>();
                data.Locked += Locked;
                _unsubscribe = () => data.Locked -= Locked;
                break;
            case VaultKind.Authenticator:
                var otp = services.GetRequiredService<TotpEncryptionService>();
                otp.Locked += Locked;
                _unsubscribe = () => otp.Locked -= Locked;
                break;
        }
        foreach (var child in parent.Children.OfType<VisualElement>().Where(child => child != this && child.IsEnabled))
        {
            child.IsEnabled = false;
            _blocked.Add(child);
        }
        _timer = Dispatcher.CreateTimer();
        _timer.Interval = TimeSpan.FromSeconds(1);
        _timer.Tick += OnTick;
        _timer.Start();
        IsVisible = true;
        ShowList();
        await RunAsync(LoadAsync);
    }

    private async void OnTick(object? sender, EventArgs e)
    {
        if (_fingerprint == null || _expiry > DateTimeOffset.UtcNow || Loading.IsRunning) return;
        await RunAsync(LoadAsync);
    }

    private async Task RunAsync(Func<CancellationToken, Task> action)
    {
        if (_session is not { } session || Loading.IsRunning) return;
        Loading.IsRunning = true;
        ListPanel.IsEnabled = Review.IsEnabled = false;
        Status.IsVisible = false;
        try { await action(session.Token); }
        catch (OperationCanceledException) { if (session == _session) Cancel(); }
        catch (Exception)
        {
            if (session == _session)
            {
                _fingerprint = null;
                Versions.ItemsSource = null;
                ClearButton.IsVisible = false;
                ShowList();
                ShowStatus("Der Papierkorb konnte nicht aktualisiert werden. Öffne ihn erneut und prüfe den aktuellen Stand.");
            }
        }
        finally
        {
            if (_session == session)
            {
                Loading.IsRunning = false;
                ListPanel.IsEnabled = Review.IsEnabled = true;
            }
        }
    }

    private async Task LoadAsync(CancellationToken token)
    {
        ShowList();
        ClearButton.IsVisible = false;
        Versions.ItemsSource = null;
        _fingerprint = null;
        var state = await _workspace!.OpenTrashAsync(_kind, token);
        token.ThrowIfCancellationRequested();
        var names = new Dictionary<Guid, string>();
        foreach (var origin in state.Trash.Values.Select(x => x.Origin).Distinct())
        {
            names[origin] = await _workspace.DeviceNameAsync(origin, token);
            token.ThrowIfCancellationRequested();
        }
        var now = DateTimeOffset.UtcNow;
        var rows = state.Trash.Values.Where(x => x.ExpiresAt > now).OrderByDescending(x => x.ArchivedAt)
            .Select(x => MakeRow(state, x, names[x.Origin], now)).ToArray();
        _expiry = state.Trash.Values.Select(x => x.ExpiresAt).DefaultIfEmpty(DateTimeOffset.MaxValue).Min();
        _fingerprint = state.Fingerprint();
        Versions.ItemsSource = rows;
        ClearButton.IsVisible = rows.Length > 0;
    }

    private static ArchiveRow MakeRow(VaultState state, ArchivedEntry entry, string name, DateTimeOffset now)
    {
        var item = entry.Reason == ArchiveReason.LegacyPassword
            ? state.Items[state.Resolve(entry.Item.Id)] : entry.Item;
        string title = item.Totp is { } otp ? $"{otp.Issuer} · {otp.AccountName}" :
            string.Join(" · ", new[] { item.Password?.Label, item.Password?.Username }
                .Where(x => !string.IsNullOrWhiteSpace(x)));
        if (string.IsNullOrWhiteSpace(title)) title = "Früheres Passwort";
        var reason = entry.Reason switch
        {
            ArchiveReason.Deleted => "Gelöscht",
            ArchiveReason.Edited => "Bearbeitet",
            ArchiveReason.Merged => "Beim Abgleich ersetzt",
            ArchiveReason.Restored => "Bei Wiederherstellung ersetzt",
            ArchiveReason.LegacyPassword => "Früheres Passwort übernommen",
            _ => "Frühere Fassung"
        };
        var remaining = entry.ExpiresAt - now;
        var duration = remaining.TotalDays >= 1 ? $"{remaining.Days} T. {remaining.Hours} Std." :
            remaining.TotalHours >= 1 ? $"{remaining.Hours} Std. {remaining.Minutes} Min." :
            $"{Math.Ceiling(remaining.TotalMinutes)} Min.";
        return new(entry.Id, title, reason, $"{entry.ArchivedAt.ToLocalTime():dd.MM.yyyy HH:mm} · {name}",
            $"Noch {duration} · bis {entry.ExpiresAt.ToLocalTime():dd.MM.yyyy HH:mm}");
    }

    private async void OnSelected(object? sender, SelectionChangedEventArgs e)
    {
        if (e.CurrentSelection.FirstOrDefault() is not ArchiveRow row) return;
        Versions.SelectedItem = null;
        await RunAsync(async token =>
        {
            _selected = row;
            ShowReview(row.Title, $"{row.Event} · {row.Origin}");
            DeleteButton.IsVisible = true;
            RestoreInfo info;
            try { info = await _workspace!.PreviewRestoreAsync(_kind, row.Id, token); }
            catch (InvalidOperationException)
            {
                token.ThrowIfCancellationRequested();
                Explanation.Text = "Diese Fassung kann zurzeit nicht wiederhergestellt werden. Bei einem früheren Passwort muss der zugehörige Eintrag aktiv sein.";
                return;
            }
            token.ThrowIfCancellationRequested();
            _preview = info;
            Explanation.Text = info.LegacyPassword
                ? "Nur das frühere Passwort ist überliefert. Die übrigen Eintragsdaten bleiben erhalten."
                : info.WasDeleted ? "Der gelöschte Eintrag wird wieder in den Tresor aufgenommen."
                    : "Die vollständige frühere Fassung ersetzt den aktuellen Stand.";
            if (info.Unlinked) Explanation.Text += "\nDas frühere 2FA-Konto ist nicht verfügbar. Die Verknüpfung entfällt.";
            if (info.DiscardsDraft) Explanation.Text += "\nDas vorgemerkte Passwort wird endgültig verworfen.";
            Changes.Text = info.Differences.Length == 0 ? "Diese Fassung ist bereits aktiv."
                : (info.WasDeleted ? "Enthaltene Felder\n" : "Geänderte Felder\n") + string.Join(" · ", info.Differences);
            TargetPanel.IsVisible = info.AutofillTargets.Length > 0;
            TargetList.Text = "Für Autofill erneut freigeben\n" + string.Join("\n", info.AutofillTargets);
            CodePanel.IsVisible = info.ReplacedCodes;
            RestoreButton.IsVisible = info.Differences.Length != 0;
        });
    }

    private async void OnRestore(object? sender, EventArgs e)
    {
        if (_selected == null || _preview == null || _refresh == null) return;
        if (_preview.ReplacedCodes && !AllowCodes.IsChecked || _preview.AutofillTargets.Length > 0 && !AllowTargets.IsChecked)
        {
            ShowStatus("Bitte bestätige die angezeigten Sicherheitsänderungen vor der Wiederherstellung.");
            return;
        }
        await RunAsync(async token =>
        {
            await _workspace!.RestoreAsync(_kind, _selected.Id, _preview.Fingerprint,
                AllowTargets.IsChecked, AllowCodes.IsChecked, token);
            token.ThrowIfCancellationRequested();
            await _refresh();
            token.ThrowIfCancellationRequested();
            await LoadAsync(token);
            ShowStatus("Die Fassung wurde wiederhergestellt.");
        });
    }

    private void OnClear(object? sender, EventArgs e)
    {
        _selected = null;
        ConfirmRemoval();
    }

    private void OnDelete(object? sender, EventArgs e)
    {
        if (_selected != null) ConfirmRemoval();
    }

    private void ConfirmRemoval()
    {
        ShowReview(_selected?.Title ?? "Alle Fassungen", _selected?.Origin ?? "Gesamter Papierkorb dieses Tresors");
        TitleText.Text = _selected == null ? "Papierkorb leeren?" : "Fassung endgültig löschen?";
        Explanation.Text = "Dieser Schritt lässt sich nicht rückgängig machen. Die Löschung wird beim nächsten Abgleich auch auf andere Geräte übertragen.";
        ConfirmDelete.Text = _selected == null ? "Alle endgültig löschen" : "Endgültig löschen";
        ConfirmDelete.IsVisible = true;
        BackButton.Text = "Abbrechen";
    }

    private async void OnConfirmDelete(object? sender, EventArgs e)
    {
        if (_fingerprint == null || !ConfirmDelete.IsVisible) return;
        await RunAsync(async token =>
        {
            await _workspace!.PurgeAsync(_kind, _selected?.Id, _fingerprint, token);
            token.ThrowIfCancellationRequested();
            await LoadAsync(token);
            ShowStatus("Endgültig gelöscht.");
        });
    }

    private void ShowStatus(string message)
    {
        Status.Text = message;
        Status.IsVisible = true;
    }

    private void ShowReview(string title, string subtitle)
    {
        ClearPreview();
        ListPanel.IsVisible = false;
        Review.IsVisible = true;
        TitleText.Text = "Fassung prüfen";
        Subtitle.Text = subtitle;
        EntryTitle.Text = title;
        BackButton.Text = "Zurück";
    }

    private void ClearPreview()
    {
        _preview = null;
        Status.IsVisible = TargetPanel.IsVisible = CodePanel.IsVisible = false;
        DeleteButton.IsVisible = RestoreButton.IsVisible = ConfirmDelete.IsVisible = false;
        AllowCodes.IsChecked = AllowTargets.IsChecked = false;
        Status.Text = Changes.Text = TargetList.Text = EntryTitle.Text = Explanation.Text = "";
    }

    private void ShowList()
    {
        ClearPreview();
        _selected = null;
        Review.IsVisible = false;
        ListPanel.IsVisible = true;
        TitleText.Text = "Papierkorb";
        Subtitle.Text = "Gelöschte und frühere Fassungen bleiben sieben Tage verfügbar.";
        BackButton.Text = "Schließen";
    }

    private void OnBack(object? sender, EventArgs e) => GoBack();

    internal bool GoBack()
    {
        if (_session == null) return false;
        if (Review.IsVisible && !Loading.IsRunning) ShowList();
        else Cancel();
        return true;
    }

    internal void Cancel()
    {
        if (_session is not { } session) return;
        _session = null;
        _unsubscribe?.Invoke();
        _unsubscribe = null;
        _timer?.Stop();
        _timer = null;
        session.Cancel();
        session.Dispose();
        IsVisible = Loading.IsRunning = false;
        _workspace = null;
        _refresh = null;
        _fingerprint = null;
        Versions.ItemsSource = null;
        ShowList();
        foreach (var child in _blocked) child.IsEnabled = true;
        _blocked.Clear();
    }
}
