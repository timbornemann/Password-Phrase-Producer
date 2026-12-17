using CommunityToolkit.Maui.Views;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Views.Dialogs;
using static Password_Phrase_Producer.Views.DeviceForm;

namespace Password_Phrase_Producer.Views;

internal sealed class SyncHistoryPage : ContentPage
{
    private readonly SyncWorkspace _workspace;
    private readonly Func<LocalTransferVaults> _open;
    private readonly IAppLockService _app;
    private readonly CancellationTokenSource _lifetime = new();
    private CancellationTokenSource? _refresh;
    private bool _busy;
    private bool _shown;

    internal SyncHistoryPage(SyncWorkspace workspace, Func<LocalTransferVaults> open, IAppLockService app)
    {
        _workspace = workspace;
        _open = open;
        _app = app;
        BackgroundColor = Color.FromArgb("#0D1013");
        Title = "Geräte & Verlauf";
        Shell.SetNavBarIsVisible(this, false);
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (_shown) return;
        _shown = true;
        _app.Locked += _lifetime.Cancel;
        await RunAsync(async () => Show(await _workspace.OverviewAsync(false, _lifetime.Token)));
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        if (Navigation.ModalStack.Contains(this) && _app.IsUnlocked) return;
        _app.Locked -= _lifetime.Cancel;
        _lifetime.Cancel();
    }

    protected override bool OnBackButtonPressed()
    {
        if (_refresh != null) { _refresh.Cancel(); return true; }
        return _busy || base.OnBackButtonPressed();
    }

    private async Task RunAsync(Func<Task> action)
    {
        if (_busy || _lifetime.IsCancellationRequested) return;
        _busy = true;
        try { await action(); }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (_app.IsUnlocked)
                await this.ShowPopupAsync(new MessagePopup("Geräte & Verlauf", ex.Message));
        }
        finally { _busy = false; }
    }

    private async Task RefreshAsync()
    {
        var before = Content;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
        _refresh = lifetime;
        var progress = new LocalTransferProgressView(lifetime.Cancel, "Änderungen berechnen");
        Content = progress;
        try
        {
            using var vaults = _open();
            await vaults.PrepareAsync(null, progress, lifetime.Token);
            progress.ShowBusy("Vergleiche lokale Änderungen …");
            Show(await _workspace.OverviewAsync(true, lifetime.Token));
        }
        finally
        {
            _refresh = null;
            if (Content == progress) Content = before;
        }
    }

    private void Show(DeviceOverview info)
    {
        if (!_app.IsUnlocked || _lifetime.IsCancellationRequested) return;
        var stack = new VerticalStackLayout();
        stack.Add(ActionButton("Zurück", () => _ = RunAsync(async () => await Navigation.PopModalAsync())));
        stack.Add(Caption("Geräte & Verlauf", 26, true));
        stack.Add(Caption("Dieses Gerät · " + Short(SyncIdentity.LocalId), 15));
        foreach (var (partner, pending) in info.Local.Pending)
        {
            var status = pending.SavedFingerprint == null ? "Auswahl gespeichert" : "Lokal gespeichert, Bestätigung ausstehend";
            stack.Add(Card(Caption("Unterbrochen · " + Short(partner), 16, true),
                Caption($"{pending.Started.ToLocalTime():dd.MM.yyyy HH:mm} · {status}"),
                Caption("Verbinde diese Geräte erneut. Die App prüft die gespeicherten Entscheidungen.")));
        }
        if (info.Local.Confirmed.Count == 0)
            stack.Add(Caption("Noch kein direkt bestätigter Abgleich. Starte die Verbindung auf einem Gerät und tritt mit dem anderen bei."));
        else
        {
            stack.Add(Caption("Seit dem letzten direkten Abgleich", 18, true));
            stack.Add(Caption("Die Zahlen gelten für dieses Gerät. Änderungen auf dem anderen Gerät sind erst bei der nächsten Verbindung bekannt."));
            stack.Add(ActionButton("Lokale Änderungen prüfen", () => _ = RunAsync(RefreshAsync), true));
            foreach (var (id, direct) in info.Local.Confirmed.OrderByDescending(x => x.Value.At))
            {
                var body = new VerticalStackLayout { Spacing = 6 };
                body.Add(Caption($"{direct.Name} · {Short(id)}", 17, true));
                body.Add(Caption($"Zuletzt bestätigt am {direct.At.ToLocalTime():dd.MM.yyyy HH:mm} · {Short(direct.OperationId)}"));
                if (info.Changes.TryGetValue(id, out var changes))
                    AddCounts(body, changes, false);
                else body.Add(Caption("Zum Berechnen die Tresore freigeben."));
                stack.Add(Card(body));
            }
        }

        var reports = info.History.Reports.Values.OrderByDescending(r => r.Started).ToArray();
        stack.Add(Caption($"Gemeinsamer Verlauf · {reports.Length}", 18, true));
        if (reports.Length == 0) stack.Add(Caption("Noch keine Berichte vorhanden."));
        else
        {
            stack.Add(ActionButton("Verlauf leeren", () => _ = RunAsync(() => RemoveAsync(reports))));
            var offset = 0;
            void Append()
            {
                var limit = Math.Min(offset + 20, reports.Length);
                for (; offset < limit; offset++)
                {
                    var r = reports[offset];
                    var own = r.HostDevice == SyncIdentity.LocalId || r.PeerDevice == SyncIdentity.LocalId;
                    var status = r.Completed ? "Abgeschlossen" : "Bestätigung ausstehend";
                    var detail = new VerticalStackLayout { IsVisible = false, Spacing = 6 };
                    detail.Add(Caption($"Auf {r.HostName} · {Short(r.HostDevice)}", 15, true));
                    AddCounts(detail, r.Host, true);
                    detail.Add(Caption($"Auf {r.PeerName} · {Short(r.PeerDevice)}", 15, true));
                    AddCounts(detail, r.Peer, true);
                    detail.Add(ActionButton("Bericht löschen", () => _ = RunAsync(() => RemoveAsync([r]))));
                    stack.Add(Card(Caption($"{r.HostName} · {Short(r.HostDevice)} ↔ {r.PeerName} · {Short(r.PeerDevice)}", 17, true),
                        Caption($"{r.Started.ToLocalTime():dd.MM.yyyy HH:mm} · {status}"),
                        Caption($"{(own ? "Dieses Gerät beteiligt" : "Von einem anderen Gerät")} · {Short(r.OperationId)}"),
                        ActionButton("Änderungen je Tresor", () => detail.IsVisible = !detail.IsVisible), detail));
                }
                if (offset >= reports.Length) return;
                var more = new Button { Text = "Weitere Berichte" };
                more.Clicked += (_, _) => { stack.Remove(more); Append(); };
                stack.Add(more);
            }
            Append();
        }
        Content = Form(stack);
    }

    private async Task RemoveAsync(SyncReport[] reports)
    {
        var popup = new ConfirmationPopup("Berichte endgültig löschen?",
            $"{reports.Length} ausgewählte Berichte werden beim nächsten Abgleich auch von anderen Geräten entfernt. " +
            "Der letzte direkte Vergleichsstand bleibt erhalten.", "Löschen", "Abbrechen", confirmIsDestructive: true);
        if (await this.ShowPopupAsync(popup) is not true) return;
        await _workspace.RemoveReportsAsync(reports.Select(x => x.OperationId).ToArray(), _lifetime.Token);
        Show(await _workspace.OverviewAsync(false, _lifetime.Token));
    }

    private static void AddCounts(VerticalStackLayout stack, Dictionary<VaultKind, MergeCount> counts, bool history)
    {
        foreach (var (kind, c) in counts.OrderBy(x => x.Key))
        {
            var name = kind switch { VaultKind.Password => "Passwörter", VaultKind.Data => "Daten", _ => "Authenticator" };
            stack.Add(Caption($"{name} · {c.Added} neu, {c.Updated} geändert, {c.Deleted} gelöscht" +
                (history ? $"\n{c.Trash} {(c.Trash == 1 ? "Papierkorbänderung" : "Papierkorbänderungen")} · " +
                    $"{c.Conflicts} {(c.Conflicts == 1 ? "Konflikt" : "Konflikte")}" : "")));
        }
    }

    private static string Short(Guid id) => id.ToString("N")[..6].ToUpperInvariant();
    private static Border Card(params View[] children)
    {
        var body = new VerticalStackLayout { Spacing = 8 };
        foreach (var child in children) body.Add(child);
        return new Border { BackgroundColor = Color.FromArgb("#171C21"), Padding = 14, StrokeThickness = 0, Content = body };
    }
}
