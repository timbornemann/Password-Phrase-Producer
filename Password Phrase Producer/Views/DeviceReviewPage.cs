using Microsoft.Maui.Controls;
using Microsoft.Maui.Graphics;
using Password_Phrase_Producer.Services.DeviceSync;
using static Password_Phrase_Producer.Views.DeviceForm;

namespace Password_Phrase_Producer.Views;

// The backup importer uses this as a modal. The LAN session hosts the same view
// directly, so navigating away from that session always revokes the transfer.
internal sealed class DeviceReviewPage : ContentPage
{
    private readonly DeviceReviewView _review;

    private DeviceReviewPage(MergePreview preview, string hostName, string peerName)
    {
        Shell.SetNavBarIsVisible(this, false);
        BackgroundColor = Color.FromArgb("#0D1013");
        Title = "Import prüfen";
        Content = _review = new DeviceReviewView(preview, hostName, peerName);
    }

    internal static async Task<Dictionary<string, MergeChoice>?> ReviewAsync(INavigation navigation,
        MergePreview preview, string hostName, string peerName, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var page = new DeviceReviewPage(preview, hostName, peerName);
        await navigation.PushModalAsync(page);
        try { return await page._review.Choice.WaitAsync(token); }
        finally
        {
            if (navigation.ModalStack.LastOrDefault() == page) await navigation.PopModalAsync();
        }
    }

    protected override bool OnBackButtonPressed()
    {
        _review.Cancel();
        return true;
    }

    protected override void OnDisappearing()
    {
        _review.Cancel();
        base.OnDisappearing();
    }
}

internal sealed class DeviceReviewView : ContentView
{
    private const int PageSize = 8;
    private readonly TaskCompletionSource<Dictionary<string, MergeChoice>?> _selection =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Dictionary<string, MergeChoice> _choices = [];
    private readonly IReadOnlyList<MergeConflict> _issues;
    private readonly string _host;
    private readonly string _peer;
    private readonly bool _import;
    private readonly Label _remaining = Caption("", 15, true);
    private readonly Label _deadline = Caption("", 13);
    private readonly Button _confirm;
    private readonly VerticalStackLayout _cards = new() { Spacing = 14 };
    private readonly ScrollView _scroll;
    private int _page;

    internal Task<Dictionary<string, MergeChoice>?> Choice => _selection.Task;
    internal void Cancel() => _selection.TrySetResult(null);

    internal DeviceReviewView(MergePreview preview, string host, string peer, bool resuming = false,
        DateTimeOffset? deadline = null)
    {
        _issues = preview.Conflicts;
        _host = host;
        _peer = peer;
        _import = !deadline.HasValue;
        foreach (var issue in _issues)
            if (issue.Decision is { } choice)
                _choices[issue.Key] = choice;

        var content = new VerticalStackLayout
        {
            Children = { Caption(_import ? "Import prüfen" : "Abgleich prüfen", 25, true), _deadline }
        };
        if (deadline is { } until)
        {
            Loaded += (_, _) =>
            {
                bool Tick()
                {
                    if (_selection.Task.IsCompleted || !IsLoaded) return false;
                    var left = until - DateTimeOffset.UtcNow;
                    _deadline.Text = left > TimeSpan.Zero
                        ? $"Sitzung noch {left.Minutes:00}:{left.Seconds:00} gültig"
                        : "Sitzung abgelaufen";
                    return left > TimeSpan.Zero;
                }
                if (Tick()) Dispatcher.StartTimer(TimeSpan.FromSeconds(1), Tick);
            };
        }
        else _deadline.IsVisible = false;

        if (resuming)
            content.Add(Caption("Unterbrochener Abgleich · Vorgemerkte Entscheidungen gelten nur für unveränderte " +
                "Fassungen. Prüfe die Auswahl erneut.", 15, true));
        content.Add(Caption(preview.Complete ? "Änderungen nach der Bestätigung"
            : "Vorläufige Änderungen · Die Zahlen werden nach deiner Auswahl aktualisiert.", 16, true));
        foreach (var kind in preview.Host.Keys.Union(preview.Peer.Keys).Order())
        {
            var card = new VerticalStackLayout { BackgroundColor = Panel, Padding = 14, Spacing = 8 };
            card.Add(Caption(Kind(kind), 17, true));
            if (preview.Host.TryGetValue(kind, out var here)) card.Add(Counts(host, here));
            if (!_import && preview.Peer.TryGetValue(kind, out var there)) card.Add(Counts(peer, there));
            content.Add(card);
        }
        if (_issues.Count > 0)
        {
            content.Add(Caption("Unterschiede prüfen", 19, true));
            content.Add(Caption("Wähle die Fassung, die erhalten bleiben soll. Abweichende frühere Fassungen " +
                "bleiben sieben Tage im Papierkorb. Passwörter und Codes bleiben verdeckt."));
            if (_issues.Any(c => c.Issue != MergeIssue.Similar))
            {
                content.Add(Caption("Vorauswahl für abweichende Fassungen desselben Eintrags", 15, true));
                content.Add(ActionButton("Jeweils neuere Fassung", () => Preset(c =>
                    c.HostTime == default || c.PeerTime == default || c.HostTime == c.PeerTime ? null :
                    c.HostTime > c.PeerTime ? MergeChoice.Host : MergeChoice.Peer)));
                content.Add(ActionButton($"Fassungen von {host}", () => Preset(_ => MergeChoice.Host)));
                content.Add(ActionButton($"Fassungen von {peer}", () => Preset(_ => MergeChoice.Peer)));
                content.Add(ActionButton("Vorauswahl entfernen", () => Preset(_ => null)));
            }
            content.Add(_cards);
        }
        _scroll = Form(content);
        _confirm = ActionButton("", () => _selection.TrySetResult(new(_choices)), true);
        _confirm.AutomationId = "ConfirmDeviceReview";
        var footer = new VerticalStackLayout
        {
            MaximumWidthRequest = 580, Padding = new Thickness(22, 8, 22, 14), Spacing = 8,
            Children = { _remaining, _confirm, ActionButton("Abbrechen", Cancel) }
        };
        var grid = new Grid { RowDefinitions = { new RowDefinition(GridLength.Star), new RowDefinition(GridLength.Auto) } };
        grid.Add(_scroll, 0, 0);
        grid.Add(footer, 0, 1);
        Content = grid;
        DrawPage();
    }

    private static Label Counts(string device, MergeCount counts) =>
        Caption($"{device}\n{counts.Added} neu · {counts.Updated} geändert · {counts.Deleted} gelöscht\n" +
            $"{counts.Trash} {(counts.Trash == 1 ? "Änderung" : "Änderungen")} im Papierkorb · " +
            $"{counts.Conflicts} {(counts.Conflicts == 1 ? "Konflikt" : "Konflikte")}");

    private static string Kind(VaultKind kind) => kind switch
    {
        VaultKind.Password => "Passwort-Tresor",
        VaultKind.Data => "Datentresor",
        _ => "Authenticator"
    };

    private void Preset(Func<MergeConflict, MergeChoice?> choice)
    {
        foreach (var issue in _issues.Where(c => c.Issue != MergeIssue.Similar))
        {
            if (choice(issue) is { } selected) _choices[issue.Key] = selected;
            else _choices.Remove(issue.Key);
        }
        DrawPage();
    }

    private void DrawPage()
    {
        _cards.Clear();
        var offset = _page * PageSize;
        if (_issues.Count > PageSize)
            _cards.Add(Caption($"{offset + 1}–{Math.Min(offset + PageSize, _issues.Count)} von {_issues.Count}", 15, true));
        foreach (var issue in _issues.Skip(offset).Take(PageSize)) _cards.Add(Card(issue));
        if (_page > 0) _cards.Add(ActionButton("Vorherige Unterschiede", () => Move(-1)));
        if (offset + PageSize < _issues.Count) _cards.Add(ActionButton("Weitere Unterschiede", () => Move(1)));
        UpdateFooter();

        async void Move(int amount)
        {
            _page += amount;
            DrawPage();
            await _scroll.ScrollToAsync(_cards, ScrollToPosition.Start, false);
        }
    }

    private View Card(MergeConflict issue)
    {
        var problem = issue.Issue switch
        {
            MergeIssue.Similar => "Mögliches Duplikat",
            MergeIssue.FirstSync => "Kein gemeinsamer Stand",
            MergeIssue.DeleteEdit => "Gelöscht und bearbeitet",
            _ => "Parallel bearbeitet"
        };
        var body = new VerticalStackLayout
        {
            BackgroundColor = Color.FromArgb("#171C21"), Padding = 14, Spacing = 10,
            Children =
            {
                Caption(Kind(issue.Kind)), Caption(problem, 17, true),
                Caption(string.Join(" · ", issue.Differences))
            }
        };
        if (issue.Issue == MergeIssue.Similar)
            body.Add(Caption("Wähle zum Zusammenführen eine Fassung aus oder behalte beide Einträge."));
        var options = new List<(MergeChoice Value, string Text, Button Button)>();
        Add(MergeChoice.Host, Details(_host, issue.HostTime, issue.HostLabel));
        Add(MergeChoice.Peer, Details(_peer, issue.PeerTime, issue.PeerLabel));
        if (issue.Issue == MergeIssue.Similar) Add(MergeChoice.KeepBoth, "Beide getrennt behalten");
        Refresh();
        return body;

        static string Details(string device, DateTimeOffset date, string label) =>
            $"{device} · {(date == default ? "Datum unbekannt" : date.ToLocalTime().ToString("dd.MM.yyyy HH:mm"))}\n" +
            (string.IsNullOrWhiteSpace(label) ? "Ohne Bezeichnung" : label);

        void Add(MergeChoice choice, string text)
        {
            var button = ActionButton(text, () =>
            {
                _choices[issue.Key] = choice;
                Refresh();
                UpdateFooter();
            });
            options.Add((choice, text, button));
            body.Add(button);
        }

        void Refresh()
        {
            foreach (var (value, text, button) in options)
            {
                var selected = _choices.TryGetValue(issue.Key, out var choice) && choice == value;
                button.Text = selected ? "✓  " + text : text;
                button.BackgroundColor = selected ? DeviceForm.Focused : Panel;
            }
        }
    }

    private void UpdateFooter()
    {
        var open = _issues.Count(c => !_choices.ContainsKey(c.Key));
        var dirty = _issues.Any(c => _choices.TryGetValue(c.Key, out var selection) && selection != c.Decision);
        _remaining.Text = open == 0 ? "Alle Unterschiede geprüft" : $"Noch {open} von {_issues.Count} offen";
        _remaining.IsVisible = _issues.Count != 0;
        _confirm.IsEnabled = open == 0;
        _confirm.Text = dirty || open != 0 ? "Vorschau aktualisieren"
            : _import ? "Import bestätigen" : "Abgleich auf beiden Geräten bestätigen";
    }
}
