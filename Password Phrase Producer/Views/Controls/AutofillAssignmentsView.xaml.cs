using System.ComponentModel;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Autofill;
#if ANDROID
using Password_Phrase_Producer.Platforms.Android.Autofill;
#endif

namespace Password_Phrase_Producer.Views.Controls;

public partial class AutofillAssignmentsView : ContentView
{
    private PasswordVaultEntry? _draft;
    private Func<bool>? _canEdit;
    private AndroidAppBinding? _candidate;
    private InstalledApp[] _installed = [];
    private int _searchGeneration;
    private int _limit;

    public AutofillAssignmentsView() => InitializeComponent();

    public void Load(PasswordVaultEntry entry, Func<bool>? canEdit = null)
    {
        Clear();
        if (!OperatingSystem.IsAndroidVersionAtLeast(36)) return;
        _draft = entry;
        _canEdit = canEdit;
        entry.PropertyChanged += OnEntryChanged;
        IsVisible = true;
        Panel.IsVisible = canEdit is null;
        ChooseApp.IsVisible = AddSite.IsVisible = canEdit is not null;
        RefreshTargets();
    }

    public void Clear()
    {
        if (_draft is not null) _draft.PropertyChanged -= OnEntryChanged;
        _draft = null;
        _canEdit = null;
        ClosePicker();
        Sites.Clear();
        Apps.Clear();
        Website.Text = Primary.Text = Summary.Text = SiteNotice.Text = string.Empty;
        IsVisible = Panel.IsVisible = SiteNotice.IsVisible = false;
    }

    public bool CanSave()
    {
        if (_draft is null) return true;
        if (_candidate is not null)
        {
            Panel.IsVisible = true;
            ShowMessage(AppNotice, "Bestätige die gewählte App oder brich die Zuordnung ab.");
            return false;
        }
        if (string.IsNullOrWhiteSpace(Website.Text)) return true;
        Panel.IsVisible = true;
        ShowMessage(SiteNotice, "Füge die eingegebene Adresse hinzu oder leere das Feld.");
        return false;
    }

    public bool CancelSelection()
    {
        if (!AppPicker.IsVisible && !Review.IsVisible) return false;
        ClosePicker();
        return true;
    }

    private void OnEntryChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(PasswordVaultEntry.Url)) RefreshSummary();
    }

    private void OnToggle(object? sender, EventArgs e)
    {
        Panel.IsVisible = !Panel.IsVisible;
        if (!Panel.IsVisible) ClosePicker();
        RefreshSummary();
    }

    private static void ShowMessage(Label label, string message)
    {
        label.Text = message;
        label.IsVisible = true;
    }

    private void RefreshSummary()
    {
        if (_draft is not { } entry) return;
        var usable = AutofillTargets.TryNormalizeWebsite(entry.Url, out var origin);
        Primary.Text = usable ? $"{origin} · aus der URL" : string.IsNullOrWhiteSpace(entry.Url)
            ? "Keine URL eingetragen." : "Die eingetragene URL eignet sich nicht für HTTPS-Autofill.";
        int count = entry.AdditionalWebsites.Length + (usable ? 1 : 0);
        var websites = count == 1 ? "1 Website" : $"{count} Websites";
        var apps = entry.AndroidApps.Length == 1 ? "1 App" : $"{entry.AndroidApps.Length} Apps";
        Summary.Text = $"{websites} · {apps}";
        Compatibility.IsVisible = _canEdit is not null && entry.AutofillChanges.Count == 0 &&
            (Panel.IsVisible || entry.AdditionalWebsites.Length > 0 || entry.AndroidApps.Length > 0);
        Toggle.Text = Panel.IsVisible ? "Schließen" : _canEdit is null ? "Anzeigen" : "Verwalten";
    }

    private void RefreshTargets()
    {
        if (_draft is not { } entry) return;
        RefreshSummary();
        Sites.Clear();
        Apps.Clear();
        foreach (var website in entry.AdditionalWebsites)
            AddRow(Sites, website, () => entry.AdditionalWebsites = entry.AdditionalWebsites.Where(s => s != website).ToArray());
        foreach (var app in entry.AndroidApps)
        {
            var installed = new InstalledApp(string.Empty, app.PackageName).ReadBinding();
            var status = installed == null ? "Inaktiv · App fehlt oder ist nicht prüfbar"
                : AutofillTargets.SameApp(app, installed) ? "Aktiv · Signatur bestätigt"
                : "Inaktiv · Signatur stimmt nicht überein";
            AddRow(Apps, $"{status}\n{Describe(app)}", () =>
                entry.AndroidApps = entry.AndroidApps.Where(a => a.PackageName != app.PackageName).ToArray(), app.PackageName);
        }
        if (_canEdit is null && entry.AndroidApps.Length == 0)
            Apps.Add(new Label { Text = "Keine App zugeordnet", Style = (Style)Resources["TargetHint"] });
    }

    private static string Describe(AndroidAppBinding app) =>
        $"{app.PackageName}\nSHA-256 · {string.Join("\n", app.CertificateSha256)}";

    private void AddRow(VerticalStackLayout list, string value, Action remove, string? title = null)
    {
        var row = new Grid { ColumnSpacing = 8, ColumnDefinitions = { new(GridLength.Star), new(GridLength.Auto) } };
        var label = new Label { Text = value, Style = (Style)Resources["TargetHint"], VerticalOptions = LayoutOptions.Center };
        label.SetDynamicResource(Label.TextColorProperty, "TextSecondary");
        row.Add(label);
        if (_canEdit is not null)
        {
            var button = new ImageButton { Source = "x.png", WidthRequest = 44, HeightRequest = 44, Padding = 14, CornerRadius = 4 };
            button.SetDynamicResource(BackgroundColorProperty, "IconButtonDestructive");
            SemanticProperties.SetDescription(button, $"{title ?? value} entfernen");
            button.Clicked += (_, _) =>
            {
                if (_canEdit?.Invoke() != true) return;
                remove();
                SiteNotice.IsVisible = false;
                ClosePicker();
                RefreshTargets();
            };
            row.Add(button, 1);
        }
        list.Add(row);
    }

    private void OnAddWebsite(object? sender, EventArgs e)
    {
        if (_draft is not { } entry || _canEdit?.Invoke() != true) return;
        if (!AutofillTargets.TryNormalizeWebsite(Website.Text, out var origin))
        {
            ShowMessage(SiteNotice, "Gib einen vollständigen Host oder eine HTTPS-Adresse ein.");
            return;
        }
        if (AutofillTargets.Origins(entry).Contains(origin, StringComparer.Ordinal))
        {
            ShowMessage(SiteNotice, "Diese Adresse ist bereits enthalten.");
            return;
        }
        entry.AdditionalWebsites = [.. entry.AdditionalWebsites, origin];
        Website.Text = string.Empty;
        SiteNotice.IsVisible = false;
        RefreshTargets();
    }

    private void ClosePicker()
    {
        _searchGeneration++;
        _candidate = null;
        _installed = [];
        AppPicker.IsVisible = Review.IsVisible = AppNotice.IsVisible = More.IsVisible = false;
        ChooseApp.IsVisible = _canEdit is not null;
        Matches.Clear();
        Package.Text = SearchStatus.Text = Search.Text = AppNotice.Text = string.Empty;
    }

    private void OnCancelApp(object? sender, EventArgs e) => ClosePicker();

    private async void OnChooseApp(object? sender, EventArgs e)
    {
        if (_canEdit?.Invoke() != true || AppPicker.IsVisible) return;
        int generation = ++_searchGeneration;
        AppPicker.IsVisible = true;
        ChooseApp.IsVisible = AppNotice.IsVisible = false;
        SearchStatus.Text = "Installierte Apps werden geladen …";
        try
        {
            var apps = await Task.Run(InstalledApp.List);
            if (generation != _searchGeneration || _canEdit?.Invoke() != true) return;
            _installed = apps;
            _limit = 5;
            ShowMatches();
        }
        catch (Exception)
        {
            if (generation != _searchGeneration) return;
            ClosePicker();
            ShowMessage(AppNotice, "Die installierten Apps konnten nicht geladen werden.");
        }
    }

    private void OnSearch(object? sender, TextChangedEventArgs e)
    {
        _limit = 5;
        if (_installed.Length > 0) ShowMatches();
    }

    private void OnMore(object? sender, EventArgs e)
    {
        _limit += 5;
        ShowMatches();
    }

    private void ShowMatches()
    {
        if (_draft is null) return;
        Matches.Clear();
        AppNotice.IsVisible = false;
        var query = Search.Text?.Trim() ?? string.Empty;
        var candidates = _installed.Where(app => app.Label.Contains(query, StringComparison.CurrentCultureIgnoreCase)
            || app.PackageName.Contains(query, StringComparison.OrdinalIgnoreCase)).ToArray();
        SearchStatus.Text = candidates.Length == 0 ? "Keine passende App gefunden." :
            "Wähle die App anhand ihres Paketnamens aus.";
        More.IsVisible = candidates.Length > _limit;
        foreach (var app in candidates.Take(_limit))
        {
            var button = new Button
            {
                Text = $"{app.Label}\n{app.PackageName}", Style = (Style)Resources["TargetButton"],
                LineBreakMode = LineBreakMode.CharacterWrap, TextTransform = TextTransform.None
            };
            button.Clicked += (_, _) => ReviewApp(app);
            Matches.Add(button);
        }
    }

    private void ReviewApp(InstalledApp app)
    {
        if (_canEdit?.Invoke() != true || _draft is not { } entry || !AppPicker.IsVisible) return;
        var binding = app.ReadBinding();
        if (binding is null)
        {
            ShowMessage(AppNotice, "Die Signatur ist nicht prüfbar oder diese App ist für eine Zuordnung nicht zugelassen.");
            return;
        }
        if (entry.AndroidApps.Any(a => a.PackageName == app.PackageName))
        {
            ShowMessage(AppNotice, "Für dieses Paket gibt es schon eine Zuordnung. Entferne sie zuerst, falls du sie ersetzen möchtest.");
            return;
        }
        ClosePicker();
        _candidate = binding;
        Package.Text = $"{app.Label}\n{Describe(binding)}";
        ChooseApp.IsVisible = false;
        Review.IsVisible = true;
    }

    private void OnConfirmApp(object? sender, EventArgs e)
    {
        if (_canEdit?.Invoke() != true || _draft is not { } entry || _candidate is not { } app) return;
        if (!AutofillTargets.SameApp(app, new InstalledApp(string.Empty, app.PackageName).ReadBinding()))
        {
            ClosePicker();
            ShowMessage(AppNotice, "Die App hat sich geändert. Wähle sie erneut aus.");
            return;
        }
        entry.AndroidApps = [.. entry.AndroidApps, app];
        ClosePicker();
        RefreshTargets();
    }

    private sealed record InstalledApp(string Label, string PackageName)
    {
#if ANDROID
        internal static InstalledApp[] List()
        {
            if (!OperatingSystem.IsAndroidVersionAtLeast(36)) return [];
            var context = global::Android.App.Application.Context;
            var manager = context.PackageManager ?? throw new InvalidOperationException();
            using var intent = new global::Android.Content.Intent(global::Android.Content.Intent.ActionMain);
            intent.AddCategory(global::Android.Content.Intent.CategoryLauncher);
            var result = new Dictionary<string, InstalledApp>(StringComparer.Ordinal);
            using var options = global::Android.Content.PM.PackageManager.ResolveInfoFlags.Of(0);
            foreach (var item in manager.QueryIntentActivities(intent, options!) ?? [])
            {
                var name = item.ActivityInfo?.PackageName;
                if (string.IsNullOrWhiteSpace(name) || name == context.PackageName || result.ContainsKey(name) ||
                    AutofillTargets.BrowserCertificate(name) is not null) continue;
                // Labels come from the selected app. Always render its OS package name separately.
                var label = item.LoadLabel(manager) ?? name;
                label = new string(label.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) is not
                    (System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.LineSeparator
                     or System.Globalization.UnicodeCategory.ParagraphSeparator)).Take(60).ToArray()).Trim();
                result.Add(name, new(label, name));
            }
            return result.Values.OrderBy(app => app.Label, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }

        internal AndroidAppBinding? ReadBinding() =>
            OperatingSystem.IsAndroidVersionAtLeast(36)
                ? AutofillRequest.GetBinding(global::Android.App.Application.Context, PackageName) : null;
#else
        internal static InstalledApp[] List() => [];
        internal AndroidAppBinding? ReadBinding() => null;
#endif
    }
}
