using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Views;

public sealed class VaultEntryPickerPage : ContentPage
{
    private readonly TaskCompletionSource<PasswordVaultEntry?> _result = new();
    private readonly List<PasswordVaultEntry> _entries;
    private readonly CollectionView _list;
    private readonly PasswordVaultService _vault;

    private VaultEntryPickerPage(IEnumerable<PasswordVaultEntry> entries, PasswordVaultService vault)
    {
        NavigationPage.SetHasNavigationBar(this, false);
        Shell.SetNavBarIsVisible(this, false);
        _vault = vault;
        _entries = entries.Where(e => !e.IsDeleted).Select(e => e.Clone()).ToList();
        BackgroundColor = Color.FromArgb("#0D1013");
        var title = new Label { Text = "Eintrag auswählen", FontSize = 20, TextColor = Colors.White };
        var cancel = new Button { Text = "Abbrechen", BackgroundColor = Colors.Transparent, TextColor = Color.FromArgb("#A9BBC9") };
        cancel.Clicked += (_, _) => _result.TrySetResult(null);
        var header = new Grid { ColumnDefinitions = new ColumnDefinitionCollection(new ColumnDefinition(GridLength.Star), new ColumnDefinition(GridLength.Auto)) };
        header.Add(title); header.Add(cancel, 1);
        var search = new SearchBar { Placeholder = "Eintrag suchen", TextColor = Colors.White, PlaceholderColor = Color.FromArgb("#8998A4"), BackgroundColor = Colors.Transparent };
        _list = new CollectionView
        {
            SelectionMode = SelectionMode.Single,
            EmptyView = new Label { Text = "Keine Einträge gefunden", TextColor = Color.FromArgb("#A9BBC9"), Margin = 12 },
            ItemTemplate = new DataTemplate(() =>
            {
                var label = new Label { FontSize = 16, TextColor = Colors.White };
                label.SetBinding(Label.TextProperty, nameof(PasswordVaultEntry.Label));
                var username = new Label { FontSize = 12, TextColor = Color.FromArgb("#A9BBC9") };
                username.SetBinding(Label.TextProperty, nameof(PasswordVaultEntry.Username));
                return new VerticalStackLayout { Padding = new Thickness(12, 14), Spacing = 4, Children = { label, username } };
            })
        };
        _list.SelectionChanged += (_, e) =>
        {
            if (_vault.IsUnlocked && e.CurrentSelection.FirstOrDefault() is PasswordVaultEntry entry)
                _result.TrySetResult(entry.Clone());
        };
        search.TextChanged += (_, e) => _list.ItemsSource = _entries.Where(entry =>
            string.IsNullOrWhiteSpace(e.NewTextValue) || entry.Label.Contains(e.NewTextValue, StringComparison.CurrentCultureIgnoreCase) ||
            entry.Username.Contains(e.NewTextValue, StringComparison.CurrentCultureIgnoreCase) || entry.Url.Contains(e.NewTextValue, StringComparison.CurrentCultureIgnoreCase)).ToList();
        _list.ItemsSource = _entries;
        var root = new Grid { Padding = 16, RowSpacing = 12, RowDefinitions = new RowDefinitionCollection(new RowDefinition(GridLength.Auto), new RowDefinition(GridLength.Auto), new RowDefinition(GridLength.Star)) };
        root.Add(header); root.Add(search, 0, 1); root.Add(_list, 0, 2);
        Content = root;
        _vault.Locked += OnVaultLocked;
    }

    public static async Task<PasswordVaultEntry?> ShowAsync(INavigation navigation, IEnumerable<PasswordVaultEntry> entries, PasswordVaultService vault)
    {
        if (!vault.IsUnlocked) return null;
        var page = new VaultEntryPickerPage(entries, vault);
        var host = new NavigationPage(page);
        try
        {
            await navigation.PushModalAsync(host);
            var result = await page._result.Task;
            if (navigation.ModalStack.LastOrDefault() == host) await navigation.PopModalAsync();
            return vault.IsUnlocked ? result : null;
        }
        finally
        {
            vault.Locked -= page.OnVaultLocked;
            page._entries.Clear();
            page._list.ItemsSource = null;
        }
    }

    private void OnVaultLocked(object? sender, EventArgs e)
    {
        void Clear() { _entries.Clear(); _list.ItemsSource = null; SensitivePageTextClearer.Clear(Content); _result.TrySetResult(null); }
        if (MainThread.IsMainThread) Clear(); else Dispatcher.Dispatch(Clear);
    }
    protected override bool OnBackButtonPressed() { _result.TrySetResult(null); return true; }
    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _vault.Locked -= OnVaultLocked;
        _list.ItemsSource = null;
        _entries.Clear();
        SensitivePageTextClearer.Clear(Content);
        _result.TrySetResult(null);
    }
}
