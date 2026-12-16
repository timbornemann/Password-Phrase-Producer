using Microsoft.Extensions.DependencyInjection;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Views;

/// <summary>Uses the existing method views and returns a result without navigating away from the editor.</summary>
public sealed class PasswordGenerationPickerPage : ContentPage
{
    private readonly TaskCompletionSource<string?> _result = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ContentView _body = new();
    private readonly Label _title = new() { Text = "Passwort erstellen", FontSize = 20, TextColor = Colors.White };
    private PasswordGeneratorHostView? _generator;
    private readonly PasswordVaultService _vault;

    private PasswordGenerationPickerPage(PasswordVaultService vault)
    {
        NavigationPage.SetHasNavigationBar(this, false);
        Shell.SetNavBarIsVisible(this, false);
        _vault = vault;
        BackgroundColor = Color.FromArgb("#0D1013");
        var back = new Button { Text = "Zurück", BackgroundColor = Colors.Transparent, TextColor = Color.FromArgb("#A9BBC9") };
        back.Clicked += (_, _) => Back();
        var close = new Button { Text = "Abbrechen", BackgroundColor = Colors.Transparent, TextColor = Color.FromArgb("#A9BBC9") };
        close.Clicked += (_, _) => _result.TrySetResult(null);
        var header = new Grid { ColumnDefinitions = new ColumnDefinitionCollection(new ColumnDefinition(GridLength.Auto), new ColumnDefinition(GridLength.Star), new ColumnDefinition(GridLength.Auto)), ColumnSpacing = 10 };
        header.Add(back); header.Add(_title, 1); header.Add(close, 2);
        var root = new Grid { Padding = 16, RowDefinitions = new RowDefinitionCollection(new RowDefinition(GridLength.Auto), new RowDefinition(GridLength.Star)), RowSpacing = 16 };
        root.Add(header); root.Add(_body, 0, 1);
        Content = root;
        ShowMethods();
        _vault.Locked += OnVaultLocked;
    }

    public static async Task<string?> ShowAsync(INavigation navigation)
    {
        var vault = Application.Current!.Handler!.MauiContext!.Services.GetRequiredService<PasswordVaultService>();
        if (!vault.IsUnlocked) return null;
        var page = new PasswordGenerationPickerPage(vault);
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
            page.ClearGenerator();
        }
    }

    private void ShowMethods()
    {
        ClearGenerator();
        _title.Text = "Passwort erstellen";
        var methods = new VerticalStackLayout { Spacing = 10 };
        foreach (var mode in ModeCatalog.AllModes)
        {
            var button = new Button { Text = mode.Title, HorizontalOptions = LayoutOptions.Fill };
            if (Application.Current!.Resources.TryGetValue("SecondaryButtonStyle", out var style)) button.Style = style as Style;
            button.Clicked += (_, _) =>
            {
                if (!_vault.IsUnlocked) return;
                _title.Text = mode.Title;
                _generator = new PasswordGeneratorHostView(mode.CreateView(), password =>
                {
                    _result.TrySetResult(password);
                    return Task.CompletedTask;
                });
                _body.Content = new ScrollView { Content = _generator };
            };
            methods.Add(button);
        }
        _body.Content = new ScrollView { Content = methods };
    }

    private void ClearGenerator()
    {
        _generator?.ClearSensitiveState();
        if (_generator is not null) SensitivePageTextClearer.Clear(_generator);
        _generator = null;
        _body.Content = null;
    }

    private void Back() { if (_generator is null) _result.TrySetResult(null); else ShowMethods(); }
    protected override bool OnBackButtonPressed() { Back(); return true; }
    private void OnVaultLocked(object? sender, EventArgs e) => Dispatcher.Dispatch(() => { ClearGenerator(); _result.TrySetResult(null); });
    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _vault.Locked -= OnVaultLocked;
        ClearGenerator();
        _result.TrySetResult(null);
    }
}
