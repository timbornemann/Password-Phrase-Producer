using CommunityToolkit.Maui.Views;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.ViewModels;
using Password_Phrase_Producer.Views.Dialogs;

namespace Password_Phrase_Producer.Views;

public partial class AuthenticatorPage : ContentPage
{
    private readonly AuthenticatorViewModel _viewModel;
    private readonly TotpEncryptionService _encryptionService;
    private int _appearance;

    public AuthenticatorPage(AuthenticatorViewModel viewModel, TotpEncryptionService encryptionService)
    {
        InitializeComponent();
        BindingContext = _viewModel = viewModel;
        _encryptionService = encryptionService;
    }

    private void OnOpenMenuTapped(object sender, TappedEventArgs e)
    {
        // Match Vault behavior: open Flyout menu
        if (Shell.Current != null)
        {
            Shell.Current.FlyoutIsPresented = true;
        }
    }

    private async void OnBackRequested(object? sender, EventArgs e)
    {
        if (Shell.Current is not null)
        {
            await Shell.Current.GoToAsync("//home");
        }
    }

    private async void OnCategoryFilterClicked(object? sender, EventArgs e)
    {
        if (!_encryptionService.IsUnlocked) return;
        SearchEntry.Unfocus();
        var generation = _encryptionService.LockGeneration;

        var options = new List<ActionSheetPopupOption>
        {
            new(string.Empty, "Alle Kategorien", IsSelected: _viewModel.SelectedCategory.Length == 0)
        };
        options.AddRange(_viewModel.AvailableCategories.Select(category =>
            new ActionSheetPopupOption(category, category, IsSelected:
                category.Equals(_viewModel.SelectedCategory, StringComparison.CurrentCultureIgnoreCase))));

        var popup = new ActionSheetPopup("Kategorie wählen", options, cancelText: "Abbrechen");
        if (await this.ShowPopupAsync(popup) is string selection && _encryptionService.IsUnlocked &&
            generation == _encryptionService.LockGeneration &&
            (selection.Length == 0 || _viewModel.AvailableCategories.Contains(selection, StringComparer.CurrentCultureIgnoreCase)))
            _viewModel.SelectedCategory = selection;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        var appearance = ++_appearance;
        if (_encryptionService.IsUnlocked)
        {
            _viewModel.Activate();
            return;
        }

        // Shell can attach the page handler after OnAppearing. A return from a cancelled
        // prompt can also be followed immediately by navigation to another vault.
        foreach (var delay in new[] { 100, 200, 300 })
        {
            await Task.Delay(delay);
            if (appearance != _appearance) return;
            if (_encryptionService.IsUnlocked)
            {
                _viewModel.Activate();
                return;
            }

            var services = (Handler?.MauiContext ?? Window?.Handler?.MauiContext)?.Services;
            if (services is null || Navigation.ModalStack.Count > 0) continue;

            try
            {
                var pinPage = services.GetRequiredService<AuthenticatorPinPage>();
                await Navigation.PushModalAsync(pinPage);
                return;
            }
            catch (InvalidOperationException ex)
            {
                System.Diagnostics.Debug.WriteLine($"[AuthenticatorPage] Entsperrseite nicht verfügbar: {ex.Message}");
            }
        }
    }

    private async void OnTrashClicked(object? sender, EventArgs e)
    {
        if (!_encryptionService.IsUnlocked) return;
        await TrashDialog.OpenAsync(VaultKind.Authenticator, () => _viewModel.LoadEntriesAsync());
    }

    protected override void OnDisappearing()
    {
        TrashDialog.Cancel();
        ++_appearance;
        base.OnDisappearing();
        _viewModel.Deactivate();
    }

    protected override bool OnBackButtonPressed() => TrashDialog.GoBack() || base.OnBackButtonPressed();
}
