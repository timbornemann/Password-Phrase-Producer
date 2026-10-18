using System;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Maui;
using Microsoft.Maui.Controls;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Vault;
using Password_Phrase_Producer.Windows.PasswordGenerationWindows;

namespace Password_Phrase_Producer.Views;

public class PasswordGeneratorHostView : ContentView
{
    private readonly Button _addToVaultButton;
    private readonly IPasswordResultProvider? _resultProvider;
    private PasswordVaultService? _vaultService;
    private readonly Func<string, Task>? _usePassword;
    private bool _usingPassword;

    public PasswordGeneratorHostView(View content, Func<string, Task>? usePassword = null)
    {
        ArgumentNullException.ThrowIfNull(content);

        _usePassword = usePassword;
        _resultProvider = content as IPasswordResultProvider ?? FindResultProvider(content);
        _vaultService = ResolveVaultService();

        _addToVaultButton = CreateAddToVaultButton();

        var layout = new Grid
        {
            RowSpacing = 16,
            RowDefinitions =
            {
                new RowDefinition { Height = GridLength.Star },
                new RowDefinition { Height = GridLength.Auto }
            }
        };

        layout.Children.Add(content);
        Grid.SetRow(content, 0);

        if (content is IPasswordGeneratorActionHost actionHost && actionHost.TrySetAddToVaultAction(_addToVaultButton))
        {
            layout.RowDefinitions.Clear();
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Star });
        }
        else
        {
            layout.Children.Add(_addToVaultButton);
            Grid.SetRow(_addToVaultButton, 1);
        }

        Content = layout;

        UpdateButtonState();

        if (_resultProvider is not null)
        {
            _resultProvider.PasswordGenerated += OnPasswordGenerated;
            _resultProvider.PasswordCleared += OnPasswordCleared;
        }
    }

    protected override void OnParentSet()
    {
        base.OnParentSet();

        if (Parent is null)
        {
            DetachEvents();
        }
    }

    private Button CreateAddToVaultButton()
    {
        var button = new Button
        {
            Text = _usePassword is null ? "Im Tresor verwenden" : "Passwort übernehmen",
            HorizontalOptions = LayoutOptions.Fill,
            IsEnabled = false
        };

        if (Application.Current?.Resources.TryGetValue("SecondaryButtonStyle", out var styleObj) == true && styleObj is Style style)
        {
            button.Style = style;
        }

        button.Clicked += OnAddToVaultClicked;

        return button;
    }

    private void OnPasswordGenerated(object? sender, string password)
    {
        UpdateButtonState();
    }

    private void OnPasswordCleared(object? sender, EventArgs e)
    {
        UpdateButtonState();
    }

    public void ClearSensitiveState()
    {
        _resultProvider?.ClearGeneratedPassword();
        UpdateButtonState();
    }

    private void UpdateButtonState()
    {
        var hasPassword = !string.IsNullOrWhiteSpace(_resultProvider?.LastGeneratedPassword);
        var canUseVault = _usePassword is not null || GetVaultService() is not null;
        _addToVaultButton.IsEnabled = !_usingPassword && hasPassword && canUseVault;
    }

    private async void OnAddToVaultClicked(object? sender, EventArgs e)
    {
        var password = _resultProvider?.LastGeneratedPassword;
        if (_usingPassword || string.IsNullOrEmpty(password)) return;
        _usingPassword = true;
        UpdateButtonState();
        try
        {
            if (_usePassword is not null)
            {
                await _usePassword(password);
                return;
            }
            var request = VaultNavigationCoordinator.SetPendingPassword(password);
            try
            {
                if (Shell.Current is null) throw new InvalidOperationException("Der Passwort-Tresor konnte nicht geöffnet werden.");
                await Shell.Current.GoToAsync("//vault");
            }
            catch
            {
                VaultNavigationCoordinator.ClearPendingRequest(request.Id);
                throw;
            }
        }
        catch (Exception ex)
        {
            if (Application.Current?.MainPage is Page page)
                await page.DisplayAlert("Passwort übernehmen", ex.Message, "OK");
        }
        finally
        {
            _usingPassword = false;
            UpdateButtonState();
        }
    }

    private void DetachEvents()
    {
        if (_resultProvider is not null)
        {
            _resultProvider.PasswordGenerated -= OnPasswordGenerated;
            _resultProvider.PasswordCleared -= OnPasswordCleared;
        }

        _addToVaultButton.Clicked -= OnAddToVaultClicked;
    }

    private static IPasswordResultProvider? FindResultProvider(object element)
    {
        if (element is IPasswordResultProvider provider)
        {
            return provider;
        }

        if (element is Element view)
        {
            foreach (var child in view.LogicalChildren)
            {
                if (child is IPasswordResultProvider childProvider)
                {
                    return childProvider;
                }

                var descendantProvider = FindResultProvider(child);
                if (descendantProvider is not null)
                {
                    return descendantProvider;
                }
            }
        }

        return null;
    }

    private PasswordVaultService? GetVaultService()
    {
        if (_vaultService is not null)
        {
            return _vaultService;
        }

        _vaultService = ResolveVaultService();
        return _vaultService;
    }

    private static PasswordVaultService? ResolveVaultService()
    {
        try
        {
            return Application.Current?.Handler?.MauiContext?.Services.GetService<PasswordVaultService>();
        }
        catch
        {
            return null;
        }
    }
}

public interface IPasswordResultProvider
{
    event EventHandler<string> PasswordGenerated;

    event EventHandler PasswordCleared;

    string? LastGeneratedPassword { get; }

    void ClearGeneratedPassword();
}
