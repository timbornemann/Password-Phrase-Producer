using System;
using System.Threading.Tasks;
using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Controls.Shapes;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Password_Phrase_Producer.Views;

public partial class VaultEntryDetailPage : ContentPage
{
    private readonly TaskCompletionSource<bool> _resultSource = new();
    private PasswordVaultEntry _entry;
    private readonly Func<PasswordVaultEntry, PasswordChangeAction, Task<PasswordVaultEntry>>? _changePassword;
    private readonly PasswordVaultService? _vault;
    private BackupCodeRow? _revealedCode;
    private bool _changing;
    private bool _closed;

    public bool HasNotes => !string.IsNullOrWhiteSpace(_entry.Notes) || !string.IsNullOrWhiteSpace(_entry.FreeText);

    public bool EditRequested { get; private set; }

    public VaultEntryDetailPage(PasswordVaultEntry entry,
        Func<PasswordVaultEntry, PasswordChangeAction, Task<PasswordVaultEntry>>? changePassword = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        _entry = entry.Clone();
        _changePassword = changePassword;
        NavigationPage.SetHasNavigationBar(this, false);
        InitializeComponent();
        RefreshEntry();
        if (changePassword is not null)
        {
            _vault = Application.Current?.Handler?.MauiContext?.Services.GetService<PasswordVaultService>();
            if (_vault is not null) _vault.Locked += OnVaultLocked;
        }
    }

    public static async Task<bool> ShowAsync(INavigation navigation, PasswordVaultEntry entry,
        Func<PasswordVaultEntry, PasswordChangeAction, Task<PasswordVaultEntry>>? changePassword = null)
    {
        ArgumentNullException.ThrowIfNull(navigation);
        ArgumentNullException.ThrowIfNull(entry);

        var page = new VaultEntryDetailPage(entry, changePassword);
        var host = new NavigationPage(page);
        try
        {
            await navigation.PushModalAsync(host);
            await page._resultSource.Task;
            if (navigation.ModalStack.LastOrDefault() == host) await navigation.PopModalAsync();
            return page.EditRequested;
        }
        finally { page.ClearSensitiveState(); }
    }

    private void Finish(bool edit = false)
    {
        if (_closed || _resultSource.Task.IsCompleted) return;
        HideBackupCode();
        EditRequested = edit;
        _resultSource.TrySetResult(edit);
    }

    private void OnCloseTapped(object? sender, TappedEventArgs e) => Finish();

    private void OnCloseClicked(object? sender, EventArgs e) => Finish();

    private void OnEditTapped(object? sender, TappedEventArgs e)
    {
        if (_changing || _closed) return;
        Finish(edit: true);
    }

    private void RefreshEntry()
    {
        ClearBackupCodes();
        BindingContext = _entry;
        AuthenticatorRow.Entry = _changePassword is null ? null : _entry;
        CurrentPasswordCaption.Text = _changePassword is null ? "Passwort" : "Aktuelles Passwort";
        PasswordAgeNotice.IsVisible = _changePassword is not null && _entry.IsPasswordChangeDue;
        PendingPasswordSection.IsVisible = _changePassword is not null && !string.IsNullOrEmpty(_entry.PendingPassword);
        PreviousPasswordSection.IsVisible = _changePassword is not null && !string.IsNullOrEmpty(_entry.PreviousPassword);

        // The data vault shares this page but never supplies password actions.
        if (_changePassword is null || _entry.BackupCodes.Length == 0) return;
        for (var index = 0; index < _entry.BackupCodes.Length; index++)
            BackupCodeRows.Add(new BackupCodeRow(index, ToggleBackupCode));
        BackupCodesSection.IsVisible = true;
    }

    private void OnReleaseTotp(object? sender, EventArgs e)
    {
        if (_closed || _changing || _vault?.IsUnlocked != true) return;
        HideBackupCode();
        TotpDialog.Release(AuthenticatorRow);
    }

    private void ToggleBackupCode(BackupCodeRow row)
    {
        var wasVisible = row == _revealedCode;
        HideBackupCode();
        if (wasVisible || _closed || _changing || _resultSource.Task.IsCompleted || _vault?.IsUnlocked != true ||
            row.Parent != BackupCodeRows || row.Index >= _entry.BackupCodes.Length) return;

        _revealedCode = row;
        row.Display(_entry.BackupCodes[row.Index]);
    }

    private void HideBackupCode()
    {
        _revealedCode?.Display(null);
        _revealedCode = null;
    }

    private void ClearBackupCodes()
    {
        HideBackupCode();
        BackupCodeRows.Clear();
        BackupCodesSection.IsVisible = false;
    }

    // Masked rows hold only a position. No secret is bound to the row or its button.
    private sealed class BackupCodeRow : Grid
    {
        private readonly Label _value;
        private readonly ImageButton _toggle;
        public int Index { get; }

        public BackupCodeRow(int index, Action<BackupCodeRow> toggle)
        {
            Index = index;
            BindingContext = index;
            ColumnDefinitions = new ColumnDefinitionCollection(
                new ColumnDefinition(GridLength.Auto), new ColumnDefinition(GridLength.Star), new ColumnDefinition(GridLength.Auto));
            ColumnSpacing = 8;
            var number = new Label
            {
                Text = (index + 1).ToString("D2"), FontSize = 12, FontAttributes = FontAttributes.Bold,
                VerticalOptions = LayoutOptions.Center
            };
            number.SetDynamicResource(Label.TextColorProperty, "TextTertiary");
            this.Add(number);

            _value = new Label
            {
                AutomationId = $"VaultBackupCode{index + 1}", FontSize = 14,
                LineBreakMode = LineBreakMode.CharacterWrap, VerticalOptions = LayoutOptions.Center
            };
            _value.SetDynamicResource(Label.TextColorProperty, "TextSecondary");
            var field = new Border
            {
                StrokeThickness = 0, StrokeShape = new RoundRectangle { CornerRadius = 4 },
                Padding = new Thickness(12, 8), Content = _value
            };
            field.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
            this.Add(field, 1);

            _toggle = new ImageButton
            {
                AutomationId = $"VaultBackupCodeToggle{index + 1}", WidthRequest = 40,
                HeightRequest = 44, Padding = 12, VerticalOptions = LayoutOptions.Center
            };
            _toggle.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
            _toggle.Clicked += (_, _) => toggle(this);
            this.Add(_toggle, 2);
            Display(null);
        }

        public void Display(string? code)
        {
            _value.Text = code ?? "••••••••";
            AutomationProperties.SetIsInAccessibleTree(_value, code is not null);
            _toggle.Source = code is null ? "eyeoff.png" : "eye.png";
            var action = code is null ? "anzeigen" : "verbergen";
            SemanticProperties.SetDescription(_toggle, $"Backup-Code {Index + 1} {action}");
        }
    }

    private async void OnConfirmPasswordClicked(object? sender, EventArgs e)
        => await ChangePasswordAsync(PasswordChangeAction.Confirm, "Passwortwechsel bestätigen", "Hast du das neue Passwort beim jeweiligen Dienst erfolgreich eingerichtet?", "Wechsel bestätigen");

    private async void OnDiscardPasswordClicked(object? sender, EventArgs e)
        => await ChangePasswordAsync(PasswordChangeAction.Discard, "Neues Passwort verwerfen", "Das vorgemerkte Passwort wird entfernt. Das aktuelle Passwort bleibt erhalten.", "Verwerfen");

    private async void OnDeletePreviousPasswordClicked(object? sender, EventArgs e)
        => await ChangePasswordAsync(PasswordChangeAction.ClearPrevious, "Vorheriges Passwort löschen", "Das vorherige Passwort wird aus diesem Eintrag entfernt.", "Löschen");

    private async Task ChangePasswordAsync(PasswordChangeAction action, string title, string message, string accept)
    {
        if (_changing || _closed || _changePassword is null || _vault?.IsUnlocked != true) return;
        HideBackupCode();
        _changing = true;
        try
        {
            if (!await DisplayAlert(title, message, accept, "Abbrechen") || _closed || !_vault.IsUnlocked) return;
            var updated = await _changePassword(_entry.Clone(), action);
            if (_closed || !_vault.IsUnlocked) return;
            _entry = updated;
            RefreshEntry();
        }
        catch (Exception ex)
        {
            if (!_closed) await DisplayAlert("Passwortwechsel", ex.Message, "OK");
            if (ex is VaultEntryConflictException) _resultSource.TrySetResult(false);
        }
        finally { _changing = false; }
    }

    private async void OnCopyUsernameTapped(object? sender, TappedEventArgs e)
    {
        if (string.IsNullOrEmpty(_entry.Username))
        {
            return;
        }

        if (_closed || _vault is { IsUnlocked: false } || !await SensitiveClipboard.TryCopyAsync(_entry.Username)) return;

        // Visual feedback - find the Border element
        Border? border = null;
        if (sender is TapGestureRecognizer tapRecognizer && tapRecognizer.Parent is Border b)
        {
            border = b;
        }
        else if (sender is Border borderDirect)
        {
            border = borderDirect;
        }

        if (border is not null)
        {
            await AnimateCopyButton(border);
        }
        await ToastService.ShowCopiedAsync("Benutzername");
    }

    private static async Task AnimateCopyButton(Border border)
    {
        var originalColor = border.BackgroundColor ?? Microsoft.Maui.Graphics.Color.FromArgb("#313B44");
        var highlightColor = Microsoft.Maui.Graphics.Color.FromArgb("#536D81");

        // Cancel any existing animations
        border.AbortAnimation("CopyButtonAnimation1");
        border.AbortAnimation("CopyButtonAnimation2");

        // Animate to highlight color
        var animation1 = new Animation(
            value => border.BackgroundColor = LerpColor(originalColor, highlightColor, value),
            0, 1, Easing.CubicOut);
        animation1.Commit(border, "CopyButtonAnimation1", 16, 150, Easing.CubicOut, (v, c) =>
        {
            // Ensure we're at highlight color when animation completes
            border.BackgroundColor = highlightColor;
        });

        await Task.Delay(150);

        // Animate back to original color
        var animation2 = new Animation(
            value => border.BackgroundColor = LerpColor(highlightColor, originalColor, value),
            0, 1, Easing.CubicIn);
        animation2.Commit(border, "CopyButtonAnimation2", 16, 200, Easing.CubicIn, (v, c) =>
        {
            // Ensure we're back to original color when animation completes
            border.BackgroundColor = originalColor;
        });

        await Task.Delay(200);
        
        // Final safety check - ensure original color is set
        border.BackgroundColor = originalColor;
    }

    private static Microsoft.Maui.Graphics.Color LerpColor(
        Microsoft.Maui.Graphics.Color from,
        Microsoft.Maui.Graphics.Color to,
        double t)
    {
        var r = from.Red + (to.Red - from.Red) * t;
        var g = from.Green + (to.Green - from.Green) * t;
        var b = from.Blue + (to.Blue - from.Blue) * t;
        var a = from.Alpha + (to.Alpha - from.Alpha) * t;
        return Microsoft.Maui.Graphics.Color.FromRgba(r, g, b, a);
    }

    private async void OnOpenUrlTapped(object? sender, TappedEventArgs e)
    {
        var url = _entry.Url;
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        url = url.Trim();
        if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            url = $"https://{url}";
        }

        try
        {
            HideBackupCode();
            await Launcher.OpenAsync(url);
        }
        catch (Exception ex)
        {
            await DisplayAlert("Fehler", $"Die URL konnte nicht geöffnet werden: {ex.Message}", "OK");
        }
    }

    protected override bool OnBackButtonPressed()
    {
        if (TotpDialog.Cancel()) return true;
        Finish();
        return true;
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        ClearSensitiveState();
    }

    private void OnVaultLocked(object? sender, EventArgs e)
    {
        if (MainThread.IsMainThread) ClearSensitiveState();
        else Dispatcher.Dispatch(ClearSensitiveState);
    }

    private void ClearSensitiveState()
    {
        _closed = true;
        if (_vault is not null) _vault.Locked -= OnVaultLocked;
        TotpDialog.Cancel();
        AuthenticatorRow.Entry = null;
        ClearBackupCodes();
        _resultSource.TrySetResult(false);
        BindingContext = null;
        SensitivePageTextClearer.Clear(Content);
        _entry = new PasswordVaultEntry();
    }
}

