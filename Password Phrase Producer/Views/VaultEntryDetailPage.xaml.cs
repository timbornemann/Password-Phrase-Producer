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
    private readonly TaskCompletionSource<bool> _resultSource = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _lifetime = new();
    private PasswordVaultEntry _entry;
    private readonly Func<PasswordVaultEntry, PasswordChangeAction, Task<PasswordVaultEntry>>? _changePassword;
    private readonly Func<PasswordVaultEntry, int, bool, CancellationToken, Task<PasswordVaultEntry>>? _setBackupCodeUsed;
    private readonly PasswordVaultService? _vault;
    private BackupCodeRow? _revealedCode;
    private BackupCodeRow? _pendingCode;
    private bool _showUsed;
    private volatile bool _lockObserved;
    private bool _changing;
    private bool _closed;

    public bool HasNotes => !string.IsNullOrWhiteSpace(_entry.Notes) || !string.IsNullOrWhiteSpace(_entry.FreeText);

    public bool EditRequested { get; private set; }

    public VaultEntryDetailPage(PasswordVaultEntry entry,
        Func<PasswordVaultEntry, PasswordChangeAction, Task<PasswordVaultEntry>>? changePassword = null,
        Func<PasswordVaultEntry, int, bool, CancellationToken, Task<PasswordVaultEntry>>? setBackupCodeUsed = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        _entry = entry.Clone();
        _changePassword = changePassword;
        _setBackupCodeUsed = setBackupCodeUsed;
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
        Func<PasswordVaultEntry, PasswordChangeAction, Task<PasswordVaultEntry>>? changePassword = null,
        Func<PasswordVaultEntry, int, bool, CancellationToken, Task<PasswordVaultEntry>>? setBackupCodeUsed = null)
    {
        ArgumentNullException.ThrowIfNull(navigation);
        ArgumentNullException.ThrowIfNull(entry);

        var page = new VaultEntryDetailPage(entry, changePassword, setBackupCodeUsed);
        var host = new NavigationPage(page);
        try
        {
            await navigation.PushModalAsync(host);
            try { await page._resultSource.Task; }
            finally
            {
                if (navigation.ModalStack.LastOrDefault() == host) await navigation.PopModalAsync();
            }
            return page.EditRequested;
        }
        finally { page.ClearSensitiveState(); }
    }

    private void Finish(bool edit = false)
    {
        if (_closed || _resultSource.Task.IsCompleted) return;
        _lifetime.Cancel();
        HideBackupCode();
        EditRequested = edit;
        _resultSource.TrySetResult(edit);
    }

    private void OnCloseClicked(object? sender, EventArgs e) => Finish();

    private void OnEditTapped(object? sender, TappedEventArgs e)
    {
        if (_changing || _closed) return;
        Finish(edit: true);
    }

    private void RefreshEntry()
    {
        // The codes stay on the private snapshot, outside the UI binding tree.
        var display = _entry.Clone();
        display.BackupCodeUses = [];
        display.BackupCodes = [];
        BindingContext = display;
        AuthenticatorRow.Entry = _changePassword is null ? null : display;
        if (_changePassword is not null) AutofillSettings.Load(display);
        CurrentPasswordCaption.Text = _changePassword is null ? "Passwort" : "Aktuelles Passwort";
        PasswordAgeNotice.IsVisible = _changePassword is not null && _entry.IsPasswordChangeDue;
        PendingPasswordSection.IsVisible = _changePassword is not null && !string.IsNullOrEmpty(_entry.PendingPassword);
        PreviousPasswordSection.IsVisible = _changePassword is not null && !string.IsNullOrEmpty(_entry.PreviousPassword);
        RefreshBackupCodes();
    }

    private void RefreshBackupCodes()
    {
        ClearBackupCodes();

        // The data vault shares this page but never supplies password actions.
        if (_changePassword is null || _entry.BackupCodes.Length == 0) return;
        var total = _entry.BackupCodes.Length;
        var available = _entry.AvailableBackupCodeCount;
        BackupCodeCount.Text = $"{available} / {total} verfügbar";
        BackupCodeWarning.IsVisible = _entry.HasLowBackupCodes;
        BackupCodeWarning.Text = available == 0
            ? "Keine Codes mehr verfügbar. Erstelle beim Anbieter neue Backup-Codes."
            : "Weniger als drei Codes übrig. Erstelle bald neue Backup-Codes beim Anbieter.";
        if (available == total) _showUsed = false;
        ShowUsedCodes.IsVisible = available < total;
        ShowUsedCodes.Text = _showUsed ? "Verwendete ausblenden" : $"Verwendete anzeigen ({total - available})";
        for (var index = 0; index < total; index++)
        {
            var usedAt = _entry.GetBackupCodeUsedAt(index);
            if (usedAt is null || _showUsed) BackupCodeRows.Add(new BackupCodeRow(index, usedAt, this));
        }
        BackupCodesSection.IsVisible = true;
    }

    private void OnReleaseTotp(object? sender, EventArgs e)
    {
        if (_closed || _changing || _vault?.IsUnlocked != true) return;
        HideBackupCode();
        TotpDialog.Release(AuthenticatorRow);
    }

    private bool CanUseBackupCodes => !_lockObserved && !_closed && !_resultSource.Task.IsCompleted && !_lifetime.IsCancellationRequested &&
        _vault?.IsUnlocked == true && !TotpDialog.IsVisible && !_entry.IsDeleted;

    private bool IsCurrentCode(BackupCodeRow row, bool used = false) =>
        CanUseBackupCodes && row.Parent == BackupCodeRows && row.Index < _entry.BackupCodes.Length &&
        _entry.GetBackupCodeUsedAt(row.Index).HasValue == used;

    private void OnShowUsedCodesClicked(object? sender, EventArgs e)
    {
        if (_changing || !CanUseBackupCodes) return;
        _showUsed = !_showUsed;
        RefreshBackupCodes();
    }

    private void ToggleBackupCode(BackupCodeRow row)
    {
        if (_changing || !IsCurrentCode(row)) return;
        var wasVisible = row == _revealedCode;
        HideBackupCode();
        if (wasVisible) return;

        _revealedCode = row;
        row.Display(_entry.BackupCodes[row.Index]);
    }

    private async Task CopyBackupCodeAsync(BackupCodeRow row)
    {
        if (_changing || !IsCurrentCode(row)) return;
        HideBackupCode();
        _changing = true;
        var revision = _entry.ModifiedAt;
        try
        {
            // The clipboard may queue this write. Check the owning page and the
            // original row again at the actual write, without capturing a code.
            var copied = await SensitiveClipboard.TryCopyCurrentAsync(() =>
                IsCurrentCode(row) && _entry.ModifiedAt == revision
                    ? (_entry.BackupCodes[row.Index], TimeSpan.FromSeconds(30)) : null, _lifetime.Token);
            if (!IsCurrentCode(row) || _entry.ModifiedAt != revision) return;
            if (!copied) ShowCodePrompt(row, "Der Backup-Code konnte nicht kopiert werden.", error: true);
            else if (_setBackupCodeUsed is not null)
                ShowCodePrompt(row, $"Backup-Code {row.Index + 1:D2} kopiert. Hast du ihn schon eingelöst?", copied: true);
        }
        finally { _changing = false; }
    }

    private void AskToMarkUsed(BackupCodeRow row)
    {
        if (_changing || !IsCurrentCode(row)) return;
        ShowCodePrompt(row, $"Hast du Backup-Code {row.Index + 1:D2} bereits eingelöst?");
    }

    private void ShowCodePrompt(BackupCodeRow row, string message, bool copied = false, bool error = false)
    {
        HideBackupCode();
        _pendingCode = error ? null : row;
        CodePromptText.Text = message;
        ConfirmCodeUse.IsVisible = !error;
        CancelCodeUse.Text = error ? "Schließen" : copied ? "Nicht jetzt" : "Abbrechen";
        BackupCodeRows.Children.Insert(BackupCodeRows.Children.IndexOf(row) + 1, CodePrompt);
        CodePrompt.IsVisible = true;
        Dispatcher.Dispatch(async () =>
        {
            if (!CanUseBackupCodes || !CodePrompt.IsVisible) return;
            try { await DetailScroll.ScrollToAsync(CodePrompt, ScrollToPosition.MakeVisible, true); }
            catch (Exception) { /* The page may have closed during layout. */ }
        });
    }

    private void OnCancelCodeUseClicked(object? sender, EventArgs e) => HideBackupCode();

    private async void OnConfirmCodeUseClicked(object? sender, EventArgs e)
    {
        if (_pendingCode is { } row) await ChangeCodeUsageAsync(row, used: true);
    }

    private async Task ChangeCodeUsageAsync(BackupCodeRow row, bool used)
    {
        if (_changing || _setBackupCodeUsed is null || !IsCurrentCode(row, used: !used)) return;
        HideBackupCode();
        _changing = true;
        BackupCodesSection.IsEnabled = false;
        SavingCodeUse.IsVisible = SavingCodeUse.IsRunning = true;
        try
        {
            var updated = await _setBackupCodeUsed(_entry, row.Index, used, _lifetime.Token);
            if (!IsCurrentCode(row, used: !used)) return;
            _entry = updated;
            RefreshEntry();
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
        catch (VaultEntryConflictException ex)
        {
            if (!CanUseBackupCodes) return;
            _resultSource.TrySetException(ex);
            ClearSensitiveState();
        }
        catch (Exception)
        {
            if (IsCurrentCode(row, used: !used))
                ShowCodePrompt(row, "Der Status konnte nicht gespeichert werden. Bitte öffne den Eintrag erneut.", error: true);
        }
        finally
        {
            SavingCodeUse.IsVisible = SavingCodeUse.IsRunning = false;
            BackupCodesSection.IsEnabled = true;
            _changing = false;
        }
    }

    private void HideBackupCode()
    {
        _revealedCode?.Display(null);
        _revealedCode = null;
        _pendingCode = null;
        CodePrompt.IsVisible = false;
        if (CodePrompt.Parent == BackupCodeRows) BackupCodeRows.Children.Remove(CodePrompt);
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
        private readonly Label? _value;
        private readonly ImageButton? _toggle;
        public int Index { get; }

        public BackupCodeRow(int index, DateTimeOffset? usedAt, VaultEntryDetailPage owner)
        {
            Index = index;
            BindingContext = index;
            ColumnDefinitions = new ColumnDefinitionCollection(
                new ColumnDefinition(GridLength.Auto), new ColumnDefinition(GridLength.Star), new ColumnDefinition(GridLength.Auto));
            ColumnSpacing = 6;
            var number = new Label
            {
                Text = (index + 1).ToString("D2"), FontSize = 12, FontAttributes = FontAttributes.Bold,
                VerticalOptions = LayoutOptions.Center
            };
            number.SetDynamicResource(Label.TextColorProperty, "TextTertiary");
            this.Add(number);

            if (usedAt is { } date)
            {
                var status = new Label
                {
                    AutomationId = $"VaultBackupCodeUsed{index + 1}",
                    Text = $"Verwendet am {date:dd.MM.yyyy}",
                    FontSize = 12, VerticalOptions = LayoutOptions.Center
                };
                status.SetDynamicResource(Label.TextColorProperty, "TextTertiary");
                this.Add(status, 1);
                if (owner._setBackupCodeUsed is not null)
                {
                    var undo = new Button
                    {
                        AutomationId = $"VaultBackupCodeUndo{index + 1}", Text = "Rückgängig",
                        FontSize = 12, CornerRadius = 4, Padding = new Thickness(8, 4)
                    };
                    undo.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
                    undo.SetDynamicResource(Button.TextColorProperty, "TextSecondary");
                    SemanticProperties.SetDescription(undo, $"Backup-Code {index + 1} wieder als verfügbar markieren");
                    undo.Clicked += async (_, _) => await owner.ChangeCodeUsageAsync(this, used: false);
                    this.Add(undo, 2);
                }
                return;
            }

            _value = new Label
            {
                AutomationId = $"VaultBackupCode{index + 1}", FontSize = 14,
                LineBreakMode = LineBreakMode.CharacterWrap, VerticalOptions = LayoutOptions.Center
            };
            _value.SetDynamicResource(Label.TextColorProperty, "TextSecondary");
            var field = new Border
            {
                StrokeThickness = 0, StrokeShape = new RoundRectangle { CornerRadius = 4 },
                Padding = new Thickness(8, 8), Content = _value
            };
            field.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
            this.Add(field, 1);

            _toggle = new ImageButton
            {
                AutomationId = $"VaultBackupCodeToggle{index + 1}", WidthRequest = 40,
                HeightRequest = 44, Padding = 12, VerticalOptions = LayoutOptions.Center
            };
            _toggle.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
            _toggle.Clicked += (_, _) => owner.ToggleBackupCode(this);
            this.Add(_toggle, 2);

            ColumnDefinitions.Add(new ColumnDefinition(GridLength.Auto));
            var copy = new ImageButton
            {
                AutomationId = $"VaultBackupCodeCopy{index + 1}", Source = "copy.png",
                WidthRequest = 40, HeightRequest = 44, Padding = 12, VerticalOptions = LayoutOptions.Center
            };
            copy.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
            SemanticProperties.SetDescription(copy, $"Backup-Code {index + 1} kopieren");
            ToolTipProperties.SetText(copy, "Kopieren");
            copy.Clicked += async (_, _) => await owner.CopyBackupCodeAsync(this);
            this.Add(copy, 3);

            if (owner._setBackupCodeUsed is not null)
            {
                ColumnDefinitions.Add(new ColumnDefinition(GridLength.Auto));
                var mark = new Button
                {
                    AutomationId = $"VaultBackupCodeMark{index + 1}", Text = "✓", FontSize = 18,
                    WidthRequest = 40, HeightRequest = 44, CornerRadius = 4, Padding = 0,
                    VerticalOptions = LayoutOptions.Center
                };
                mark.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
                mark.SetDynamicResource(Button.TextColorProperty, "BrandAccent");
                SemanticProperties.SetDescription(mark, $"Backup-Code {index + 1} als verwendet markieren");
                ToolTipProperties.SetText(mark, "Als verwendet markieren");
                mark.Clicked += (_, _) => owner.AskToMarkUsed(this);
                this.Add(mark, 4);
            }
            Display(null);
        }

        public void Display(string? code)
        {
            if (_value is null || _toggle is null) return;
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
        if (CodePrompt.IsVisible)
        {
            HideBackupCode();
            return true;
        }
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
        _lockObserved = true;
        if (MainThread.IsMainThread) ClearSensitiveState();
        else Dispatcher.Dispatch(ClearSensitiveState);
    }

    private void ClearSensitiveState()
    {
        if (_closed) return;
        _closed = true;
        _lifetime.Cancel();
        _lifetime.Dispose();
        if (_vault is not null) _vault.Locked -= OnVaultLocked;
        TotpDialog.Cancel();
        AuthenticatorRow.Entry = null;
        AutofillSettings.Clear();
        ClearBackupCodes();
        _resultSource.TrySetResult(false);
        BindingContext = null;
        SensitivePageTextClearer.Clear(Content);
        _entry = new PasswordVaultEntry();
    }
}

