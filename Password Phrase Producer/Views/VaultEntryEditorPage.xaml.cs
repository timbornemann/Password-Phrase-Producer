using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Text;
using Microsoft.Maui.Controls;
using Microsoft.Maui.ApplicationModel;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Password_Phrase_Producer.Views;

public enum VaultEntryEditorKind { Data, NewPassword, ExistingPassword }

public sealed record VaultEntryEditorResult(PasswordVaultEntry Entry, bool ConfirmPasswordChange = false);

public partial class VaultEntryEditorPage : ContentPage
{
    private readonly TaskCompletionSource<VaultEntryEditorResult?> _resultSource = new();
    private readonly List<string> _availableCategories = new();
    private Page? _modalHost;
    private readonly VaultEntryEditorKind _kind;
    private readonly PasswordVaultService? _vault;
    private PasswordVaultEntry? _backupCodeSnapshot;
    private bool _isGenerating;
    private bool _closed;
    private bool _saving;
    private bool _closing;

    public VaultEntryEditorPage(PasswordVaultEntry entry, string title, IEnumerable<string>? availableCategories,
        VaultEntryEditorKind kind = VaultEntryEditorKind.Data, string? generatedPassword = null)
    {
        ArgumentNullException.ThrowIfNull(entry);

        SetAvailableCategories(availableCategories);

        InitializeComponent();
        _kind = kind;
        var draft = entry.Clone();
        if (kind != VaultEntryEditorKind.Data)
        {
            AuthenticatorSection.IsVisible = true;
            RefreshAuthenticatorLink(draft);
            // Detach the original codes and their identities from the visual binding context.
            _backupCodeSnapshot = new PasswordVaultEntry();
            _backupCodeSnapshot.CopyBackupCodesFrom(draft);
            CodeEditor.LoadCodes(_backupCodeSnapshot);
            CodeEditor.IsVisible = true;
            draft.BackupCodes = [];
        }
        BindingContext = draft;
        Title = title;
        HeaderLabel.Text = title;
        var hasCurrentPassword = kind == VaultEntryEditorKind.ExistingPassword && !string.IsNullOrEmpty(entry.Password);
        CurrentPasswordSection.IsVisible = hasCurrentPassword;
        PasswordInputLabel.Text = hasCurrentPassword ? "Neues Passwort" : "Passwort";
        PasswordInput.Text = generatedPassword ?? (hasCurrentPassword ? entry.PendingPassword : entry.Password);
        GeneratePasswordButton.IsVisible = kind != VaultEntryEditorKind.Data;
        PendingPasswordHint.IsVisible = hasCurrentPassword;
        if (kind != VaultEntryEditorKind.Data)
        {
            _vault = Application.Current?.Handler?.MauiContext?.Services.GetService<PasswordVaultService>();
            if (_vault is not null) _vault.Locked += OnVaultLocked;
            AutofillSettings.Load(draft, () => !_closed && !_saving && _vault?.IsUnlocked == true);
        }
        UpdateCategorySuggestions(entry.Category, false);
    }

    public Task<VaultEntryEditorResult?> Result => _resultSource.Task;

    public ObservableCollection<string> CategorySuggestions { get; } = new();

    public static async Task<VaultEntryEditorResult?> ShowAsync(INavigation? navigation, PasswordVaultEntry entry, string title, IEnumerable<string>? availableCategories,
        VaultEntryEditorKind kind = VaultEntryEditorKind.Data, string? generatedPassword = null)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var page = new VaultEntryEditorPage(entry, title, availableCategories, kind, generatedPassword);
        var (navigationHost, diagnostics) = ResolveNavigationHost(navigation);
        var modalHost = page.CreateModalHost();

        try
        {
            if (MainThread.IsMainThread)
            {
                await navigationHost.PushModalAsync(modalHost);
            }
            else
            {
                await MainThread.InvokeOnMainThreadAsync(() => navigationHost.PushModalAsync(modalHost));
            }
        }
        catch (NullReferenceException ex)
        {
            page.ClearSensitiveState();
            var message = $"Beim Öffnen des Passwort Tresor-Editors trat eine NullReferenceException im Navigationssystem auf.";
            Debug.WriteLine($"[VaultEntryEditorPage] {message}\n{ex}");
            throw CreateNavigationException(message, diagnostics, navigationHost, ex);
        }
        catch (Exception ex)
        {
            page.ClearSensitiveState();
            var message = $"PushModalAsync für den Passwort Tresor-Editor ist fehlgeschlagen ({navigationHost.GetType().FullName}). Grund: {ex.Message}";
            Debug.WriteLine($"[VaultEntryEditorPage] {message}\n{ex}");
            throw CreateNavigationException(message, diagnostics, navigationHost, ex);
        }

        var result = await page.Result.ConfigureAwait(false);
        await page.CloseAsync().ConfigureAwait(false);
        await MainThread.InvokeOnMainThreadAsync(page.ClearSensitiveState);
        return result;
    }

    private void SetAvailableCategories(IEnumerable<string>? availableCategories)
    {
        _availableCategories.Clear();

        if (availableCategories is null)
        {
            return;
        }

        var normalized = NormalizeCategories(availableCategories);
        if (normalized.Count == 0)
        {
            return;
        }

        _availableCategories.AddRange(normalized);
    }

    private static List<string> NormalizeCategories(IEnumerable<string>? availableCategories)
    {
        if (availableCategories is null)
        {
            return new List<string>();
        }

        return availableCategories
            .Where(category => !string.IsNullOrWhiteSpace(category))
            .Select(category => category.Trim())
            .Distinct(StringComparer.CurrentCultureIgnoreCase)
            .OrderBy(category => category, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    private async void OnSaveClicked(object? sender, EventArgs e)
    {
        if (_saving || _closed || _isGenerating || TotpDialog.IsVisible || _kind != VaultEntryEditorKind.Data && _vault?.IsUnlocked != true) return;
        _saving = true;
        try
        {
            if (BindingContext is not PasswordVaultEntry entry) return;
            if (!AutofillSettings.CanSave())
            {
                await EditorScroll.ScrollToAsync(AutofillSettings, ScrollToPosition.Start, true);
                return;
            }
            string[] codes = [];
            bool replaceAll = false;
            if (_kind != VaultEntryEditorKind.Data && !CodeEditor.TryGetCodes(out codes, out replaceAll))
            {
                // The Save button may be several screens below a long list of codes.
                await EditorScroll.ScrollToAsync(CodeEditor, ScrollToPosition.Start, true);
                return;
            }
            var candidate = PasswordInput.Text ?? string.Empty;
            var result = entry.Clone();
            if (_kind == VaultEntryEditorKind.ExistingPassword && !string.IsNullOrEmpty(candidate))
            {
                var replace = PasswordChangeWorkflow.RequiresReplacementConfirmation(entry, candidate);
                if (replace && !await DisplayAlert("Neues Passwort ersetzen?", "Das bereits vorgemerkte Passwort wird ersetzt. Das aktuelle Passwort bleibt erhalten.", "Ersetzen", "Abbrechen")) return;
                if (_closed || _vault?.IsUnlocked != true) return;
                result = PasswordChangeWorkflow.WithCandidate(entry, candidate, replace);
            }
            else if (_kind != VaultEntryEditorKind.ExistingPassword)
                result.Password = candidate;

            var confirmPasswordChange = false;
            if (_kind == VaultEntryEditorKind.ExistingPassword && !string.IsNullOrEmpty(result.PendingPassword) &&
                string.Equals(candidate, result.PendingPassword, StringComparison.Ordinal))
            {
                const string accept = "Ja, übernehmen";
                const string defer = "Nur vormerken";
                var choice = await DisplayActionSheet("Passwort beim Dienst bereits geändert?", "Abbrechen", null, accept, defer);
                if (_closed || _vault?.IsUnlocked != true || choice != accept && choice != defer) return;
                confirmPasswordChange = choice == accept;
            }
            if (_kind != VaultEntryEditorKind.Data)
            {
                if (replaceAll)
                {
                    var newList = codes.Length == 1 ? "1 Code" : $"{codes.Length} Codes";
                    var message = $"Die neue Liste enthält {newList}. Beim Speichern werden alle bisherigen " +
                                  "Backup-Codes und ihr Nutzungsstatus ersetzt. Alle neuen Codes gelten als unbenutzt.";
                    if (!await DisplayAlert("Liste ersetzen?", message, "Liste ersetzen", "Zurück")) return;
                }
                if (_closed || _vault?.IsUnlocked != true || _backupCodeSnapshot is null) return;
                // Restore only the original code state. Keep edited fields and the current 2FA link.
                result.CopyBackupCodesFrom(_backupCodeSnapshot);
                try
                {
                    result.SetBackupCodes(codes, replaceAll);
                }
                catch (InvalidDataException ex)
                {
                    await DisplayAlert("Backup-Codes", ex.Message, "OK");
                    return;
                }
            }
            _resultSource.TrySetResult(new VaultEntryEditorResult(result, confirmPasswordChange));
        }
        finally { _saving = false; }
    }

    private void RefreshAuthenticatorLink(PasswordVaultEntry draft, string? selected = null)
    {
        var linked = draft.AuthenticatorEntryId.HasValue;
        LinkButton.Text = linked ? "Ändern" : "Verknüpfen";
        UnlinkButton.IsVisible = linked;
        LinkStatus.Text = selected ?? (linked ? "Konto verknüpft" : "Optional");
    }

    private void OnLinkAuthenticator(object? sender, EventArgs e)
    {
        if (_closed || _saving || _vault?.IsUnlocked != true || BindingContext is not PasswordVaultEntry draft) return;
        TotpDialog.Pick(account =>
        {
            if (_closed || !_vault.IsUnlocked || BindingContext != draft) return;
            draft.AuthenticatorEntryId = account.Id;
            RefreshAuthenticatorLink(draft, $"{account.Issuer} · {account.AccountName}");
        });
    }

    private void OnUnlinkAuthenticator(object? sender, EventArgs e)
    {
        if (_closed || _saving || _vault?.IsUnlocked != true || BindingContext is not PasswordVaultEntry draft) return;
        draft.AuthenticatorEntryId = null;
        RefreshAuthenticatorLink(draft, "Verknüpfung wird beim Speichern entfernt.");
    }

    private async void OnGeneratePasswordClicked(object? sender, EventArgs e)
    {
        if (_isGenerating || _saving || _closed || _vault?.IsUnlocked != true) return;
        _isGenerating = true;
        try
        {
            var password = await PasswordGenerationPickerPage.ShowAsync(Navigation);
            if (!_closed && _vault.IsUnlocked && password is not null) PasswordInput.Text = password;
        }
        catch (Exception ex)
        {
            if (!_closed) await DisplayAlert("Passwort erstellen", ex.Message, "OK");
        }
        finally
        {
            _isGenerating = false;
            if (_closed) await CloseAsync();
        }
    }

    private void OnCancelClicked(object? sender, EventArgs e)
    {
        _resultSource.TrySetResult(null);
    }

    private void OnCloseTapped(object? sender, TappedEventArgs e)
        => OnCancelClicked(sender, EventArgs.Empty);

    private void OnCategoryTextChanged(object? sender, TextChangedEventArgs e)
    {
        var isFocused = CategoryEntry?.IsFocused ?? false;
        UpdateCategorySuggestions(e.NewTextValue, isFocused);
    }

    private void OnCategoryEntryFocused(object? sender, FocusEventArgs e)
        => UpdateCategorySuggestions(CategoryEntry?.Text, true);

    private void OnCategoryEntryUnfocused(object? sender, FocusEventArgs e)
    {
        if (CategorySuggestionsView is not null)
        {
            CategorySuggestionsView.IsVisible = false;
        }
    }

    private void OnCategorySuggestionTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is not string category)
        {
            return;
        }

        if (CategoryEntry is not null)
        {
            CategoryEntry.Text = category;
            CategoryEntry.CursorPosition = category.Length;
        }

        if (CategorySuggestionsView is not null)
        {
            CategorySuggestionsView.IsVisible = false;
        }
    }

    private void UpdateCategorySuggestions(string? query, bool showSuggestions)
    {
        var available = _availableCategories
            .Where(category => !string.IsNullOrWhiteSpace(category))
            .ToList();

        if (available.Count == 0)
        {
            CategorySuggestions.Clear();
            if (CategorySuggestionsView is not null)
            {
                CategorySuggestionsView.IsVisible = false;
            }
            return;
        }

        var normalizedQuery = query?.Trim() ?? string.Empty;

        var suggestions = string.IsNullOrEmpty(normalizedQuery)
            ? available
            : available.Where(category => category.Contains(normalizedQuery, StringComparison.CurrentCultureIgnoreCase));

        var distinctSuggestions = suggestions
            .Where(category => !string.Equals(category, normalizedQuery, StringComparison.CurrentCultureIgnoreCase))
            .Take(8)
            .ToList();

        CategorySuggestions.Clear();
        foreach (var suggestion in distinctSuggestions)
        {
            CategorySuggestions.Add(suggestion);
        }

        if (CategorySuggestionsView is not null)
        {
            CategorySuggestionsView.IsVisible = showSuggestions && CategorySuggestions.Count > 0;
        }
    }

    protected override bool OnBackButtonPressed()
    {
        if (TotpDialog.Cancel()) return true;
        if (AutofillSettings.CancelSelection()) return true;
        if (_saving || CodeEditor.CancelReplacement()) return true;
        if (!_resultSource.Task.IsCompleted)
        {
            _resultSource.TrySetResult(null);
        }

        return true;
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        // Opening the method picker must not discard the entry draft.
        if (_isGenerating && !_closed && _vault?.IsUnlocked == true) return;
        ClearSensitiveState();
    }

    private void OnVaultLocked(object? sender, EventArgs e)
    {
        if (MainThread.IsMainThread) ClearSensitiveState();
        else Dispatcher.Dispatch(ClearSensitiveState);
    }

    private void ClearSensitiveState()
    {
        if (_closed) return;
        _closed = true;
        if (_vault is not null) _vault.Locked -= OnVaultLocked;
        TotpDialog.Cancel();
        _resultSource.TrySetResult(null);
        BindingContext = null;
        _backupCodeSnapshot = null;
        CodeEditor.Clear();
        AutofillSettings.Clear();
        SensitivePageTextClearer.Clear(Content);
        CategorySuggestions.Clear();
        _availableCategories.Clear();
    }

    private async Task CloseAsync()
    {
        if (_closing) return;
        var navigationHost = Shell.Current?.Navigation
            ?? Navigation
            ?? Application.Current?.MainPage?.Navigation;

        if (navigationHost is null)
        {
            return;
        }
        _closing = true;

        async Task PopAsync()
        {
            var target = _modalHost ?? (Page)this;

            if (!navigationHost.ModalStack.Contains(target) && target is NavigationPage navigationPage)
            {
                var containedPage = navigationPage.Navigation?
                    .NavigationStack
                    .FirstOrDefault();

                containedPage ??= navigationPage.CurrentPage;
                if (containedPage == this && navigationHost.ModalStack.Contains(navigationPage))
                {
                    target = navigationPage;
                }
            }

            if (!navigationHost.ModalStack.Contains(target))
            {
                return;
            }

            if (!ReferenceEquals(navigationHost.ModalStack.LastOrDefault(), target))
            {
                Debug.WriteLine("[VaultEntryEditorPage] Das zu schließende Modal befindet sich nicht oben auf dem Stack. Abbruch, um unerwartete Navigation zu vermeiden.");
                return;
            }

            if (navigationHost.ModalStack.Contains(target))
            {
                await navigationHost.PopModalAsync().ConfigureAwait(false);
                _modalHost = null;
            }
        }

        try
        {
            if (MainThread.IsMainThread)
            {
                await PopAsync().ConfigureAwait(false);
            }
            else
            {
                await MainThread.InvokeOnMainThreadAsync(PopAsync);
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[VaultEntryEditorPage] Fehler beim Schließen des Editors: {ex}");
        }
        finally { _closing = false; }
    }

    private Page CreateModalHost()
    {
        NavigationPage.SetHasNavigationBar(this, false);
        NavigationPage.SetBackButtonTitle(this, string.Empty);

        var navigationPage = new NavigationPage(this)
        {
            Title = Title
        };

        _modalHost = navigationPage;
        return navigationPage;
    }

    private static (INavigation Host, string Diagnostics) ResolveNavigationHost(INavigation? navigation)
    {
        var candidateLog = new StringBuilder();
        INavigation? resolved = null;

        foreach (var candidate in GetNavigationCandidates(navigation))
        {
            INavigation? value = null;
            Exception? error = null;

            try
            {
                value = candidate.Resolver();
            }
            catch (Exception ex)
            {
                error = ex;
            }

            candidateLog.Append("• ")
                .Append(candidate.Description)
                .Append(": ")
                .AppendLine(value is null ? "null" : value.GetType().FullName);

            if (error is not null)
            {
                candidateLog.Append("    Ausnahme: ")
                    .Append(error.GetType().FullName)
                    .Append(": ")
                    .AppendLine(error.Message);
            }

            if (resolved is null && value is not null)
            {
                resolved = value;
            }
        }

        if (resolved is null)
        {
            var diagnostics = candidateLog.ToString();
            const string message = "Kein Navigationsstack verfügbar, um den Passwort Tresor-Editor zu öffnen.";

            throw CreateNavigationException(message, diagnostics, resolved, null);
        }

        var finalDiagnostics = BuildNavigationDiagnostics(resolved, navigation, candidateLog.ToString());
        return (resolved, finalDiagnostics);
    }

    private static IEnumerable<(string Description, Func<INavigation?> Resolver)> GetNavigationCandidates(INavigation? navigation)
    {
        yield return ("Shell.Current.CurrentPage.Navigation", () => Shell.Current?.CurrentPage?.Navigation);
        yield return ("Shell.Current.Navigation", () => Shell.Current?.Navigation);
        yield return ("Übergebene Navigation", () => navigation);
        yield return ("Application.Current.MainPage.Navigation", () => Application.Current?.MainPage?.Navigation);
    }

    private static string BuildNavigationDiagnostics(INavigation navigationHost, INavigation? requestedNavigation, string candidateLog)
    {
        var builder = new StringBuilder();

        if (!string.IsNullOrWhiteSpace(candidateLog))
        {
            builder.AppendLine("Untersuchte Navigationsquellen:")
                .Append(candidateLog);
        }

        builder.AppendLine("Verwendeter Navigator:")
            .Append("• Typ: ")
            .AppendLine(navigationHost.GetType().FullName);

        AppendNavigationStackInfo("NavigationStack", () => navigationHost.NavigationStack, builder);
        AppendNavigationStackInfo("ModalStack", () => navigationHost.ModalStack, builder);

        builder.AppendLine()
            .AppendLine("Shell-Zustand:");

        AppendStateValue(builder, "Shell.Current", () => Shell.Current);
        AppendStateValue(builder, "Shell.Current.CurrentPage", () => Shell.Current?.CurrentPage);
        AppendStateValue(builder, "Shell.Current.Navigation", () => Shell.Current?.Navigation);

        builder.AppendLine()
            .AppendLine("Application-Zustand:");

        AppendStateValue(builder, "Application.Current", () => Application.Current);
        AppendStateValue(builder, "Application.Current.MainPage", () => Application.Current?.MainPage);
        AppendStateValue(builder, "Angeforderter Navigator", () => requestedNavigation);

        return builder.ToString();
    }

    private static void AppendNavigationStackInfo(string name, Func<IReadOnlyList<Page>> stackAccessor, StringBuilder builder)
    {
        try
        {
            var stack = stackAccessor();
            if (stack is null)
            {
                builder.Append("• ")
                    .Append(name)
                    .AppendLine(": null");
                return;
            }
            builder.Append("• ")
                .Append(name)
                .Append(": Anzahl=")
                .Append(stack.Count)
                .AppendLine(stack.Count > 0
                    ? $", Top={stack[^1]?.GetType().FullName ?? "null"}"
                    : ", leer");
        }
        catch (Exception ex)
        {
            builder.Append("• ")
                .Append(name)
                .Append(": Fehler beim Abrufen: ")
                .Append(ex.GetType().FullName)
                .Append(": ")
                .AppendLine(ex.Message);
        }
    }

    private static InvalidOperationException CreateNavigationException(string message, string diagnostics, INavigation? navigationHost, Exception? inner)
    {
        var detailedMessage = new StringBuilder(message);
        if (!string.IsNullOrWhiteSpace(diagnostics))
        {
            detailedMessage.AppendLine()
                .AppendLine()
                .AppendLine("Diagnosedetails:")
                .Append(diagnostics);
        }

        if (navigationHost is not null)
        {
            detailedMessage.AppendLine()
                .Append("Verwendeter Navigator: ")
                .AppendLine(navigationHost.GetType().FullName);
        }

        var exception = inner is not null
            ? new InvalidOperationException(detailedMessage.ToString(), inner)
            : new InvalidOperationException(detailedMessage.ToString());

        if (!string.IsNullOrWhiteSpace(diagnostics))
        {
            exception.Data["NavigationDiagnostics"] = diagnostics;
        }

        return exception;
    }

    private static void AppendStateValue(StringBuilder builder, string label, Func<object?> valueAccessor)
    {
        try
        {
            var value = valueAccessor();
            var description = value switch
            {
                null => "null",
                Type type => type.FullName ?? type.Name,
                _ => value.GetType().FullName ?? value.ToString() ?? string.Empty
            };

            builder.Append("• ")
                .Append(label)
                .Append(": ")
                .AppendLine(description);
        }
        catch (Exception ex)
        {
            builder.Append("• ")
                .Append(label)
                .Append(": Fehler beim Abrufen: ")
                .Append(ex.GetType().FullName)
                .Append(": ")
                .AppendLine(ex.Message);
        }
    }
}
