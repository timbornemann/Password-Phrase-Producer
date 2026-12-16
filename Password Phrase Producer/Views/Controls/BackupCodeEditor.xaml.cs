using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Views.Controls;

// Only positions and presentation state enter the visual tree. Existing codes never
// become text inputs, even when the editor is expanded.
public sealed record BackupCodeRow(int Index, bool Removed, bool Used)
{
    public string Caption => $"Code {Index + 1:D2}";
    public string Status => Removed ? "Entfernt" : Used ? "Verwendet" : "Verfügbar";
    public string Action => Removed ? "Rückgängig" : "Entfernen";
    public string Description => Removed ? $"{Caption} wiederherstellen" : $"{Caption} entfernen";
}

public partial class BackupCodeEditor : ContentView
{
    // Keep the entire old draft intact, including removals and any unsubmitted input.
    private sealed class CodeDraft
    {
        internal List<string> Codes { get; } = [];
        internal HashSet<int> Removed { get; } = [];
        internal bool[] OriginalUsed { get; init; } = [];
        internal int Count => Codes.Count - Removed.Count;
        internal bool IsUsed(int index) => index < OriginalUsed.Length && OriginalUsed[index];
        internal IEnumerable<string> ActiveCodes => Codes.Where((_, index) => !Removed.Contains(index));
    }

    private CodeDraft _current = new();
    private CodeDraft? _previous;
    private string? _previousInput;
    private bool _readingClipboard;
    private bool _closed;

    public BackupCodeEditor() => InitializeComponent();

    internal void LoadCodes(PasswordVaultEntry entry)
    {
        var codes = entry.BackupCodes;
        _current = new CodeDraft
        {
            OriginalUsed = Enumerable.Range(0, codes.Length)
                .Select(index => entry.GetBackupCodeUsedAt(index).HasValue).ToArray()
        };
        _current.Codes.AddRange(codes);
        UpdateRows();
    }

    internal void Clear()
    {
        _closed = true;
        _current.Codes.Clear();
        _previous?.Codes.Clear();
        _previous = null;
        _previousInput = null;
        CodeInput.Text = string.Empty;
        BindableLayout.SetItemsSource(Rows, null);
    }

    internal bool TryGetCodes(out string[] codes, out bool replaceAll)
    {
        replaceAll = _previous is not null;
        if (!TryFinishInput())
        {
            codes = [];
            return false;
        }
        codes = _current.ActiveCodes.ToArray();
        return true;
    }

    private bool TryFinishInput()
    {
        if (_closed) return false;
        if (_readingClipboard)
        {
            ShowError("Die Liste wird noch eingefügt. Bitte warte kurz.");
            return false;
        }
        // Saving the entry directly should include the last typed code, too.
        if (!string.IsNullOrWhiteSpace(CodeInput.Text) && !TryAdd([CodeInput.Text])) return false;
        if (_previous is not null && _current.Count == 0)
        {
            ShowError("Füge mindestens einen neuen Code hinzu oder brich das Ersetzen ab.");
            return false;
        }
        return true;
    }

    private void OnReplaceClicked(object? sender, EventArgs e)
    {
        if (_closed || _readingClipboard || _previous is not null) return;
        _previous = _current;
        _previousInput = CodeInput.Text;
        _current = new CodeDraft();
        CodeInput.Text = string.Empty;
        UpdateRows();
    }

    private void OnCancelReplacementClicked(object? sender, EventArgs e) => CancelReplacement();

    internal bool CancelReplacement()
    {
        if (_closed || _previous is null) return false;
        _current.Codes.Clear();
        _current = _previous;
        _previous = null;
        CodeInput.Text = _previousInput;
        _previousInput = null;
        EditorPanel.IsVisible = true;
        UpdateRows();
        return true;
    }

    private void OnToggleClicked(object? sender, EventArgs e)
    {
        if (_closed || _readingClipboard) return;
        if (EditorPanel.IsVisible && !TryFinishInput()) return;
        EditorPanel.IsVisible = !EditorPanel.IsVisible;
        UpdateRows();
    }

    private void OnAddClicked(object? sender, EventArgs e)
    {
        if (_closed || _readingClipboard) return;
        if (TryAdd([CodeInput.Text ?? string.Empty])) CodeInput.Focus();
    }

    private async void OnPasteClicked(object? sender, EventArgs e)
    {
        if (_closed || _readingClipboard) return;
        var target = _current;
        _readingClipboard = true;
        PasteButton.IsEnabled = false;
        try
        {
            var text = await Clipboard.Default.GetTextAsync();
            if (_closed || target != _current) return;
            var pasted = BackupCodeList.ParseLines(text);
            if (pasted.Length == 0)
                ShowError("Die Zwischenablage enthält keine Backup-Codes.");
            else
                TryAdd(pasted.Prepend(CodeInput.Text ?? string.Empty));
        }
        catch (InvalidDataException ex) { if (target == _current) ShowError(ex.Message); }
        catch (Exception) { if (target == _current) ShowError("Die Zwischenablage konnte nicht gelesen werden."); }
        finally
        {
            _readingClipboard = false;
            if (!_closed) PasteButton.IsEnabled = true;
        }
    }

    private bool TryAdd(IEnumerable<string> input)
    {
        try
        {
            var incoming = BackupCodeList.Normalize(input);
            if (incoming.Length == 0)
            {
                ShowError("Bitte gib einen Backup-Code ein.");
                return false;
            }

            var activeCount = _current.Count;
            var combined = BackupCodeList.Normalize(_current.ActiveCodes.Concat(incoming));
            if (combined.Length == activeCount)
            {
                ShowError("Diese Codes sind bereits enthalten.");
                return false;
            }

            foreach (var code in combined.Skip(activeCount))
            {
                var existing = _current.Codes.IndexOf(code);
                if (existing >= 0) _current.Removed.Remove(existing);
                else _current.Codes.Add(code);
            }
            CodeInput.Text = string.Empty;
            UpdateRows();
            return true;
        }
        catch (InvalidDataException ex)
        {
            ShowError(ex.Message);
            return false;
        }
    }

    private void OnRemoveOrRestoreClicked(object? sender, EventArgs e)
    {
        if (_closed || _readingClipboard || sender is not Button { CommandParameter: BackupCodeRow row }) return;
        if (row.Index >= _current.Codes.Count) return;
        // Keep the original numbering stable until Save, so it matches the detail page.
        if (row.Index >= _current.OriginalUsed.Length) _current.Codes.RemoveAt(row.Index);
        else if (!row.Removed) _current.Removed.Add(row.Index);
        else if (_current.Count < BackupCodeList.MaxCount) _current.Removed.Remove(row.Index);
        else
        {
            ShowError($"Pro Eintrag sind höchstens {BackupCodeList.MaxCount} Backup-Codes möglich.");
            return;
        }
        UpdateRows();
    }

    private void UpdateRows()
    {
        ErrorLabel.IsVisible = false;
        var replacing = _previous is not null;
        ReplacementNotice.IsVisible = replacing;
        ReplaceButton.IsVisible = !replacing && _current.OriginalUsed.Length > 0;
        var count = _current.Count;
        var used = Enumerable.Range(0, _current.OriginalUsed.Length)
            .Count(i => _current.IsUsed(i) && !_current.Removed.Contains(i));
        CountLabel.Text = count switch
        {
            _ when replacing => count == 1 ? "Neue Liste · 1 Code" : $"Neue Liste · {count} Codes",
            0 when _current.Removed.Count > 0 => "Alle Codes entfernt",
            0 => "Optional",
            _ when used > 0 => $"{count - used} von {count} verfügbar",
            1 => "1 Code",
            _ => $"{count} Codes"
        };
        ToggleButton.Text = EditorPanel.IsVisible ? "Fertig" : _current.Codes.Count == 0 ? "Hinzufügen" : "Bearbeiten";
        BindableLayout.SetItemsSource(Rows, EditorPanel.IsVisible
            ? Enumerable.Range(0, _current.Codes.Count)
                .Select(i => new BackupCodeRow(i, _current.Removed.Contains(i), _current.IsUsed(i))).ToList()
            : null);
    }

    private void ShowError(string message)
    {
        if (_closed) return;
        ErrorLabel.Text = message;
        ErrorLabel.IsVisible = true;
    }
}
