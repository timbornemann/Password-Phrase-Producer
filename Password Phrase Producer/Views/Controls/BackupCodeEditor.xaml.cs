using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Views.Controls;

// Only positions and presentation state enter the visual tree. Existing codes never
// become text inputs, even when the editor is expanded.
public sealed record BackupCodeRow(int Index, bool Removed)
{
    public string Caption => $"Code {Index + 1:D2}";
    public string Status => Removed ? "Entfernt" : "••••••••";
    public string Action => Removed ? "Rückgängig" : "Entfernen";
    public string Description => Removed ? $"{Caption} wiederherstellen" : $"{Caption} entfernen";
}

public partial class BackupCodeEditor : ContentView
{
    private readonly List<string> _codes = [];
    private readonly HashSet<int> _removed = [];
    private int _originalCount;
    private bool _readingClipboard;
    private bool _closed;

    public BackupCodeEditor() => InitializeComponent();

    internal void LoadCodes(string[] codes)
    {
        _codes.AddRange(codes);
        _originalCount = _codes.Count;
        UpdateRows();
    }

    internal void Clear()
    {
        _closed = true;
        _codes.Clear();
        _removed.Clear();
        CodeInput.Text = string.Empty;
        BindableLayout.SetItemsSource(Rows, null);
    }

    internal bool TryGetCodes(out string[] codes)
    {
        codes = [];
        if (_closed) return false;
        if (_readingClipboard)
        {
            ShowError("Die Liste wird noch eingefügt. Bitte warte kurz.");
            return false;
        }
        // Saving the entry directly should include the last typed code, too.
        if (!string.IsNullOrWhiteSpace(CodeInput.Text) && !TryAdd([CodeInput.Text])) return false;
        codes = ActiveCodes().ToArray();
        return true;
    }

    private IEnumerable<string> ActiveCodes() => _codes.Where((_, index) => !_removed.Contains(index));

    private void OnToggleClicked(object? sender, EventArgs e)
    {
        if (_closed || _readingClipboard) return;
        if (EditorPanel.IsVisible && !string.IsNullOrWhiteSpace(CodeInput.Text) && !TryAdd([CodeInput.Text])) return;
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
        _readingClipboard = true;
        PasteButton.IsEnabled = false;
        try
        {
            var text = await Clipboard.Default.GetTextAsync();
            if (_closed) return;
            var pasted = BackupCodeList.ParseLines(text);
            if (pasted.Length == 0)
                ShowError("Die Zwischenablage enthält keine Backup-Codes.");
            else
                TryAdd(pasted.Prepend(CodeInput.Text ?? string.Empty));
        }
        catch (InvalidDataException ex) { ShowError(ex.Message); }
        catch (Exception) { ShowError("Die Zwischenablage konnte nicht gelesen werden."); }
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

            var activeCount = _codes.Count - _removed.Count;
            var combined = BackupCodeList.Normalize(ActiveCodes().Concat(incoming));
            if (combined.Length == activeCount)
            {
                ShowError("Diese Codes sind bereits enthalten.");
                return false;
            }

            foreach (var code in combined.Skip(activeCount))
            {
                var existing = _codes.IndexOf(code);
                if (existing >= 0) _removed.Remove(existing);
                else _codes.Add(code);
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
        if (row.Index >= _codes.Count) return;
        // Keep the original numbering stable until Save, so it matches the detail page.
        if (row.Index >= _originalCount) _codes.RemoveAt(row.Index);
        else if (!row.Removed) _removed.Add(row.Index);
        else if (_codes.Count - _removed.Count < BackupCodeList.MaxCount) _removed.Remove(row.Index);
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
        var count = _codes.Count - _removed.Count;
        CountLabel.Text = count switch
        {
            0 when _removed.Count > 0 => "Alle Codes entfernt",
            0 => "Optional",
            1 => "1 Code",
            _ => $"{count} Codes"
        };
        ToggleButton.Text = EditorPanel.IsVisible ? "Fertig" : _codes.Count == 0 ? "Hinzufügen" : "Bearbeiten";
        BindableLayout.SetItemsSource(Rows, EditorPanel.IsVisible
            ? Enumerable.Range(0, _codes.Count).Select(i => new BackupCodeRow(i, _removed.Contains(i))).ToList()
            : null);
    }

    private void ShowError(string message)
    {
        if (_closed) return;
        ErrorLabel.Text = message;
        ErrorLabel.IsVisible = true;
    }
}
