using System;
using Password_Phrase_Producer.PasswordGenerationTechniques.TbvTechniques;
using Password_Phrase_Producer.Services;
using Password_Phrase_Producer.Services.EntropyAnalyzer;

namespace Password_Phrase_Producer.Windows.PasswordGenerationWindows;

public partial class TbvUiPage : PasswordGeneratorContentView
{
    private readonly Itbv tbv;
    private readonly IPasswordEntropyAnalyzer entropyAnalyzer;

    public TbvUiPage(Itbv itbv, IPasswordEntropyAnalyzer entropyAnalyzer)
    {
        InitializeComponent();
        RegisterAddToVaultHost(addToVaultHost);
        tbv = itbv;
        this.entropyAnalyzer = entropyAnalyzer;

        analysisPanel?.Reset();
    }

    private void OnCreateClicked(object sender, EventArgs e)
    {
        var password = passwordEntry?.Text;
        inputError.IsVisible = false;
        if (string.IsNullOrWhiteSpace(password) ||
            !int.TryParse(code1Entry?.Text, out var code1) ||
            !int.TryParse(code2Entry?.Text, out var code2) ||
            !int.TryParse(code3Entry?.Text, out var code3))
        {
            ShowInputError("Gib eine Phrase und drei ganze Zahlen ein.");
            return;
        }
        var result = tbv.GeneratePassword(password, code1, code2, code3);
        if (string.IsNullOrEmpty(result))
        {
            ShowInputError(code2 == 0 ? "Verwende für Code 2 eine Zahl ungleich null."
                : "Diese Kombination ist ungültig oder zu groß. Prüfe die Phrase und verwende kleinere Codes.");
            return;
        }
        resultEntry.Text = result;
        UpdateGeneratedPassword(result);
        analysisPanel.Update(entropyAnalyzer.Analyze(result));
    }

    private void ShowInputError(string message)
    {
        inputError.Text = message;
        inputError.IsVisible = true;
        resultEntry.Text = string.Empty;
        analysisPanel.Reset();
        UpdateGeneratedPassword(null);
    }

    private async void OnCopyClicked(object sender, EventArgs e)
        => await CopyGeneratedPasswordAsync(sender);
}
