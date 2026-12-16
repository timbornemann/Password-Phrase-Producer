using System;
using System.Collections.Generic;
using System.Text;

namespace Password_Phrase_Producer.Services.EntropyAnalyzer;

public sealed class PasswordEntropyAnalyzer : IPasswordEntropyAnalyzer
{
    public EntropyAnalysisResult Analyze(string password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return EntropyAnalysisResult.Empty;
        }

        int length = 0;

        int uppercase = 0;
        int lowercase = 0;
        int digits = 0;
        int symbols = 0;
        int spaces = 0;

        var uniqueCharacters = new HashSet<Rune>();

        foreach (var c in password.EnumerateRunes())
        {
            length++;
            uniqueCharacters.Add(c);

            if (Rune.IsUpper(c))
            {
                uppercase++;
            }
            else if (Rune.IsLower(c))
            {
                lowercase++;
            }
            else if (Rune.IsDigit(c))
            {
                digits++;
            }
            else if (Rune.IsWhiteSpace(c))
            {
                spaces++;
            }
            else
            {
                symbols++;
            }
        }

        // The printable ASCII range has 32 punctuation marks and one separate space.
        var groups = new[] { uppercase, lowercase, digits, symbols, spaces };
        int characterSetSize = Math.Max(uniqueCharacters.Count,
            (uppercase > 0 ? 26 : 0) + (lowercase > 0 ? 26 : 0) + (digits > 0 ? 10 : 0)
            + (symbols > 0 ? 32 : 0) + (spaces > 0 ? 1 : 0));
        int characterGroups = groups.Count(count => count > 0);

        // Appearance alone does not reveal how a password was generated. Deterministic
        // transformations can look random while having almost no unpredictable entropy.
        var suggestions = new[]
        {
            "Aus Länge und Zeichenarten allein lässt sich keine Stärke berechnen. Nutze für neue Passwörter den Zufallsgenerator."
        };

        var breakdown = new CharacterBreakdown(uppercase, lowercase, digits, symbols, spaces);

        return new EntropyAnalysisResult(
            password,
            length,
            double.NaN,
            0,
            "Nicht messbar",
            characterSetSize,
            characterGroups,
            breakdown,
            suggestions);
    }

}
