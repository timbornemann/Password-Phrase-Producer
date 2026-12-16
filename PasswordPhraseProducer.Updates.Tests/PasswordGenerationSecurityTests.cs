using Password_Phrase_Producer.PasswordGenerationTechniques.DicewareTechnique;
using Password_Phrase_Producer.PasswordGenerationTechniques.RandomPasswordTechnique;
using Password_Phrase_Producer.PasswordGenerationTechniques.SymbolInjectionTechnique;
using Password_Phrase_Producer.Services.EntropyAnalyzer;
using PasswordPhraseProducer.PasswordGenerationTechniques.TbvTechniques;
using System.Text;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class PasswordGenerationSecurityTests
{
    [Fact]
    public void InvalidTbvCodesDoNotCauseDivisionOrIndexErrors()
    {
        Assert.Empty(new TBV1().GeneratePassword("test", 1, 0, 3));
        var legacy = new TBV1WithErrors();
        Assert.Empty(legacy.GeneratePassword("u", 1, 10, 1));
        Assert.Empty(legacy.GeneratePassword("u", 1, 1, int.MaxValue));
        Assert.Empty(legacy.GeneratePassword("u", int.MaxValue, 1, 1));
    }

    [Fact]
    public void OversizedRequestsAreRejectedBeforeAllocatingOrShuffling()
    {
        Assert.Empty(new TBV1().GeneratePassword("x", int.MaxValue, 1, 1));
        Assert.Empty(new TBV2().GeneratePassword("x", 1_000_000, 1, 1));
        Assert.Empty(new TBV3().GeneratePassword("x", 1, 1, int.MaxValue));
        Assert.Empty(new RandomPasswordTechnique().GeneratePassword(int.MaxValue, true, true, true, true));
        Assert.Equal(0, RandomPasswordTechnique.MinimumEntropyBits(int.MaxValue, true, true, true, true));
    }

    [Fact]
    public void ExistingTbvResultsRemainReproducible()
    {
        Assert.Equal("uAKubA9u9A9u9AbuKA", new TBV1().GeneratePassword("u", 1, 1, 1));
        Assert.Equal("u9VuK9KK99KK@9uVb9", new TBV1WithErrors().GeneratePassword("u", 1, 1, 1));
        Assert.Equal("uu", new TBV2().GeneratePassword("u", 0, 0, 0));
        Assert.Equal("u9KK9u", new TBV3().GeneratePassword("u", 0, 0, 0));
    }

    [Fact]
    public void SymbolInsertionNeverSplitsSurrogatePairs()
    {
        var utf8 = new UTF8Encoding(false, true);
        var mixer = new SymbolInterleavingTechnique();
        for (var index = 0; index < 32; index++)
        {
            var result = mixer.InjectSymbols("🍀", 4, false, $"seed-{index}");
            Assert.Contains("🍀", result);
            Assert.Equal(result, utf8.GetString(utf8.GetBytes(result)));
        }
    }

    [Fact]
    public void AnalysisCountsUnicodeScalarsAndKeepsSpacesSeparateFromPunctuation()
    {
        var analyzer = new PasswordEntropyAnalyzer();
        var result = analyzer.Analyze("A𝑥1 🍀");
        Assert.Equal(5, result.Length);
        Assert.Equal(5, result.CharacterGroupCount);
        Assert.Equal(new CharacterBreakdown(1, 1, 1, 1, 1), result.Breakdown);
        Assert.Equal(94, analyzer.Analyze("Aa1!").CharacterSetSize);
        Assert.Equal(95, analyzer.Analyze("Aa1! ").CharacterSetSize);
    }

    [Fact]
    public void RandomPasswordsUseSelectedCharactersAndFreshRandomness()
    {
        var generator = new RandomPasswordTechnique();
        var passwords = Enumerable.Range(0, 32)
            .Select(_ => generator.GeneratePassword(32, true, true, true, true))
            .ToArray();

        Assert.Equal(32, passwords.Distinct().Count());
        Assert.All(passwords, password =>
        {
            Assert.Equal(32, password.Length);
            Assert.Contains(password, char.IsLower);
            Assert.Contains(password, char.IsUpper);
            Assert.Contains(password, char.IsDigit);
            Assert.Contains(password, character => !char.IsLetterOrDigit(character));
        });
    }

    [Fact]
    public void SeededGeneratorsRemainDeterministic()
    {
        var password = new RandomPasswordTechnique();
        Assert.Equal(password.GeneratePassword(24, true, true, true, true, "private seed"),
            password.GeneratePassword(24, true, true, true, true, "private seed"));

        var diceware = new AdaptiveDicewareTechnique();
        Assert.Equal(diceware.Generate(6, "private seed"), diceware.Generate(6, "private seed"));

        var symbols = new SymbolInterleavingTechnique();
        Assert.Equal(symbols.InjectSymbols("long base", 4, true, "private seed"),
            symbols.InjectSymbols("long base", 4, true, "private seed"));
    }

    [Fact]
    public void DicewareLoadsTheCompleteWordlist()
    {
        using var stream = typeof(AdaptiveDicewareTechnique).Assembly.GetManifestResourceStream("EffLargeWordlist");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream);
        var words = reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.TrimEnd('\r').Split('\t')[1]).ToArray();
        Assert.Equal(7776, words.Length);
        Assert.Equal(7776, words.Distinct(StringComparer.Ordinal).Count());

        // The list includes hyphenated words, so use the unambiguous session separator.
        var selected = AdaptiveDicewareTechnique.GenerateSessionPhrase().Split(' ');
        Assert.Equal(6, selected.Length);
        Assert.All(selected, word => Assert.Contains(word, words));
    }

    [Fact]
    public void AppearanceDoesNotClaimEntropyForDeterministicResults()
    {
        var analysis = new PasswordEntropyAnalyzer().Analyze("ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789!@#");
        Assert.True(double.IsNaN(analysis.Entropy));
        Assert.Equal("Nicht messbar", analysis.StrengthLabel);
    }

    [Fact]
    public void RandomPasswordEstimateIsConservative()
    {
        var bits = RandomPasswordTechnique.MinimumEntropyBits(16, true, true, true, true);
        Assert.InRange(bits, 80, 16 * Math.Log2(100));
        Assert.Equal(16 * Math.Log2(26),
            RandomPasswordTechnique.MinimumEntropyBits(16, false, true, false, false), 8);
    }
}
