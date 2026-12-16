using System;
using System.Globalization;
using System.Text;

namespace Password_Phrase_Producer.PasswordGenerationTechniques.SymbolInjectionTechnique
{
    internal class SymbolInterleavingTechnique : ISymbolInjectionTechnique
    {
        private static readonly char[] Symbols = { '!', '?', '#', '$', '%', '&', '*', '+', '=', '-', '_' };

        public string InjectSymbols(string input, int symbolCount, bool randomizeCase, string? seed)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                return string.Empty;
            }

            using var random = new SecureRandomIndex(seed, "symbol-injection");
            var builder = new StringBuilder(input.Length + Math.Max(symbolCount, 0));

            foreach (char character in input.Trim())
            {
                if (randomizeCase && char.IsLetter(character))
                {
                    bool upper = random.Next(2) == 0;
                    builder.Append(upper ? char.ToUpperInvariant(character) : char.ToLowerInvariant(character));
                }
                else
                {
                    builder.Append(character);
                }
            }

            int inserts = Math.Max(symbolCount, 0);
            for (int i = 0; i < inserts; i++)
            {
                char symbol = Symbols[random.Next(Symbols.Length)];
                int insertIndex = random.Next(builder.Length + 1);
                // Preserve the original draw for seeded passwords, but never split
                // a UTF-16 surrogate pair into two unusable password characters.
                if (insertIndex > 0 && insertIndex < builder.Length &&
                    char.IsSurrogatePair(builder[insertIndex - 1], builder[insertIndex]))
                    insertIndex++;
                builder.Insert(insertIndex, symbol);
            }

            builder.Append(inserts.ToString("X", CultureInfo.InvariantCulture));

            return builder.ToString();
        }

    }
}
