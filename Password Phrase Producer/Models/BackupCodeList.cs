namespace Password_Phrase_Producer.Models;

/// <summary>Recovery codes are opaque. Preserve order, capitalization, leading zeros and internal spaces.</summary>
public static class BackupCodeList
{
    public const int MaxCount = 100;
    public const int MaxLength = 256;

    public static string[] Normalize(IEnumerable<string>? codes)
    {
        if (codes is null or ICollection<string> { Count: 0 }) return [];
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in codes)
        {
            if (string.IsNullOrWhiteSpace(value)) continue;
            var code = value.Trim();
            if (code.Length > MaxLength)
                throw new InvalidDataException($"Ein Backup-Code darf höchstens {MaxLength} Zeichen lang sein.");
            if (code.Any(char.IsControl) || code.Contains('\u2028') || code.Contains('\u2029'))
                throw new InvalidDataException("Bitte gib jeden Backup-Code in einer eigenen Zeile ein.");
            if (!seen.Add(code)) continue;
            if (result.Count == MaxCount)
                throw new InvalidDataException($"Pro Eintrag sind höchstens {MaxCount} Backup-Codes möglich.");
            result.Add(code);
        }
        return result.ToArray();
    }

    public static string[] ParseLines(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return [];
        if (text.Length > MaxCount * (MaxLength + 4))
            throw new InvalidDataException("Die Liste ist zu lang. Bitte füge nur die Backup-Codes ein.");
        return Normalize(text.ReplaceLineEndings("\n").Split('\n'));
    }
}
