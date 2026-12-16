using System;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Security;

public class TotpEntryDto
{
    public Guid Id { get; set; }
    public string Issuer { get; set; } = string.Empty;
    public string AccountName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public byte[] Secret { get; set; } = Array.Empty<byte>();
    public string Algorithm { get; set; } = "Sha1";
    public int Digits { get; set; } = 6;
    public int Period { get; set; } = 30;
    public DateTimeOffset ModifiedAt { get; set; }
    public bool IsDeleted { get; set; }

    public static TotpEntryDto FromModel(TotpEntry model)
    {
        return new TotpEntryDto
        {
            Id = model.Id,
            Issuer = model.Issuer,
            AccountName = model.AccountName,
            Category = model.Category,
            Secret = model.Secret ?? Array.Empty<byte>(),
            Algorithm = model.Algorithm.ToString(),
            Digits = model.Digits,
            Period = model.Period,
            ModifiedAt = model.ModifiedAt,
            IsDeleted = model.IsDeleted
        };
    }

    public TotpEntry ToModel()
        => ToModel(allowIncompleteLocalEntry: false);

    internal TotpEntry ToModel(bool allowIncompleteLocalEntry)
    {
        // A broken account in an older local store must remain accessible for deletion.
        // Never merge such records from a backup or sync over working credentials.
        var knownAlgorithm = Enum.TryParse<TotpAlgorithm>(Algorithm, ignoreCase: true, out var algorithm)
                             && Enum.IsDefined(algorithm);
        if (!allowIncompleteLocalEntry && !IsDeleted &&
            (Secret is not { Length: > 0 } || !knownAlgorithm || Digits is < 6 or > 10 || Period is < 1 or > 3600))
            throw new InvalidDataException("Ein Authenticator-Eintrag hat kein gültiges Secret oder ungültige OTP-Einstellungen.");

        return new TotpEntry
        {
            Id = Id,
            Issuer = Issuer ?? string.Empty,
            AccountName = AccountName ?? string.Empty,
            Category = Category ?? string.Empty,
            Secret = Secret is { Length: > 0 } ? Secret : null,
            Algorithm = knownAlgorithm ? algorithm : TotpAlgorithm.Sha1,
            Digits = Digits,
            Period = Period,
            ModifiedAt = ModifiedAt,
            IsDeleted = IsDeleted
        };
    }
}
