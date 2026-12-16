using System;
using System.Text.Json.Serialization;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Models;

public enum TotpAlgorithm
{
    Sha1,
    Sha256,
    Sha512
}

public class TotpEntry : IIdentifiable, ITimestamped, IDeletable
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Issuer { get; set; } = string.Empty;
    public string AccountName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    [JsonIgnore]
    public string DisplayCategory => string.IsNullOrWhiteSpace(Category) ? "Allgemein" : Category.Trim();

    public byte[]? Secret { get; set; }
    public TotpAlgorithm Algorithm { get; set; } = TotpAlgorithm.Sha1;
    public int Digits { get; set; } = 6;
    public int Period { get; set; } = 30;
    public DateTimeOffset ModifiedAt { get; set; } = DateTimeOffset.UtcNow;
    public bool IsDeleted { get; set; }

    internal bool UpdateMetadata(string issuer, string accountName, string category)
    {
        if (IsDeleted)
            throw new InvalidOperationException("Der Authenticator-Eintrag wurde gelöscht.");

        issuer = issuer.Trim();
        accountName = string.IsNullOrWhiteSpace(accountName) ? "Unbenannt" : accountName.Trim();
        category = category.Trim();
        if (Issuer == issuer && AccountName == accountName && Category == category)
            return false;

        ModifiedAt = VaultMergeService.NextRevision(ModifiedAt);
        Issuer = issuer;
        AccountName = accountName;
        Category = category;
        return true;
    }

    internal bool MarkDeleted()
    {
        if (IsDeleted) return false;
        ModifiedAt = VaultMergeService.NextRevision(ModifiedAt);
        IsDeleted = true;
        return true;
    }
}
