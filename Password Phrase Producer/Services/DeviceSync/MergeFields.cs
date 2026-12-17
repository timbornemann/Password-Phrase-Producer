using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Autofill;
using Password_Phrase_Producer.Services.Security;

namespace Password_Phrase_Producer.Services.DeviceSync;

/// <summary>Stable field names persisted with the revision that last changed the group.</summary>
public static class MergeFields
{
    internal const string Login = "login", Label = "label", Category = "category", Notes = "notes",
        Text = "text", Draft = "draft", Codes = "codes", Usage = "usage", Targets = "autofill", Otp = "otp";

    public static IEnumerable<string> Changed(SyncItem? old, SyncItem current)
    {
        if (current.IsDeleted) yield break;

        if (current.Totp is { } otp)
        {
            var previous = old?.Totp;
            if (previous is null || !SameAuthenticator(previous, otp)) yield return Otp;
            if (previous?.Category != otp.Category) yield return Category;
            yield break;
        }

        var a = old?.Password;
        var b = current.Password!;
        if (a is null || a.Username != b.Username || a.Password != b.Password ||
            a.Url != b.Url || a.AuthenticatorEntryId != b.AuthenticatorEntryId) yield return Login;
        if (a?.Label != b.Label) yield return Label;
        if (a?.Category != b.Category) yield return Category;
        if (a?.Notes != b.Notes) yield return Notes;
        if (a?.FreeText != b.FreeText) yield return Text;
        if (a?.PendingPassword != b.PendingPassword || old?.DraftId != current.DraftId) yield return Draft;
        if (a is null || !a.BackupCodes.SequenceEqual(b.BackupCodes) ||
            a.BackupCodesReplacedAt != b.BackupCodesReplacedAt) yield return Codes;
        if (a is null || !a.BackupCodeUses.SequenceEqual(b.BackupCodeUses)) yield return Usage;
        if (a is null || !SameTargets(a, b) || !SameRevisions(a.AutofillChanges, b.AutofillChanges))
            yield return Targets;
    }

    private static bool SameRevisions(Dictionary<string, DateTimeOffset>? a, Dictionary<string, DateTimeOffset>? b) =>
        (a?.Count ?? 0) == (b?.Count ?? 0) && (a is null || a.All(p => b!.TryGetValue(p.Key, out var t) && t == p.Value));

    private static bool SameAuthenticator(TotpEntryDto a, TotpEntryDto b) =>
        a.Issuer == b.Issuer && a.AccountName == b.AccountName && a.Digits == b.Digits && a.Period == b.Period &&
        string.Equals(a.Algorithm, b.Algorithm, StringComparison.OrdinalIgnoreCase) && a.Secret.AsSpan().SequenceEqual(b.Secret);

    private static bool SameTargets(PasswordVaultEntryDto a, PasswordVaultEntryDto b) =>
        (a.AdditionalWebsites ?? []).SequenceEqual(b.AdditionalWebsites ?? []) &&
        (a.AndroidApps?.Length ?? 0) == (b.AndroidApps?.Length ?? 0) &&
        (a.AndroidApps ?? []).Zip(b.AndroidApps ?? []).All(pair => AutofillTargets.SameApp(pair.First, pair.Second));

    // Equality for duplicate detection and active counts excludes revision stamps and opaque draft IDs.
    // Code order, usage (including an explicit undo), certificate sets and 2FA bindings are significant.
    internal static bool Equivalent(SyncItem a, SyncItem b, bool ignoreDraft = false)
    {
        if (a.IsDeleted || b.IsDeleted) return a.IsDeleted && b.IsDeleted;
        if (a.Totp is { } otp)
            return b.Totp is { } other && SameAuthenticator(otp, other) && otp.Category == other.Category;

        var p = a.Password!;
        var q = b.Password!;
        return p.Label == q.Label && p.Username == q.Username && p.Password == q.Password &&
               p.Category == q.Category && p.Notes == q.Notes && p.FreeText == q.FreeText &&
               p.Url == q.Url && p.AuthenticatorEntryId == q.AuthenticatorEntryId &&
               (ignoreDraft || p.PendingPassword == q.PendingPassword) &&
               p.BackupCodesReplacedAt == q.BackupCodesReplacedAt &&
               p.BackupCodes.SequenceEqual(q.BackupCodes) && p.BackupCodeUses.SequenceEqual(q.BackupCodeUses) &&
               SameTargets(p, q);
    }
}
