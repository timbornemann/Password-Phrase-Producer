using System.Globalization;
using Password_Phrase_Producer.Services.Autofill;
using static Password_Phrase_Producer.Services.DeviceSync.MergeFields;

namespace Password_Phrase_Producer.Services.DeviceSync;

internal sealed partial class MergeSession
{
    private void FindDuplicates(List<Guid> hostOnly, List<Guid> peerOnly)
    {
        // Only compare independently added IDs across devices. Once both replicas contain
        // two consciously separate items, the next comparison must not question that choice.
        var candidates = hostOnly.SelectMany(id => MatchKeys(_result.Items[id]).Select(key => (key, id)))
            .ToLookup(x => x.key, x => x.id);
        var handled = new HashSet<Guid>();
        foreach (var remoteId in peerOnly)
        {
            var remote = _result.Items[remoteId];
            var matches = MatchKeys(remote).SelectMany(key => candidates[key]).Distinct()
                .Where(id => !handled.Contains(id)).ToArray();
            if (matches.Length == 0) continue;
            var exact = matches.FirstOrDefault(id => Equivalent(_result.Items[id], remote));
            foreach (var localId in exact == Guid.Empty ? matches : new[] { exact })
            {
                var local = _result.Items[localId];
                MergeChoice? choice = null;
                if (exact == Guid.Empty)
                {
                    choice = Decide(local, remote, MergeIssue.Similar);
                    if (choice is null or MergeChoice.KeepBoth) continue;
                }

                // Never prefer the hosting device's identity. Both IDs retain their history.
                var id = localId.CompareTo(remoteId) <= 0 ? localId : remoteId;
                var old = id == localId ? remoteId : localId;
                _result.Items[id] = Combine(id, local, remote, duplicate: true, choice);
                _result.Items.Remove(old);
                _result.Aliases.Add(old, id);
                handled.Add(localId);
                break;
            }
        }
    }

    private static IEnumerable<(string, string, string)> MatchKeys(SyncItem item)
    {
        static string Fold(string? value) => (value ?? "").Trim().ToUpperInvariant();
        if (item.Totp is { } otp)
        {
            yield return ("otp", Fold(otp.Issuer), Fold(otp.AccountName));
            yield break;
        }
        var p = item.Password!;
        var account = Fold(p.Username);
        yield return ("entry", Fold(p.Label), account);
        if (account.Length != 0 && AutofillTargets.TryNormalizeWebsite(p.Url, out var origin))
            yield return ("site", origin, account);
    }

    private MergeChoice? Decide(SyncItem a, SyncItem b, MergeIssue issue, HashSet<string>? disputed = null)
    {
        // A decision survives a role reversal only for this exact pair of revisions.
        // Include projected identity references since an earlier OTP decision may change them.
        static string Version(SyncItem item) =>
            $"{item.Id:N}/{item.Revision:N}/{item.DraftId:N}/{item.Password?.AuthenticatorEntryId:N}";
        var versions = new[] { Version(a), Version(b) }.Order(StringComparer.Ordinal);
        var key = $"{_result.Kind}/{issue}/{string.Join("/", versions)}";
        MergeChoice? decision = null;
        if (decisions != null && decisions.TryGetValue(key, out var value))
        {
            if (!Enum.IsDefined(value) || value == MergeChoice.KeepBoth && issue != MergeIssue.Similar)
                throw Invalid();
            decision = value;
        }

        string[] differences = a.IsDeleted || b.IsDeleted ? ["Löschung oder Bearbeitung"] :
            (disputed ?? Changed(a, b).ToHashSet()).Select(field => field switch
            {
                Login => "Anmeldedaten, Adresse oder 2FA-Verknüpfung",
                Category => "Kategorie",
                MergeFields.Label => "Bezeichnung",
                Notes => "Notizen",
                Text => "Inhalt",
                Draft => "Vorgemerktes Passwort",
                Codes => "Backup-Code-Liste",
                Usage => "Verbrauch der Backup-Codes",
                Targets => "Autofill-Zuordnungen",
                Otp => "Authenticator-Konto oder OTP-Einstellungen",
                _ => "Eintragsdaten"
            }).Order(StringComparer.Ordinal).ToArray();
        // Legacy imports use the Unix epoch to represent a missing edit time. Never offer
        // an automatic date-based preselection for an unknown timestamp.
        static DateTimeOffset KnownTime(DateTimeOffset value) => value == DateTimeOffset.UnixEpoch ? default : value;
        Conflicts.Add(new(key, _result.Kind, issue, Describe(a), Describe(b),
            KnownTime(a.ModifiedAt), KnownTime(b.ModifiedAt), differences, decision));
        return decision;
    }

    private static string Describe(SyncItem entry)
    {
        if (entry.IsDeleted) return "Gelöscht";
        var parts = entry.Totp is { } t ? new[] { t.Issuer, t.AccountName, t.Category }
            : new[] { entry.Password!.Label, entry.Password.Username, entry.Password.Category };
        string value = string.Join(" · ", parts.Where(s => !string.IsNullOrWhiteSpace(s)));
        // No control characters or directional overrides in a confirmation prompt.
        return new string(value.Where(c => !char.IsControl(c) &&
            char.GetUnicodeCategory(c) != UnicodeCategory.Format).Take(160).ToArray());
    }
}
