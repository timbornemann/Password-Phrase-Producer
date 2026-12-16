using System.Security.Cryptography;
using System.Text;
using Password_Phrase_Producer.Services.Autofill;

namespace Password_Phrase_Producer.Models;

public sealed record AndroidAppBinding(string PackageName, string[] CertificateSha256)
{
    internal static AndroidAppBinding Copy(AndroidAppBinding app)
    {
        if (app?.CertificateSha256 is null)
            throw new InvalidDataException("Die App-Zuordnung ist unvollständig.");
        return app with { CertificateSha256 = [.. app.CertificateSha256] };
    }
}

// Each target has its own revision. A removal keeps just the key and revision,
// so an unrelated offline edit cannot restore a revoked site or package.
internal sealed class AutofillAssignments
{
    private sealed record Target(string? Website, AndroidAppBinding? App, DateTimeOffset ChangedAt)
    {
        public bool Active => Website is not null || App is not null;

        public bool Matches(Target? other) => Website == other?.Website && (App is null
            ? other?.App is null
            : other?.App is not null && AutofillTargets.SameApp(App, other.App));
    }

    private readonly Dictionary<string, Target> _targets = new(StringComparer.Ordinal);

    public string[] Websites => _targets.Values.Select(t => t.Website).OfType<string>()
        .Order(StringComparer.Ordinal).ToArray();
    public AndroidAppBinding[] Apps => _targets.Values.Select(t => t.App).OfType<AndroidAppBinding>()
        .OrderBy(a => a.PackageName, StringComparer.Ordinal).ToArray();
    public Dictionary<string, DateTimeOffset> Changes =>
        _targets.ToDictionary(p => p.Key, p => p.Value.ChangedAt, StringComparer.Ordinal);

    private static string Key(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static bool IsFingerprint(string? text) => text is { Length: 64 } && text.All(char.IsAsciiHexDigitUpper);

    private static InvalidDataException Invalid() => new("Ungültige Zuordnungen für automatisches Ausfüllen.");

    public static AutofillAssignments Read(string[]? websites, AndroidAppBinding[]? apps,
        Dictionary<string, DateTimeOffset>? changes, DateTimeOffset modifiedAt)
    {
        var result = new AutofillAssignments();
        if (changes is not null)
        {
            foreach (var (key, changed) in changes)
            {
                if (!IsFingerprint(key) || changed == default || changed > modifiedAt) throw Invalid();
                result._targets.Add(key, new(null, null, changed));
            }
        }

        void Set(string key, string? site, AndroidAppBinding? app)
        {
            result._targets.TryGetValue(key, out var current);
            if (current?.Active == true || modifiedAt == default) throw Invalid();
            result._targets[key] = new(site, app, current?.ChangedAt ?? modifiedAt);
        }

        foreach (var website in websites ?? [])
        {
            if (!AutofillTargets.TryNormalizeWebsite(website, out var origin)) throw Invalid();
            Set(Key("web:" + origin), origin, null);
        }
        foreach (var app in apps ?? [])
        {
            if (app?.PackageName is not { Length: > 0 and <= 255 } name ||
                name.Split('.').Any(part => part.Length == 0 || !char.IsAsciiLetter(part[0]) ||
                    !part.All(c => char.IsAsciiLetterOrDigit(c) || c == '_')) ||
                app.CertificateSha256 is not { Length: > 0 } hashes ||
                !hashes.All(IsFingerprint) || hashes.Distinct(StringComparer.Ordinal).Count() != hashes.Length)
                throw Invalid();
            Set(Key("app:" + name), null, new(name, hashes.Order(StringComparer.Ordinal).ToArray()));
        }
        return result;
    }

    public static AutofillAssignments Read(PasswordVaultEntry entry) =>
        Read(entry.AdditionalWebsites, entry.AndroidApps, entry.AutofillChanges, entry.ModifiedAt);

    public void CopyTo(PasswordVaultEntry entry)
    {
        entry.AdditionalWebsites = Websites;
        entry.AndroidApps = Apps;
        entry.AutofillChanges = Changes;
    }

    // Called with the current vault revision, never trust change stamps from the editor.
    public static void SaveEdit(PasswordVaultEntry entry, PasswordVaultEntry? current)
    {
        var edit = Read(entry.AdditionalWebsites, entry.AndroidApps, null, entry.ModifiedAt);
        if (current is not null)
        {
            foreach (var (key, previous) in Read(current)._targets)
            {
                if (!edit._targets.TryGetValue(key, out var target))
                    edit._targets[key] = previous.Active ? new(null, null, entry.ModifiedAt) : previous;
                else if (target.Matches(previous))
                    edit._targets[key] = previous;
            }
        }
        edit.CopyTo(entry);
    }

    // A package and its complete set of signers are atomic. On tied conflicting
    // revisions, revocation wins, including two incompatible signing identities.
    public static AutofillAssignments? Merge(PasswordVaultEntry winner, PasswordVaultEntry other)
    {
        if (other.AdditionalWebsites.Length == 0 && other.AndroidApps.Length == 0 && other.AutofillChanges.Count == 0)
            return null;
        var result = Read(winner);
        var changed = false;
        foreach (var (key, candidate) in Read(other)._targets)
        {
            if (!result._targets.TryGetValue(key, out var original) || candidate.ChangedAt > original.ChangedAt)
                result._targets[key] = candidate;
            else if (candidate.ChangedAt == original.ChangedAt && original.Active && !candidate.Matches(original))
                result._targets[key] = new(null, null, original.ChangedAt);
            else
                continue;
            changed = true;
        }
        return changed ? result : null;
    }

    public static bool Equivalent(PasswordVaultEntry left, PasswordVaultEntry right) =>
        left.AdditionalWebsites.SequenceEqual(right.AdditionalWebsites, StringComparer.Ordinal) &&
        left.AndroidApps.Length == right.AndroidApps.Length &&
        left.AndroidApps.Zip(right.AndroidApps).All(pair => AutofillTargets.SameApp(pair.First, pair.Second)) &&
        left.AutofillChanges.Count == right.AutofillChanges.Count &&
        left.AutofillChanges.All(p => right.AutofillChanges.TryGetValue(p.Key, out var stamp) && stamp == p.Value);
}
