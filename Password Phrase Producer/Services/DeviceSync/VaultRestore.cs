using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Services.DeviceSync;

public sealed record RestoreInfo(string Fingerprint, string[] Differences, string[] AutofillTargets,
    bool ReplacedCodes, bool Unlinked, bool LegacyPassword, bool DiscardsDraft, bool WasDeleted);

public sealed partial class SyncWorkspace
{
    public Task<VaultState> OpenTrashAsync(VaultKind kind, CancellationToken token) =>
        Locked(() => ReadVaultAsync(kind, token), token);

    public Task PurgeAsync(VaultKind kind, Guid? id, string fingerprint, CancellationToken token) => Locked(async () =>
    {
        var state = await ReadVaultAsync(kind, token).ConfigureAwait(false);
        if (state.Fingerprint() != fingerprint) throw Changed();
        if (id.HasValue) state.Purge(id.Value);
        else foreach (var key in state.Trash.Keys.ToList()) state.Purge(key);
        await _stores[kind].Store.SaveStateAsync(state, fingerprint, token).ConfigureAwait(false);
        return true;
    }, token);

    public Task<RestoreInfo> PreviewRestoreAsync(VaultKind kind, Guid id, CancellationToken token) => Locked(async () =>
    {
        var state = await ReadVaultAsync(kind, token).ConfigureAwait(false);
        return await PrepareRestoreAsync(state, id, token).ConfigureAwait(false);
    }, token);

    public Task RestoreAsync(VaultKind kind, Guid id, string fingerprint, bool approveAutofill,
        bool approveReplacedCodes, CancellationToken token) => Locked(async () =>
    {
        var state = await ReadVaultAsync(kind, token).ConfigureAwait(false);
        var original = state.Fingerprint();
        var info = await PrepareRestoreAsync(state, id, token).ConfigureAwait(false);
        if (info.Fingerprint != fingerprint) throw Changed();
        if (info.AutofillTargets.Length > 0 && !approveAutofill || info.ReplacedCodes && !approveReplacedCodes)
            throw new InvalidOperationException("Bitte die Sicherheitsänderungen ausdrücklich bestätigen.");
        if (!state.Trash.TryGetValue(id, out var source) || source.ExpiresAt <= DateTimeOffset.UtcNow) throw Changed();
        // Keep the original deadline. A restoration produces a new active revision.
        await _stores[kind].Store.SaveStateAsync(state, original, token).ConfigureAwait(false);
        return true;
    }, token);

    private async Task<RestoreInfo> PrepareRestoreAsync(VaultState state, Guid id, CancellationToken token)
    {
        if (!state.Trash.TryGetValue(id, out var source)) throw Changed();
        var link = source.Item.Password?.AuthenticatorEntryId;
        if (link.HasValue)
        {
            if (_stores.TryGetValue(VaultKind.Authenticator, out var auth) && auth.Open())
            {
                var accounts = await auth.Store.GetStateAsync(token).ConfigureAwait(false);
                var mapped = accounts.Resolve(link.Value);
                link = accounts.Items.TryGetValue(mapped, out var found) && !found.IsDeleted ? mapped : null;
            }
            else if (!await TotpDeletionIndex.IsActiveAsync(_files, _directory, link.Value, token).ConfigureAwait(false))
                link = null;
        }
        return state.PrepareRestore(id, link, DateTimeOffset.UtcNow);
    }

    public Task<string> DeviceNameAsync(Guid id, CancellationToken token) => Locked(async () =>
    {
        if (id == default) return "Unbekannt";
        if (id == SyncIdentity.LocalId) return "Dieses Gerät";
        var history = await LoadAsync<SyncHistory>(HistoryFile, token).ConfigureAwait(false);
        var report = history.Reports.Values.Where(x => x.HostDevice == id || x.PeerDevice == id)
            .MaxBy(x => x.Started);
        var name = report == null ? "Gerät" : report.HostDevice == id ? report.HostName : report.PeerName;
        return $"{name} · {id.ToString("N")[..6]}";
    }, token);
}

public sealed partial class VaultState
{
    // Build the preview by applying to a detached copy. Bind consent to both revisions
    // and the verified link so it cannot silently carry over to another destination.
    internal RestoreInfo PrepareRestore(Guid id, Guid? verifiedLink, DateTimeOffset now)
    {
        if (!Trash.TryGetValue(id, out var source) || source.ExpiresAt <= now || Purged.Contains(id))
            throw new InvalidOperationException("Diese Fassung ist nicht mehr verfügbar.");
        var current = Items[Resolve(source.Item.Id)];
        var legacy = source.Reason == ArchiveReason.LegacyPassword;
        if (legacy && current.Password == null)
            throw new InvalidOperationException("Stelle zuerst den zugehörigen Eintrag wieder her.");
        var consent = SnapshotJson.Hash(new { State = Fingerprint(), id, verifiedLink });
        var item = source.Item.Clone();
        item.Id = current.Id;
        item.ModifiedAt = VaultMergeService.NextRevision(current.ModifiedAt > item.ModifiedAt ? current.ModifiedAt : item.ModifiedAt);
        var targets = new List<string>();
        var replaced = false;
        var unlinked = false;
        if (item.Totp is { } account)
        {
            account.Id = current.Id;
            account.ModifiedAt = item.ModifiedAt;
        }
        if (item.Password is { } password)
        {
            var active = current.Password;
            if (legacy)
            {
                var earlier = password.Password;
                item.Password = password = SnapshotJson.Copy(active!);
                password.Password = earlier;
                password.PendingPassword = "";
                password.PasswordChangedAt = DateTimeOffset.UnixEpoch;
            }
            else
            {
                if (password.Password.Length > 0) password.PasswordChangedAt ??= password.ModifiedAt;
                unlinked = password.AuthenticatorEntryId != null && verifiedLink == null;
                password.AuthenticatorEntryId = verifiedLink;
                if (password.Url.Length > 0 && password.Url != active?.Url) targets.Add(password.Url);
                targets.AddRange((password.AdditionalWebsites ?? []).Except(active?.AdditionalWebsites ?? []));
                foreach (var app in password.AndroidApps ?? [])
                    if (active?.AndroidApps?.Any(a => a.PackageName == app.PackageName &&
                        a.CertificateSha256.SequenceEqual(app.CertificateSha256)) != true)
                        targets.Add(app.PackageName + " · SHA-256 " + string.Join(", ", app.CertificateSha256));
                replaced = active != null && !password.BackupCodes.SequenceEqual(active.BackupCodes);
                if (active == null && password.BackupCodes.Length > 0)
                    replaced = Trash.Values.Any(x => x.Item.Id == source.Item.Id && x.ArchivedAt > source.ArchivedAt &&
                        x.Item.Password is { } other && !password.BackupCodes.SequenceEqual(other.BackupCodes));
                // Never revive an already used code, including a code retained across list replacements.
                var uses = new BackupCodeUse?[password.BackupCodes.Length];
                foreach (var old in Trash.Values.Where(x => Resolve(x.Item.Id) == current.Id && x.ExpiresAt > now)
                    .Select(x => x.Item.Password).Append(active).OfType<PasswordVaultEntryDto>())
                {
                    for (int i = 0; i < old.BackupCodeUses.Length; i++)
                    {
                        if (old.BackupCodeUses[i] is not { } use) continue;
                        var index = Array.IndexOf(password.BackupCodes, old.BackupCodes[i]);
                        if (index >= 0 && (uses[index] is not { } last || use.ChangedAt > last.ChangedAt ||
                            use.ChangedAt == last.ChangedAt && use.UsedAt.HasValue)) uses[index] = use;
                    }
                }
                password.BackupCodeUses = BackupCodeList.ValidateUsage(password.BackupCodes, uses);
                if (replaced) password.BackupCodesReplacedAt = password.BackupCodesModifiedAt = item.ModifiedAt;
                password.BackupCodeUsageBaseModifiedAt = null;
            }
            password.Id = current.Id;
            password.ModifiedAt = item.ModifiedAt;
            var model = password.ToModel();
            AutofillAssignments.SaveEdit(model, active?.ToModel());
            item.Password = PasswordVaultEntryDto.FromModel(model);
        }
        // A tombstone contains no fields. Show the data actually returning, so empty lists
        // and nonexistent drafts don't look like additional changes awaiting consent.
        var comparison = current.IsDeleted && item.Password != null
            ? new SyncItem { Password = new PasswordVaultEntryDto() } : current;
        var differences = MergeFields.Changed(comparison, item).Select(group => group switch
        {
            MergeFields.Login => "Anmeldedaten oder 2FA-Verknüpfung", MergeFields.Category => "Kategorie",
            MergeFields.Label => "Bezeichnung", MergeFields.Text => "Inhalt", MergeFields.Draft => "Passwortentwurf",
            MergeFields.Codes => "Backup-Codes", MergeFields.Usage => "Verbrauch der Backup-Codes",
            MergeFields.Targets => "Autofill-Ziele", MergeFields.Otp => "Authenticator-Konto", _ => "Notizen"
        }).Distinct().ToArray();
        Record(item, now, ArchiveReason.Restored);
        Validate();
        if (current.IsDeleted && differences.Length == 0) differences = ["Eintrag"];
        return new(consent, differences, targets.ToArray(), replaced, unlinked, legacy, current.DraftId.HasValue, current.IsDeleted);
    }
}
