using System.Globalization;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Password_Phrase_Producer.Services.DeviceSync;

namespace Password_Phrase_Producer.Services.LocalTransfer;

internal interface IDeviceSessionView
{
    void Status(string message, bool waiting = false, bool saving = false);
    Task<bool> AllowAsync(string peer, string verification, CancellationToken token);
    Task<LocalBackupContents> ConfiguredAsync(CancellationToken token);
    Task PrepareAsync(LocalBackupContents required, CancellationToken token);
    Task CreateMissingAsync(CancellationToken token);
    Task<bool> UsePeerChoicesAsync(string peer, int count, CancellationToken token);
    Task<Dictionary<string, MergeChoice>?> ReviewAsync(MergePreview preview, string host,
        string peer, bool resuming, CancellationToken token);
}

internal sealed class DeviceSession(ISyncWorkspace workspace, IDeviceSessionView view)
{
    internal static readonly TimeSpan ReviewLimit = TimeSpan.FromMinutes(20);
    internal bool Approved { get; private set; }
    internal bool Saved { get; private set; }

    private sealed record Participant(Guid Id, string Name, byte[] PublicKey, byte[] Signature)
    {
        internal string Display => $"{Name} · {Id.ToString("N")[..6].ToUpperInvariant()}";
    }

    private sealed record Context(Guid Operation, DateTimeOffset Started, bool Pending, DateTimeOffset Now);

    internal async Task RunAsync(DeviceChannel channel, CancellationToken cancellationToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, channel.Closed);
        lifetime.CancelAfter(ReviewLimit);
        var token = lifetime.Token;
        var isHost = channel.IsHost;
        view.Status("Prüfe die Geräteidentität …");
        Participant me;
        using (var identity = await workspace.IdentityAsync(token))
        {
            me = new Participant(identity.Id, identity.Name, identity.PublicKey,
                identity.Sign(Challenge(identity.Id, identity.Name, isHost)));
        }
        var other = await channel.ExchangeAsync(DeviceStep.Identity, me, token);
        if (other.Id == Guid.Empty || other.Id == me.Id || other.Name is not { Length: > 0 and <= 128 } ||
            string.IsNullOrWhiteSpace(other.Name) || other.Name.Any(c => char.IsControl(c) ||
                char.GetUnicodeCategory(c) == UnicodeCategory.Format) ||
            !SyncIdentity.Verify(other.Id, other.PublicKey, Challenge(other.Id, other.Name, !isHost), other.Signature))
            throw new AuthenticationException("Die Identität des anderen Geräts konnte nicht bestätigt werden.");

        var host = isHost ? me : other;
        var peer = isHost ? other : me;
        channel.WatchForDisconnect();
        var verification = Convert.ToHexString(channel.Proof("display"u8).AsSpan(0, 3));
        if (!await view.AllowAsync(other.Display, verification, token))
            throw new OperationCanceledException("Verbindung abgelehnt.");
        view.Status($"Bitte bestätige die Verbindung auch auf {other.Display}.", waiting: true);
        await channel.ExchangeAsync(DeviceStep.Permission, true, token);

        view.Status("Prüfe, welche Tresore abgeglichen werden …");
        var configured = await view.ConfiguredAsync(token);
        var incoming = await channel.ExchangeAsync(DeviceStep.Vaults, configured, token);
        channel.WatchForDisconnect();
        var required = new LocalBackupContents(
            configured.PasswordVault || incoming.PasswordVault,
            configured.DataVault || incoming.DataVault,
            configured.Authenticator || incoming.Authenticator);
        if (!required.PasswordVault && !required.DataVault && !required.Authenticator)
            throw new InvalidOperationException("Richte zuerst auf einem Gerät einen Tresor ein.");
        await view.PrepareAsync(required, token);
        view.Status($"Warte auf die Tresorfreigabe auf {other.Display}.", waiting: true);
        var resume = await workspace.ResumeAsync(other.Id, token);
        var now = DateTimeOffset.UtcNow;
        var context = new Context(resume?.OperationId ?? Guid.NewGuid(), resume?.Started ?? now, resume != null, now);
        var partner = await channel.ExchangeAsync(DeviceStep.Context, context, token);
        if (partner.Operation == Guid.Empty || partner.Started == default || partner.Now == default ||
            partner.Pending && context.Pending && partner.Operation != context.Operation)
            throw Invalid();
        var primary = isHost ? context : partner;
        var secondary = isHost ? partner : context;
        var active = primary.Pending || !secondary.Pending ? primary : secondary;
        var operation = active.Operation;
        channel.BindOperation(operation);

        view.Status(active.Pending ? "Vergleiche den unterbrochenen Abgleich mit dem aktuellen Stand …"
            : "Vergleiche die aktuellen Fassungen und den Verlauf …");
        var local = await workspace.ReadAsync(token);
        VerifyVaults(local, configured);
        var ownIndex = await Task.Run(() => DeviceIndex.Create(local, channel, token), token);
        var remoteIndex = await channel.ExchangeAsync(DeviceStep.Index, ownIndex, token);
        var outgoing = await Task.Run(() => ownIndex.Delta(local, remoteIndex), token);
        view.Status("Übertrage fehlende Fassungen und Berichte in beide Richtungen …");
        var delta = await channel.ExchangeAsync(DeviceStep.Delta, outgoing, token);
        var remote = await Task.Run(() => remoteIndex.Reconstruct(delta, local, ownIndex, channel), token);
        VerifyVaults(remote, incoming);
        var first = isHost ? local : remote;
        var second = isHost ? remote : local;

        // A disconnect immediately after the host confirms can leave a pending
        // selection on just that device. A new host may opt in to preview it,
        // but never accepts it implicitly or skips the final review.
        var onlyPeerRemembers = !primary.Pending && secondary.Pending;
        var offered = await channel.ExchangeAsync(DeviceStep.Resume, !isHost && onlyPeerRemembers
            ? Invert(resume!.Decisions) : new Dictionary<string, MergeChoice>(), token);
        if (offered.Count > 0 && (!isHost || !onlyPeerRemembers ||
            offered.Any(p => p.Key.Length is 0 or > 512 || !Enum.IsDefined(p.Value)))) throw Invalid();
        channel.WatchForDisconnect();
        var choices = new Dictionary<string, MergeChoice>();
        SyncResult result;
        if (isHost)
        {
            // Decisions are stored relative to each installation, so a former
            // participant can host the next session without inverting choices.
            if (resume != null) choices = resume.Decisions;
            else if (offered.Count != 0 && await view.UsePeerChoicesAsync(peer.Display, offered.Count, token))
                choices = offered;
            while (true)
            {
                view.Status("Berechne die Vorschau …");
                result = await CompareAsync(choices);
                var confirmed = await view.ReviewAsync(result.Preview, host.Display, peer.Display, active.Pending, token)
                    ?? throw new OperationCanceledException("Abgleich abgebrochen.");
                var ready = result.Preview.Complete && result.Preview.Conflicts.All(c =>
                    confirmed.TryGetValue(c.Key, out var selection) && selection == c.Decision);
                choices = confirmed;
                // A different choice can affect aliases, linked OTP entries and
                // counts. Show the resulting preview before final confirmation.
                if (ready) break;
            }
            await RememberAsync();
            var response = await channel.ExchangeAsync(DeviceStep.Choices, choices, token);
            if (response.Count != 0) throw Invalid();
        }
        else
        {
            view.Status($"Prüfe die Vorschau auf {host.Display} und bestätige dort den Abgleich.", waiting: true);
            choices = await channel.ExchangeAsync(DeviceStep.Choices, choices, token);
            view.Status("Prüfe die bestätigte Auswahl …");
            result = await CompareAsync(choices);
            if (!result.Preview.Complete || result.Preview.Conflicts.Count != choices.Count ||
                result.Preview.Conflicts.Any(c => !choices.ContainsKey(c.Key))) throw Invalid();
            await RememberAsync();
        }

        view.Status("Prüfe beide Ausgangsstände und das gemeinsame Ergebnis …");
        var target = await Task.Run(result.Fingerprint, token);
        var actual = await workspace.ReadAsync(token);
        if (!await Task.Run(() => actual.Fingerprint() == local.Fingerprint(), token)) throw Invalid();
        await VerifyAsync(DeviceStep.Ready);

        view.Status("Speichere die vereinbarten Änderungen …", saving: true);
        await workspace.ApplyAsync(local, result, token, view.CreateMissingAsync);
        var stored = await workspace.ReadAsync(token);
        if (await Task.Run(stored.Fingerprint, token) != target) throw Invalid();
        Saved = true;
        await RememberAsync(target);
        view.Status($"Prüfe die Speicherbestätigung von {other.Display} …", saving: true);
        await VerifyAsync(DeviceStep.Stored);
        await VerifyAsync(DeviceStep.Receipt);
        await workspace.CompleteAsync(result, token);

        byte[] Challenge(Guid id, string name, bool hosting) =>
            channel.Proof(Encoding.UTF8.GetBytes($"identity/{channel.SessionId:N}/{hosting}/{id:N}/{name}"));

        Task<SyncResult> CompareAsync(Dictionary<string, MergeChoice> selected) =>
            Task.Run(() => SyncWorkspace.Compare(first, second, operation, primary.Now, host.Id, peer.Id,
                host.Name, peer.Name, selected), token);

        async Task RememberAsync(string? saved = null)
        {
            var relative = isHost ? choices : Invert(choices);
            await workspace.RememberAsync(other.Id, new SyncResume(operation, active.Started, relative, saved), token);
            Approved = true;
        }

        async Task VerifyAsync(DeviceStep step)
        {
            byte[] Prove(bool hosting) =>
                channel.Proof(Encoding.ASCII.GetBytes($"result/{operation:N}/{step}/{hosting}/{target}"));
            var received = await channel.ExchangeAsync(step, Prove(isHost), token);
            if (!CryptographicOperations.FixedTimeEquals(received, Prove(!isHost))) throw Invalid();
        }
    }

    private static Dictionary<string, MergeChoice> Invert(Dictionary<string, MergeChoice> choices) =>
        choices.ToDictionary(p => p.Key, p => p.Value switch
        {
            MergeChoice.Host => MergeChoice.Peer,
            MergeChoice.Peer => MergeChoice.Host,
            _ => p.Value
        });

    private static void VerifyVaults(DeviceSnapshot snapshot, LocalBackupContents expected)
    {
        bool Has(VaultKind kind) => snapshot.Vaults.Any(v => v.Kind == kind);
        if (expected.PasswordVault != Has(VaultKind.Password) || expected.DataVault != Has(VaultKind.Data) ||
            expected.Authenticator != Has(VaultKind.Authenticator)) throw Invalid();
    }

    private static InvalidDataException Invalid() =>
        new("Der Abgleich ist nicht mehr eindeutig. Bitte verbinde beide Geräte erneut und prüfe den aktuellen Stand.");
}
