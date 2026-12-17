using System.Security.Cryptography;
using System.Text;
using Password_Phrase_Producer.Services.DeviceSync;

namespace Password_Phrase_Producer.Services.LocalTransfer;

// The index exposes only IDs and session-specific proofs. The transfer never
// contains a reusable hash of a password, backup code, or authenticator seed.
internal sealed record DeviceIndex(Dictionary<VaultKind, VaultIndex> Vaults,
    Dictionary<Guid, string> Reports, byte[] Proof)
{
    internal static DeviceIndex Create(DeviceSnapshot source, DeviceChannel channel, CancellationToken token)
    {
        source.Validate();
        var vaults = new Dictionary<VaultKind, VaultIndex>();
        foreach (var vault in source.Vaults)
        {
            var items = Index(vault.Items, item => item.Fingerprint());
            var trash = Index(vault.Trash, archived => archived.Fingerprint());
            vaults.Add(vault.Kind, new VaultIndex(items, trash));
        }
        var reports = Index(source.History.Reports, report => report.Fingerprint());
        return new DeviceIndex(vaults, reports, StateProof(source, channel));

        Dictionary<Guid, string> Index<T>(Dictionary<Guid, T> values, Func<T, string> fingerprint) =>
            values.ToDictionary(pair => pair.Key, pair =>
            {
                token.ThrowIfCancellationRequested();
                return Convert.ToHexString(channel.Proof(Encoding.ASCII.GetBytes("index/" + fingerprint(pair.Value))));
            });
    }

    private static byte[] StateProof(DeviceSnapshot source, DeviceChannel channel) =>
        channel.Proof(Encoding.ASCII.GetBytes("snapshot/" + source.Fingerprint()));

    internal void Validate()
    {
        if (Vaults == null || Vaults.Count > 3 || Proof is not { Length: 32 } || !Valid(Reports) ||
            Vaults.Any(p => !Enum.IsDefined(p.Key) || p.Value == null ||
                !Valid(p.Value.Items) || !Valid(p.Value.Trash))) throw Invalid();

        static bool Valid(Dictionary<Guid, string> values) => values != null &&
            values.All(p => p.Key != Guid.Empty && p.Value is { Length: 64 } && p.Value.All(char.IsAsciiHexDigit));
    }

    // Always include tombstones and aliases. The receiver reconstructs this
    // device's snapshot before either side starts resolving conflicts.
    internal DeviceSnapshot Delta(DeviceSnapshot local, DeviceIndex remote)
    {
        remote.Validate();
        var delta = new DeviceSnapshot();
        foreach (var state in local.Vaults)
        {
            var ours = Vaults[state.Kind];
            remote.Vaults.TryGetValue(state.Kind, out var theirs);
            delta.Vaults.Add(new VaultState
            {
                Kind = state.Kind,
                Items = Needed(state.Items, ours.Items, theirs?.Items),
                Trash = Needed(state.Trash, ours.Trash, theirs?.Trash),
                Purged = state.Purged,
                Aliases = state.Aliases,
                DiscardedDrafts = state.DiscardedDrafts
            });
        }
        delta.History.Reports = Needed(local.History.Reports, Reports, remote.Reports);
        delta.History.Removed = local.History.Removed;
        return delta;

        static Dictionary<Guid, T> Needed<T>(Dictionary<Guid, T> source, Dictionary<Guid, string> ours,
            Dictionary<Guid, string>? theirs) =>
            source.Where(p => theirs == null || !theirs.TryGetValue(p.Key, out var proof) ||
                proof != ours[p.Key]).ToDictionary();
    }

    internal DeviceSnapshot Reconstruct(DeviceSnapshot delta, DeviceSnapshot local, DeviceIndex own,
        DeviceChannel channel)
    {
        if (delta.Vaults == null || delta.Vaults.Count != Vaults.Count || delta.History == null) throw Invalid();
        foreach (var state in delta.Vaults)
        {
            if (state == null || !Vaults.TryGetValue(state.Kind, out var theirs)) throw Invalid();
            var source = local.Vaults.SingleOrDefault(v => v.Kind == state.Kind);
            own.Vaults.TryGetValue(state.Kind, out var ours);
            Fill(state.Items, source?.Items, theirs.Items, ours?.Items);
            Fill(state.Trash, source?.Trash, theirs.Trash, ours?.Trash);
        }
        Fill(delta.History.Reports, local.History.Reports, Reports, own.Reports);
        delta.Validate();
        if (!CryptographicOperations.FixedTimeEquals(Proof, StateProof(delta, channel))) throw Invalid();
        return delta;

        static void Fill<T>(Dictionary<Guid, T> received, Dictionary<Guid, T>? available,
            Dictionary<Guid, string> index, Dictionary<Guid, string>? ours)
        {
            if (received == null || received.Count > index.Count) throw Invalid();
            foreach (var (id, proof) in index)
            {
                if (ours != null && ours.TryGetValue(id, out var known) && known == proof)
                {
                    if (!received.TryAdd(id, available![id])) throw Invalid();
                }
                else if (!received.ContainsKey(id)) throw Invalid();
            }
            if (received.Count != index.Count) throw Invalid();
        }
    }

    private static InvalidDataException Invalid() =>
        new("Der übertragene Bestand passt nicht zur Übersicht des anderen Geräts.");
}

internal sealed record VaultIndex(Dictionary<Guid, string> Items, Dictionary<Guid, string> Trash);
