namespace Password_Phrase_Producer.Services.DeviceSync;

public enum MergeChoice { Host, Peer, KeepBoth }

public enum MergeIssue { FirstSync, ConcurrentEdit, DeleteEdit, Similar }

public sealed record MergeCount(int Added, int Updated, int Deleted, int Trash, int Conflicts);

/// <summary>Presentation only. Contains neither passwords, OTP secrets nor individual backup codes.</summary>
public sealed record MergeConflict(string Key, VaultKind Kind, MergeIssue Issue,
    string HostLabel, string PeerLabel, DateTimeOffset HostTime, DateTimeOffset PeerTime,
    string[] Differences, MergeChoice? Decision);

public sealed class MergePreview
{
    public List<VaultState> Vaults { get; init; } = [];
    public List<MergeConflict> Conflicts { get; init; } = [];
    public Dictionary<VaultKind, MergeCount> Host { get; init; } = [];
    public Dictionary<VaultKind, MergeCount> Peer { get; init; } = [];

    // A provisional result can be shown, but must never be committed.
    public bool Complete => Conflicts.All(conflict => conflict.Decision.HasValue);
}
