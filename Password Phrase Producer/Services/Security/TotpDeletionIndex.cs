using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Maui.Storage;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.Security;

/// <summary>Confirms deletions without opening the Authenticator from the password vault.</summary>
internal static class TotpDeletionIndex
{
    private const string IndexFileName = "totp_deletions.json.enc";
    private const string DataFileName = "totp_data.json.enc";
    private sealed record Index(byte[] SnapshotHash, Dictionary<Guid, DateTimeOffset> Revisions, Guid[]? Active);

    internal static async Task UpdateAsync(ISecureFileService files, IReadOnlyList<TotpEntry> entries, byte[] encryptedSnapshot)
    {
        try
        {
            // Ambiguous duplicates are not proof that an account has been deleted.
            var deleted = new Dictionary<Guid, DateTimeOffset>();
            foreach (var entry in entries)
            {
                if (!entry.IsDeleted || entry.Id == Guid.Empty || entry.ModifiedAt == default) continue;
                if (!deleted.TryGetValue(entry.Id, out var previous) || entry.ModifiedAt > previous)
                    deleted[entry.Id] = entry.ModifiedAt;
            }
            foreach (var entry in entries)
                if (!entry.IsDeleted) deleted.Remove(entry.Id);

            var active = entries.GroupBy(x => x.Id).Where(g => g.Key != Guid.Empty && g.Count() == 1 && !g.First().IsDeleted)
                .Select(g => g.Key).ToArray();
            if ((deleted.Count == 0 && active.Length == 0) || encryptedSnapshot.Length == 0)
            {
                Clear(files);
                return;
            }

            var bytes = JsonSerializer.SerializeToUtf8Bytes(new Index(SHA256.HashData(encryptedSnapshot), deleted, active));
            try
            {
                await files.WriteAllBytesAsync(Path.Combine(FileSystem.AppDataDirectory, IndexFileName), bytes)
                    .ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        catch (Exception ex)
        {
            // A rebuildable cache must not invalidate an already committed TOTP save.
            System.Diagnostics.Debug.WriteLine($"Authenticator-Löschliste: {ex.GetType().Name}");
        }
    }

    internal static void Clear(ISecureFileService files)
    {
        try { files.Delete(Path.Combine(FileSystem.AppDataDirectory, IndexFileName)); }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"Authenticator-Löschliste: {ex.GetType().Name}"); }
    }

    internal static async Task<IReadOnlyDictionary<Guid, DateTimeOffset>?> ReadCurrentAsync(
        ISecureFileService files, string directory, CancellationToken cancellationToken)
        => (await ReadIndexAsync(files, directory, cancellationToken).ConfigureAwait(false))?.Revisions;

    internal static async Task<bool> IsActiveAsync(ISecureFileService files, string directory, Guid id, CancellationToken token)
        => (await ReadIndexAsync(files, directory, token).ConfigureAwait(false))?.Active?.Contains(id) == true;

    private static async Task<Index?> ReadIndexAsync(
        ISecureFileService files, string directory, CancellationToken cancellationToken)
    {
        var indexPath = Path.Combine(directory, IndexFileName);
        var dataPath = Path.Combine(directory, DataFileName);
        if (!File.Exists(dataPath) || !await files.ExistsAsync(indexPath).ConfigureAwait(false)) return null;

        var bytes = await files.ReadAllBytesAsync(indexPath, cancellationToken).ConfigureAwait(false);
        Index? index;
        try { index = JsonSerializer.Deserialize<Index>(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        if (index?.SnapshotHash is not { Length: 32 } || index.Revisions == null ||
            index.Revisions.Any(pair => pair.Key == Guid.Empty || pair.Value == default)) return null;

        // The TOTP store is separately encrypted. A restore, reset or interrupted cache
        // update invalidates old tombstones even while the Authenticator is locked.
        await using var stream = new FileStream(dataPath, FileMode.Open, FileAccess.Read,
            FileShare.Read | FileShare.Delete, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
        var actual = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return CryptographicOperations.FixedTimeEquals(actual, index.SnapshotHash) ? index : null;
    }
}
