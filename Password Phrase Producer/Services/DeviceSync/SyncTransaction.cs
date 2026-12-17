using System.Security.Cryptography;
using System.Text.Json;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using PasswordPhraseProducer.Updates;

namespace Password_Phrase_Producer.Services.DeviceSync;

// Only already-encrypted output is staged. The authenticated journal is the commit point.
// After it exists readers must wait for roll-forward, even if the process has restarted.
internal static class SyncTransaction
{
    internal const string Journal = "sync.commit.enc";
    private const string Suffix = ".sync-stage";
    private static readonly SemaphoreSlim Transactions = new(1, 1);
    private static readonly SemaphoreSlim Files = new(1, 1);
    private static readonly AsyncLocal<Batch?> Current = new();
    private sealed record Write(string Name, string? Before, string? After);
    private sealed record Manifest(string Purpose, List<Write> Files);
    private const string Purpose = "PPP-local-commit-v1";
    private sealed class Batch(string directory)
    {
        public string Directory { get; } = directory;
        public Dictionary<string, string?> Original { get; } = [];
        public Dictionary<string, byte[]?> Changes { get; } = [];
        public List<Func<Task>> Callbacks { get; } = [];
        public HashSet<SemaphoreSlim> Held { get; } = [];

        public void ReleaseVaults()
        {
            foreach (var gate in Held) gate.Release();
            Held.Clear();
        }
    }

    private static IEnumerable<string> Allowed => StartupDataGuard.DataFiles
        .Append("totp_deletions.json.enc").Where(x => x != Journal);

    internal static bool IsStaging => Current.Value != null;

    // The transaction's staging delegate runs sequentially. Keep each editor's gate from
    // its first read up to publication, including verification reads of the staged data.
    internal static async Task HoldAsync(SemaphoreSlim gate, CancellationToken token)
    {
        var batch = Current.Value ?? throw new InvalidOperationException();
        if (batch.Held.Contains(gate)) return;
        await gate.WaitAsync(token).ConfigureAwait(false);
        batch.Held.Add(gate);
    }

    internal static void AfterCommit(Action action)
    {
        if (Current.Value is { } batch) batch.Callbacks.Add(() => { action(); return Task.CompletedTask; });
        else action();
    }

    internal static Task AfterCommitAsync(Func<Task> action)
    {
        if (Current.Value is not { } batch) return action();
        batch.Callbacks.Add(action);
        return Task.CompletedTask;
    }

    private static void Check(string path)
    {
        var dir = Path.GetDirectoryName(path)!;
        if (File.Exists(Path.Combine(dir, Journal)))
            throw new InvalidDataException("Lokale Übernahme ausstehend. Bitte die App erneut entsperren.");
        if (Current.Value is { } batch && (dir != batch.Directory || !Allowed.Contains(Path.GetFileName(path))))
            throw new InvalidDataException("Unzulässige Datei für die lokale Übernahme.");
    }

    private static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static string? DigestFile(string path)
    {
        if (!File.Exists(path)) return null;
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    public static bool Exists(string path)
    {
        Files.Wait();
        try
        {
            Check(path);
            if (Current.Value is { } batch)
            {
                if (batch.Changes.TryGetValue(path, out var bytes)) return bytes != null;
                if (!File.Exists(path)) batch.Original.TryAdd(path, null);
            }
            return File.Exists(path);
        }
        finally { Files.Release(); }
    }

    public static async Task<byte[]> ReadAsync(string path, CancellationToken token)
    {
        await Files.WaitAsync(token).ConfigureAwait(false);
        try
        {
            Check(path);
            if (Current.Value?.Changes.TryGetValue(path, out var bytes) == true)
                return bytes?.ToArray() ?? throw new FileNotFoundException();
            var data = await File.ReadAllBytesAsync(path, token).ConfigureAwait(false);
            Current.Value?.Original.TryAdd(path, Digest(data));
            return data;
        }
        finally { Files.Release(); }
    }

    public static async Task WriteAsync(string path, byte[] bytes, CancellationToken token)
    {
        await Files.WaitAsync(token).ConfigureAwait(false);
        try
        {
            Check(path);
            if (Current.Value is { } batch)
            {
                batch.Original.TryAdd(path, DigestFile(path));
                batch.Changes[path] = bytes.ToArray();
            }
            else await AtomicFile.WriteAsync(path, bytes, token).ConfigureAwait(false);
        }
        finally { Files.Release(); }
    }

    internal static void Delete(string path)
    {
        Files.Wait();
        try
        {
            Check(path);
            if (Current.Value is { } batch)
            {
                batch.Original.TryAdd(path, DigestFile(path));
                batch.Changes[path] = null;
            }
            else File.Delete(path);
        }
        finally { Files.Release(); }
    }

    internal static async Task RunAsync(string directory, IAppLockService app, Func<Task> stage,
        CancellationToken token, Action<int>? afterReplace = null)
    {
        using var operation = AppDataOperations.Shared.BeginOperation();
        if (IsStaging) throw new InvalidOperationException();
        await Transactions.WaitAsync(token).ConfigureAwait(false);
        var batch = new Batch(directory);
        try
        {
            Current.Value = batch;
            try { await stage().ConfigureAwait(false); }
            finally { Current.Value = null; }
            await Files.WaitAsync(token).ConfigureAwait(false);
            try
            {
                foreach (var (path, hash) in batch.Original)
                    if (DigestFile(path) != hash) throw new InvalidOperationException("Daten inzwischen geändert. Bitte erneut vergleichen.");
                var journal = Path.Combine(directory, Journal);
                if (File.Exists(journal)) throw new InvalidDataException();
                var writes = new List<Write>();
                try
                {
                    foreach (var (path, bytes) in batch.Changes)
                    {
                        if (bytes != null)
                        {
                            await AtomicFile.WriteAsync(path + Suffix, bytes, token).ConfigureAwait(false);
                            if (DigestFile(path + Suffix) != Digest(bytes)) throw new IOException("Vorbereitung fehlgeschlagen.");
                        }
                        writes.Add(new(Path.GetFileName(path), batch.Original[path], bytes == null ? null : Digest(bytes)));
                    }
                    var key = app.GetMasterKey();
                    try
                    {
                        var manifest = new Manifest(Purpose, writes);
                        var protectedBytes = SecureFileService.Encrypt(JsonSerializer.SerializeToUtf8Bytes(manifest), key);
                        await AtomicFile.WriteAsync(journal, protectedBytes, token).ConfigureAwait(false);
                        // Cancellation cannot roll back a decision that has reached durable storage.
                        Finish(directory, manifest, afterReplace);
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }
                finally
                {
                    if (!File.Exists(journal))
                        foreach (var path in batch.Changes.Keys) File.Delete(path + Suffix);
                }
            }
            finally { Files.Release(); }
            batch.ReleaseVaults();
            foreach (var callback in batch.Callbacks) await callback().ConfigureAwait(false);
        }
        catch { operation.Failed(); throw; }
        finally
        {
            batch.ReleaseVaults();
            Transactions.Release();
        }
    }

    internal static async Task RecoverAsync(string directory, IAppLockService app)
    {
        using var operation = AppDataOperations.Shared.BeginOperation();
        await Transactions.WaitAsync().ConfigureAwait(false);
        try
        {
            await Files.WaitAsync().ConfigureAwait(false);
            try
            {
                var journal = Path.Combine(directory, Journal);
                if (File.Exists(journal))
                {
                    var key = app.GetMasterKey();
                    try
                    {
                        var data = SecureFileService.Decrypt(await File.ReadAllBytesAsync(journal).ConfigureAwait(false), key);
                        Finish(directory, JsonSerializer.Deserialize<Manifest>(data) ?? throw new InvalidDataException(), null);
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }
                foreach (var name in Allowed) File.Delete(Path.Combine(directory, name + Suffix));
            }
            finally { Files.Release(); }
        }
        catch (Exception ex)
        {
            operation.Failed();
            throw new IOException("Die lokale Übernahme ist noch nicht abgeschlossen. Speicher prüfen und erneut entsperren.", ex);
        }
        finally { Transactions.Release(); }
    }

    private static void Finish(string directory, Manifest manifest, Action<int>? afterReplace)
    {
        if (manifest.Purpose != Purpose || manifest.Files == null ||
            manifest.Files.Select(x => x.Name).Distinct().Count() != manifest.Files.Count) throw new InvalidDataException();
        var pending = new List<Write>();
        foreach (var entry in manifest.Files)
        {
            if (!Allowed.Contains(entry.Name)) throw new InvalidDataException();
            var path = Path.Combine(directory, entry.Name);
            var current = DigestFile(path);
            if (current == entry.After) continue;
            if (current != entry.Before || entry.After != null && DigestFile(path + Suffix) != entry.After)
                throw new InvalidDataException("Unvollständige Übernahme. Die betroffenen Daten bleiben gesperrt.");
            pending.Add(entry);
        }
        var index = 0;
        foreach (var entry in pending.OrderBy(x => x.Name == "totp.key" ? 0 : 1))
        {
            var path = Path.Combine(directory, entry.Name);
            if (entry.After == null) File.Delete(path);
            else File.Move(path + Suffix, path, overwrite: true);
            afterReplace?.Invoke(++index);
        }
        File.Delete(Path.Combine(directory, Journal));
    }
}
