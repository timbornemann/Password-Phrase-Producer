namespace Password_Phrase_Producer.Services.Storage;

/// <summary>
/// Keeps local vaults available on platforms without persistent access to a sync file.
/// </summary>
internal sealed class UnsupportedSyncFileService : ISyncFileService
{
    private static PlatformNotSupportedException Unsupported() =>
        new("Dateisynchronisation wird auf dieser Plattform nicht unterstützt.");

    public Task<bool> ExistsAsync(string path) => Task.FromResult(false);

    public Task<string?> PickAndPersistFileAsync() => Task.FromException<string?>(Unsupported());

    public Task<string?> CreateAndPersistFileAsync(string defaultName) => Task.FromException<string?>(Unsupported());

    public Task<Stream> OpenReadAsync(string path) => Task.FromException<Stream>(Unsupported());

    public Task WriteAllBytesAsync(string path, byte[] contents, CancellationToken cancellationToken = default) =>
        cancellationToken.IsCancellationRequested
            ? Task.FromCanceled(cancellationToken)
            : Task.FromException(Unsupported());

    public string GetDisplayName(string path) => throw Unsupported();
}
