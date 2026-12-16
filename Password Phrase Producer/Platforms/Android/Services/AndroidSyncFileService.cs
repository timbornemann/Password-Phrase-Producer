using System;
using System.IO;
using System.Threading.Tasks;
using Android.Content;
using Android.Database;
using Android.OS;
using Android.Provider;
using Android.Runtime;
using Password_Phrase_Producer.Services.Storage;
using Application = Android.App.Application;
using AndroidUri = Android.Net.Uri;

namespace Password_Phrase_Producer.Platforms.Android.Services;

public class AndroidSyncFileService : ISyncFileService
{
    public async Task<string?> PickAndPersistFileAsync()
    {
        return await LaunchPickerAsync(Intent.ActionOpenDocument);
    }

    public async Task<string?> CreateAndPersistFileAsync(string defaultName)
    {
        return await LaunchPickerAsync(Intent.ActionCreateDocument, defaultName);
    }

    private async Task<string?> LaunchPickerAsync(string action, string? defaultName = null)
    {
        var intent = new Intent(action);
        intent.AddCategory(Intent.CategoryOpenable);
        intent.SetType(action == Intent.ActionCreateDocument ? "application/json" : "*/*"); // Mime type essential for Create
        
        if (defaultName != null)
        {
            intent.PutExtra(Intent.ExtraTitle, defaultName);
        }

        // Essential flags for persistent access
        intent.AddFlags(ActivityFlags.GrantReadUriPermission);
        intent.AddFlags(ActivityFlags.GrantWriteUriPermission);
        intent.AddFlags(ActivityFlags.GrantPersistableUriPermission);

        var currentActivity = Platform.CurrentActivity;
        if (currentActivity == null) return null;
        
        return await WebAuthenticatorIntermediateActivity.PickAsync(currentActivity, intent);
    }

    private static AndroidUri ParseDocumentUri(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var uri = AndroidUri.Parse(path);
        if (uri is null || uri.Scheme != "content" || string.IsNullOrEmpty(uri.Authority))
            throw new InvalidDataException("Wähle die Sync-Datei über die Android-Dateiauswahl aus.");
        return uri;
    }

    public Task<Stream> OpenReadAsync(string path)
    {
        var uri = ParseDocumentUri(path);
        var stream = Application.Context.ContentResolver?.OpenInputStream(uri);
        if (stream == null) throw new FileNotFoundException("Could not open stream for URI", path);
        return Task.FromResult(stream);
    }

    public async Task WriteAllBytesAsync(string path, byte[] contents, CancellationToken cancellationToken = default)
    {
        var uri = ParseDocumentUri(path);
        ArgumentNullException.ThrowIfNull(contents);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            // Opening the provider can truncate the file. Finish the write once it has started.
            var stream = TryOpenOutputStream(uri);
            if (stream == null) throw new FileNotFoundException("Could not open output stream for URI", path);

            await using (stream)
            {
                await stream.WriteAsync(contents, CancellationToken.None);
                await stream.FlushAsync(CancellationToken.None);
            }
        }
        catch (Exception ex)
        {
            throw new IOException("Die Sync-Datei konnte nicht geschrieben werden.", ex);
        }
    }

    private static Stream? TryOpenOutputStream(AndroidUri uri)
    {
        var contentResolver = Application.Context.ContentResolver;
        if (contentResolver == null) return null;

        // Providers signal unsupported modes in different ways, including a null stream or
        // FileNotFoundException. Keep trying modes, but never ignore a permission error.
        foreach (var mode in new[] { "wt", "rwt", "w" })
        {
            try
            {
                var stream = contentResolver.OpenOutputStream(uri, mode);
                if (stream != null) return stream;
            }
            catch (Exception ex) when (ex is Java.Lang.UnsupportedOperationException or
                Java.IO.FileNotFoundException or Java.Lang.IllegalArgumentException)
            {
                // Try the next mode.
            }
        }

        foreach (var mode in new[] { "rwt", "rw" })
        {
            try
            {
                var descriptor = contentResolver.OpenFileDescriptor(uri, mode);
                if (descriptor != null)
                    return new OutputStreamInvoker(new ParcelFileDescriptor.AutoCloseOutputStream(descriptor));
            }
            catch (Exception ex) when (ex is Java.Lang.UnsupportedOperationException or
                Java.IO.FileNotFoundException or Java.Lang.IllegalArgumentException)
            {
                // Try another provider mode.
            }
        }
        return null;
    }

    public async Task<bool> ExistsAsync(string path)
    {
        // Both Android picker actions return an existing document, even for a newly
        // created empty file. Never interpret a failed provider query as a new document.
        using var stream = await OpenReadAsync(path);
        return true;
    }

    public string GetDisplayName(string path)
    {
        try
        {
             var uri = ParseDocumentUri(path);
             using var cursor = Application.Context.ContentResolver?.Query(uri, null, null, null, null);
             if (cursor != null && cursor.MoveToFirst())
             {
                 var nameIndex = cursor.GetColumnIndex(OpenableColumns.DisplayName);
                 if (nameIndex >= 0)
                     return cursor.GetString(nameIndex) ?? "Unbekannte Datei";
             }
        }
        catch { }
        return "Unbekannte Datei";
    }
}
