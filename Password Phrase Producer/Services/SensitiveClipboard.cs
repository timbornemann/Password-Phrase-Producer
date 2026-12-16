using Microsoft.Maui.ApplicationModel;
using Microsoft.Maui.ApplicationModel.DataTransfer;
using System.Security.Cryptography;
using System.Text;

namespace Password_Phrase_Producer.Services;

public static class SensitiveClipboard
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(30);
    private static long _generation;
    private static byte[]? _pendingDigest;
    private static DateTimeOffset _deadline;

    public static async Task<bool> TryCopyAsync(string? value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        try
        {
            await CopyAsync(value);
            return true;
        }
        catch (Exception)
        {
            await ToastService.ShowAsync("Kopieren fehlgeschlagen. Die Zwischenablage ist nicht verfügbar.");
            return false;
        }
    }

    public static async Task CopyAsync(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        await CopyCurrentAsync(() => (value, Lifetime), CancellationToken.None).ConfigureAwait(false);
    }

    internal static async Task<bool> TryCopyCurrentAsync(Func<(string Text, TimeSpan Lifetime)?> read,
        CancellationToken cancellationToken)
    {
        try { return await CopyCurrentAsync(read, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return false; }
        catch (Exception)
        {
            await ToastService.ShowAsync("Kopieren fehlgeschlagen. Die Zwischenablage ist nicht verfügbar.");
            return false;
        }
    }

    private static async Task<bool> CopyCurrentAsync(Func<(string Text, TimeSpan Lifetime)?> read,
        CancellationToken cancellationToken)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                if (cancellationToken.IsCancellationRequested || read() is not { } item || item.Lifetime <= TimeSpan.Zero)
                    return false;
                var lifetime = item.Lifetime < Lifetime ? item.Lifetime : Lifetime;
                var deadline = DateTimeOffset.UtcNow + lifetime;
                await SetSensitiveTextAsync(item.Text);
                if (_pendingDigest is not null) CryptographicOperations.ZeroMemory(_pendingDigest);
                _pendingDigest = ComputeDigest(item.Text);
                _deadline = deadline;
                _ = ClearLaterAsync(++_generation, deadline - DateTimeOffset.UtcNow);
                return true;
            }).ConfigureAwait(false);
        }
        finally
        {
            Gate.Release();
        }
    }

    private static Task SetSensitiveTextAsync(string value)
    {
#if WINDOWS
        var content = new global::Windows.ApplicationModel.DataTransfer.DataPackage();
        content.SetText(value);
        var options = new global::Windows.ApplicationModel.DataTransfer.ClipboardContentOptions
        {
            IsAllowedInHistory = false,
            IsRoamable = false
        };
        if (!global::Windows.ApplicationModel.DataTransfer.Clipboard.SetContentWithOptions(content, options))
            throw new InvalidOperationException("Die Zwischenablage ist belegt.");
        return Task.CompletedTask;
#elif ANDROID
        var clipboard = Platform.AppContext.GetSystemService(global::Android.Content.Context.ClipboardService)
            as global::Android.Content.ClipboardManager ?? throw new InvalidOperationException();
        using var clip = global::Android.Content.ClipData.NewPlainText(string.Empty, value)
            ?? throw new InvalidOperationException();
        if (OperatingSystem.IsAndroidVersionAtLeast(24) && clip.Description is { } description)
        {
            using var extras = new global::Android.OS.PersistableBundle();
            extras.PutBoolean("android.content.extra.IS_SENSITIVE", true);
            description.Extras = extras;
        }
        clipboard.PrimaryClip = clip;
        return Task.CompletedTask;
#else
        return Clipboard.Default.SetTextAsync(value);
#endif
    }

    private static async Task ClearLaterAsync(long generation, TimeSpan delay)
    {
        if (delay > TimeSpan.Zero) await Task.Delay(delay).ConfigureAwait(false);
        await ClearExpiredAsync(generation).ConfigureAwait(false);
    }

    // Background clipboard reads can fail or look empty. Retry on resume,
    // keeping only the digest of the most recent copy.
    internal static async Task ClearExpiredAsync(long? generation = null)
    {
        await Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_pendingDigest is not { } expectedDigest ||
                (generation.HasValue ? generation != _generation : DateTimeOffset.UtcNow < _deadline)) return;
            await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                if (Clipboard.Default.HasText &&
                    await Clipboard.Default.GetTextAsync() is { } current)
                {
                    var currentDigest = ComputeDigest(current);
                    try
                    {
                        if (CryptographicOperations.FixedTimeEquals(currentDigest, expectedDigest))
                            await Clipboard.Default.SetTextAsync(null);
                        CryptographicOperations.ZeroMemory(expectedDigest);
                        _pendingDigest = null;
                    }
                    finally { CryptographicOperations.ZeroMemory(currentDigest); }
                }
            }).ConfigureAwait(false);
        }
        catch
        {
            // Clipboard access can be revoked or unavailable after the app is backgrounded.
        }
        finally
        {
            Gate.Release();
        }
    }

    private static byte[] ComputeDigest(string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try { return SHA256.HashData(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}
