using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;

namespace Password_Phrase_Producer.Platforms.Android.Services;

[Activity(LaunchMode = LaunchMode.SingleTop, Exported = false)]
public class WebAuthenticatorIntermediateActivity : Activity
{
    private static TaskCompletionSource<string?>? _selection;

    internal static async Task<string?> PickAsync(Activity activity, Intent intent)
    {
        var selection = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (Interlocked.CompareExchange(ref _selection, selection, null) is not null)
            throw new InvalidOperationException("Eine Dateiauswahl läuft bereits.");
        try
        {
            var picker = new Intent(activity, typeof(WebAuthenticatorIntermediateActivity));
            picker.PutExtra("OriginalIntent", intent);
            activity.StartActivity(picker);
            return await selection.Task;
        }
        finally { Interlocked.CompareExchange(ref _selection, null, selection); }
    }

    private const int RequestCode = 1001;

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);

        // Prevent restarting the picker on configuration changes if already started
        if (savedInstanceState != null) return;

        Intent? originalIntent = null;
        
        // Android 13+ (API 33+)
        if (OperatingSystem.IsAndroidVersionAtLeast(33))
        {
            originalIntent = Intent?.GetParcelableExtra("OriginalIntent", Java.Lang.Class.FromType(typeof(Intent))) as Intent;
        }
        else
        {
            originalIntent = Intent?.GetParcelableExtra("OriginalIntent") as Intent;
        }

        if (originalIntent is not null && _selection is not null)
        {
            try
            {
                StartActivityForResult(originalIntent, RequestCode);
                return;
            }
            catch (Exception ex)
            {
                _selection?.TrySetException(new IOException("Android konnte die Dateiauswahl nicht öffnen.", ex));
            }
        }
        _selection?.TrySetResult(null);
        Finish();
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);
        if (requestCode != RequestCode) return;

        try
        {
            if (resultCode != Result.Ok || data?.Data is not { } uri)
            {
                _selection?.TrySetResult(null);
                return;
            }

            var flags = data.Flags & (ActivityFlags.GrantReadUriPermission | ActivityFlags.GrantWriteUriPermission);
            if (uri.Scheme != "content" || (flags & ActivityFlags.GrantReadUriPermission) == 0 || ContentResolver is not { } resolver)
                throw new IOException("Die ausgewählte Datei ist nicht lesbar.");
            resolver.TakePersistableUriPermission(uri, flags);
            _selection?.TrySetResult(uri.ToString());
        }
        catch (Exception ex)
        {
            _selection?.TrySetException(new IOException("Der Zugriff auf die Sync-Datei konnte nicht dauerhaft gespeichert werden.", ex));
        }
        finally { Finish(); }
    }
}
