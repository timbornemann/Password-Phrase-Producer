using System;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Views;

namespace Password_Phrase_Producer
{
    [Activity(Theme = "@style/Maui.SplashTheme", MainLauncher = true, LaunchMode = LaunchMode.SingleTop, ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode | ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
    public class MainActivity : MauiAppCompatActivity
    {
        public static MainActivity? Current { get; private set; }

        public event EventHandler<ActivityResultEventArgs>? ActivityResult;

        protected override void OnCreate(Bundle? savedInstanceState)
        {
            Platforms.Android.Services.AndroidUpdateInstaller.RecoverInterruptedSessions();
            base.OnCreate(savedInstanceState);
            Window?.SetFlags(WindowManagerFlags.Secure, WindowManagerFlags.Secure);
            if (OperatingSystem.IsAndroidVersionAtLeast(26) && Window is { } window)
                window.DecorView.ImportantForAutofill = ImportantForAutofill.NoExcludeDescendants;
            Current = this;
        }

        protected override void OnDestroy()
        {
            if (ReferenceEquals(Current, this))
            {
                (Microsoft.Maui.Controls.Application.Current as App)?.EnterBackground();
                Current = null;
            }

            base.OnDestroy();
        }

        protected override void OnResume()
        {
            base.OnResume();
            Platforms.Android.Services.AndroidUpdateInstaller.OnActivityResumed();
            // A new activity in an existing process receives OnResume even
            // when MAUI sends neither Application.OnStart nor OnResume.
            if (ReferenceEquals(Current, this))
                (Microsoft.Maui.Controls.Application.Current as App)?.EnterForeground();
        }

        protected override void OnUserLeaveHint()
        {
            // HOME followed by an immediate return can skip OnStop entirely.
            // A permission sheet or biometric prompt alone must not end a session.
            if (ReferenceEquals(Current, this))
                (Microsoft.Maui.Controls.Application.Current as App)?.EnterBackground();
            base.OnUserLeaveHint();
        }

        protected override void OnStop()
        {
            if (ReferenceEquals(Current, this))
                (Microsoft.Maui.Controls.Application.Current as App)?.EnterBackground();
            base.OnStop();
        }

        protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
        {
#pragma warning disable CA1416
            base.OnActivityResult(requestCode, resultCode, data);
#pragma warning restore CA1416
            ActivityResult?.Invoke(this, new ActivityResultEventArgs(requestCode, resultCode, data));
        }
    }

    public sealed class ActivityResultEventArgs : EventArgs
    {
        public ActivityResultEventArgs(int requestCode, Result resultCode, Intent? data)
        {
            RequestCode = requestCode;
            ResultCode = resultCode;
            Data = data;
        }

        public int RequestCode { get; }

        public Result ResultCode { get; }

        public Intent? Data { get; }
    }
}
