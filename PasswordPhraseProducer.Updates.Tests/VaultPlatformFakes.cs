// OS/UI boundaries for exercising the production vault and synchronization services without MAUI.
namespace Microsoft.Maui.Storage { }

namespace Microsoft.Maui.ApplicationModel
{
    internal static class MainThread
    {
        public static bool IsMainThread => true;
        public static void BeginInvokeOnMainThread(Action action) => action();
    }
}

namespace Microsoft.Maui.Controls
{
    internal static class MessagingCenter
    {
        public static void Send<T>(T sender, string message) { }
    }
    internal sealed class Application
    {
        public static Application Current { get; } = new();
        public Page MainPage { get; } = new();
    }
    internal sealed class Page
    {
        public Task DisplayAlert(string title, string message, string accept) => Task.CompletedTask;
    }
}

namespace PasswordPhraseProducer.Updates.Tests
{
    internal static class FileSystem
    {
        public static string AppDataDirectory { get; set; } = Path.GetTempPath();
    }

    internal static class Preferences
    {
        public static Store Default { get; } = new();
        private static readonly Dictionary<string, object> Values = new();
        public static T Get<T>(string key, T fallback) => Values.TryGetValue(key, out var value) ? (T)value : fallback;
        public static void Set<T>(string key, T value) where T : notnull => Values[key] = value;
        public static void Remove(string key) => Values.Remove(key);
        public static void Clear() => Values.Clear();
        public sealed class Store
        {
            public T Get<T>(string key, T fallback) => Preferences.Get(key, fallback);
            public void Set<T>(string key, T value) where T : notnull => Preferences.Set(key, value);
            public void Remove(string key) => Preferences.Remove(key);
        }
    }
}
