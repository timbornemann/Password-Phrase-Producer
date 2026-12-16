// OS/UI boundaries for exercising the production vault and synchronization services without MAUI.
namespace Microsoft.Maui.Storage { }

namespace Microsoft.Maui.ApplicationModel
{
    internal static class MainThread
    {
        public static bool IsMainThread => true;
        public static void BeginInvokeOnMainThread(Action action) => action();
        public static Task InvokeOnMainThreadAsync(Func<Task> action) => action();
        public static Action? BeforeClipboardWrite { get; set; }
        public static Task<T> InvokeOnMainThreadAsync<T>(Func<Task<T>> action)
        {
            BeforeClipboardWrite?.Invoke();
            return action();
        }
    }
}

namespace Microsoft.Maui.ApplicationModel.DataTransfer
{
    internal sealed class Clipboard
    {
        public static Clipboard Default { get; } = new();
        public string? Text { get; set; }
        public bool Accessible { get; set; } = true;
        public bool HasText => Accessible && Text != null;
        public Task<string?> GetTextAsync() => Task.FromResult(Text);
        public Task SetTextAsync(string? value) { Text = value; return Task.CompletedTask; }
    }
}

namespace Password_Phrase_Producer.Services
{
    internal static class ToastService
    {
        public static Task ShowAsync(string message) => Task.CompletedTask;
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
    using Password_Phrase_Producer.Services.Security;
    using Password_Phrase_Producer.Services.Storage;

    internal sealed class TransferBiometrics : IBiometricAuthenticationService
    {
        public bool Corrupt { get; set; }
        public bool Reject { get; set; }
        public Action? DuringPrompt { get; set; }
        public int Prompts { get; private set; }
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<bool> AuthenticateAsync(string reason, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<byte[]> EncryptAsync(byte[] data, CancellationToken ct = default) => Task.FromResult(data.ToArray());
        public Task<byte[]> DecryptAsync(byte[] data, CancellationToken ct = default)
        {
            Prompts++;
            DuringPrompt?.Invoke();
            if (Reject) throw new BiometricAuthenticationException(BiometricAuthOutcome.Rejected, "rejected");
            var result = data.ToArray();
            if (Corrupt) result[0] ^= 1;
            return Task.FromResult(result);
        }
    }

    internal sealed class MemorySyncFiles : ISyncFileService
    {
        private byte[]? _bytes;
        public int Accesses { get; private set; }
        public Action? BeforeWrite { get; set; }
        public Task<string?> PickAndPersistFileAsync() => Task.FromResult<string?>("shared");
        public Task<string?> CreateAndPersistFileAsync(string defaultName) => Task.FromResult<string?>("shared");
        public Task<Stream> OpenReadAsync(string path)
        {
            Accesses++;
            return Task.FromResult<Stream>(new MemoryStream(_bytes ?? throw new IOException("offline")));
        }
        public Task WriteAllBytesAsync(string path, byte[] contents, CancellationToken cancellationToken = default)
        {
            Accesses++;
            BeforeWrite?.Invoke();
            _bytes = contents.ToArray();
            return Task.CompletedTask;
        }
        public Task<bool> ExistsAsync(string path) { Accesses++; return Task.FromResult(_bytes is not null); }
        public string GetDisplayName(string path) => path;
    }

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
