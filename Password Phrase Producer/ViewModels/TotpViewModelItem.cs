using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Microsoft.Maui.ApplicationModel;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.ViewModels;

public class TotpViewModelItem : INotifyPropertyChanged
{
    private string _code = "--- ---";
    private int _remainingSeconds;
    private bool _isCopyFeedbackActive;
    private int _copyFeedbackToken;

    public TotpEntry Entry { get; }

    public event PropertyChangedEventHandler? PropertyChanged;

    public TotpViewModelItem(TotpEntry entry)
    {
        Entry = entry;
    }

    public string Issuer => Entry.Issuer ?? string.Empty;
    public string AccountName => Entry.AccountName ?? string.Empty;

    public string Code
    {
        get => _code;
        set { if (_code != value) { _code = value; OnPropertyChanged(); } }
    }

    public bool IsCopyFeedbackActive
    {
        get => _isCopyFeedbackActive;
        set { if (_isCopyFeedbackActive != value) { _isCopyFeedbackActive = value; OnPropertyChanged(); } }
    }

    public int CopyFeedbackToken => _copyFeedbackToken;

    public int NextCopyFeedbackToken()
        => Interlocked.Increment(ref _copyFeedbackToken);

    public void ClearSensitiveData()
    {
        if (Entry.Secret is { } secret)
        {
            CryptographicOperations.ZeroMemory(secret);
            Entry.Secret = null;
        }
        Code = "--- ---";
        RemainingSeconds = 0;
        NextCopyFeedbackToken();
        IsCopyFeedbackActive = false;
    }

    public int RemainingSeconds
    {
        get => _remainingSeconds;
        set
        {
            if (_remainingSeconds == value) return;
            _remainingSeconds = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(RemainingText));
            OnPropertyChanged(nameof(Progress));
        }
    }

    public string RemainingText => RemainingSeconds > 0 ? $"{RemainingSeconds} s" : string.Empty;
    public double Progress => Entry.Period > 0 ? (double)RemainingSeconds / Entry.Period : 0;

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        if (MainThread.IsMainThread)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }
        else
        {
            MainThread.BeginInvokeOnMainThread(() =>
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
            });
        }
    }
}
