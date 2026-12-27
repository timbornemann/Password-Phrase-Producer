namespace Password_Phrase_Producer.Services.Security;

public static class BiometricUnlockFeedback
{
    public static string Message(BiometricAuthOutcome outcome, string password = "Tresorpasswort") => outcome switch
    {
        BiometricAuthOutcome.RequiresEnrollment => $"Die gespeicherte Biometrie-Freigabe ist ungültig. Verwende dein {password}.",
        BiometricAuthOutcome.Rejected => $"Biometrie nicht erkannt. Du kannst dein {password} verwenden.",
        BiometricAuthOutcome.Cancelled => $"Biometrie abgebrochen. Du kannst dein {password} verwenden.",
        BiometricAuthOutcome.LockedOut => $"Biometrie gesperrt. Verwende dein {password}, sobald die Anmeldung möglich ist.",
        BiometricAuthOutcome.TimedOut => $"Zeit für die Biometrie abgelaufen. Versuche es erneut oder verwende dein {password}.",
        BiometricAuthOutcome.Interrupted => $"Die Biometrie wurde unterbrochen. Versuche es erneut oder verwende dein {password}.",
        _ => $"Biometrie derzeit nicht verfügbar. Verwende dein {password} oder versuche es später erneut."
    };
}
