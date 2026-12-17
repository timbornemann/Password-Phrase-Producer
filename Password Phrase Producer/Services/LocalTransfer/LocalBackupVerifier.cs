using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Storage;

namespace Password_Phrase_Producer.Services.LocalTransfer;

internal sealed record LocalBackupContents(bool PasswordVault, bool DataVault, bool Authenticator)
{
    internal string Description => string.Join(", ", new[]
    {
        PasswordVault ? "Passwort-Tresor" : null,
        DataVault ? "Datentresor" : null,
        Authenticator ? "Authenticator" : null
    }.Where(value => value is not null));
}

internal static class LocalBackupVerifier
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    internal static LocalBackupContents Verify(byte[] data, string phrase)
    {
        if (data.Length is < 1 or > BackupInput.MaxBytes)
            throw new InvalidDataException("Die Sicherung ist leer oder größer als 128 MiB.");
        var backup = JsonSerializer.Deserialize<FullBackupDto>(data, Options)
                     ?? throw new InvalidDataException("Ungültiges Gesamtbackup.");
        if (backup.Version != 3)
            throw new InvalidDataException("Die Prüfung erfordert ein Gesamtbackup der Version 3.");
        FullBackupIntegrity.Verify(backup, phrase, Options);

        if (backup.PasswordVault is not null)
            BackupInput.VerifyDecryptable(backup.PasswordVault, phrase, expectedVault: VaultKind.Password);
        if (backup.DataVault is not null)
            BackupInput.VerifyDecryptable(backup.DataVault, phrase, expectedVault: VaultKind.Data);
        if (backup.AuthenticatorEncrypted is not null)
            BackupInput.VerifyDecryptable(backup.AuthenticatorEncrypted, phrase, expectedVault: VaultKind.Authenticator);

        return new LocalBackupContents(backup.PasswordVault is not null, backup.DataVault is not null,
            backup.AuthenticatorEncrypted is not null);
    }
}
