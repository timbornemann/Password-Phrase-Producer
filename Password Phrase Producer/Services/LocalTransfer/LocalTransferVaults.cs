using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Vault;

namespace Password_Phrase_Producer.Services.LocalTransfer;

internal sealed record LocalBackupContents(bool PasswordVault, bool DataVault, bool Authenticator);

internal sealed record LocalTransferInput(string? Password, bool UseBiometrics = false);

internal interface ILocalTransferProgress
{
    void ShowBusy(string message, bool canCancel = true);
    void ShowStep(string vaultName, int step, int total);
    void ClearStep();
    Task<LocalTransferInput> PromptAsync(bool setup, bool allowBiometrics, string? error, CancellationToken token);
}

internal sealed class LocalTransferVaults(PasswordVaultService passwords, DataVaultService data,
    TotpEncryptionService authenticator, IUnlockAttemptGate attempts, IBiometricAuthenticationService biometrics)
    : IDisposable
{
    private sealed record Vault(ProtectedAccess Access, string Name, bool Configured,
        Func<bool> IsUnlocked, Action Lock, Func<Task<bool>> HasBiometricKey,
        Func<string, CancellationToken, Task<bool>> Unlock, Func<CancellationToken, Task<BiometricAuthOutcome?>> UnlockBiometric,
        Func<string, CancellationToken, Task> Create);

    private readonly List<Vault> _required = [];
    private readonly List<(Vault Vault, string Password)> _pending = [];
    private bool? _biometricsAvailable;

    internal async Task<LocalBackupContents> ConfiguredAsync(CancellationToken token) =>
        new(passwords.IsUnlocked || await passwords.HasMasterPasswordAsync(token),
            data.IsUnlocked || await data.HasMasterPasswordAsync(token),
            authenticator.IsUnlocked || await authenticator.HasPasswordAsync());

    internal async Task PrepareAsync(LocalBackupContents? incoming, ILocalTransferProgress progress,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        progress.ShowBusy("Prüfe lokale Tresore …");
        if (incoming?.PasswordVault != false && !passwords.IsUnlocked)
            _required.Add(new(ProtectedAccess.PasswordVault, "Passwort-Tresor",
                await passwords.HasMasterPasswordAsync(token), () => passwords.IsUnlocked, passwords.Lock,
                () => passwords.HasBiometricKeyAsync(token), passwords.UnlockAsync,
                passwords.TryUnlockWithStoredKeyDetailedAsync,
                (password, ct) => passwords.SetMasterPasswordAsync(password, false, ct)));
        if (incoming?.DataVault != false && !data.IsUnlocked)
            _required.Add(new(ProtectedAccess.DataVault, "Datentresor",
                await data.HasMasterPasswordAsync(token), () => data.IsUnlocked, data.Lock,
                () => data.HasBiometricKeyAsync(token), data.UnlockAsync,
                data.TryUnlockWithStoredKeyDetailedAsync,
                (password, ct) => data.SetMasterPasswordAsync(password, false, ct)));
        if (incoming?.Authenticator != false && !authenticator.IsUnlocked)
            _required.Add(new(ProtectedAccess.Authenticator, "Authenticator",
                await authenticator.HasPasswordAsync(), () => authenticator.IsUnlocked, authenticator.Lock,
                authenticator.HasBiometricKeyAsync, (password, _) => authenticator.UnlockWithPasswordAsync(password),
                authenticator.UnlockWithBiometricsDetailedAsync, (password, _) => authenticator.SetupPasswordAsync(password)));

        if (incoming is null)
        {
            _required.RemoveAll(vault => !vault.Configured);
            if (_required.Count == 0 && !passwords.IsUnlocked && !data.IsUnlocked && !authenticator.IsUnlocked)
                throw new InvalidOperationException("Richte zuerst mindestens einen Tresor ein.");
        }

        for (var index = 0; index < _required.Count; index++)
        {
            token.ThrowIfCancellationRequested();
            var vault = _required[index];
            progress.ShowStep(vault.Name, index + 1, _required.Count);
            if (vault.Configured)
                await UnlockAsync(vault, progress, token);
            else
            {
                var input = await progress.PromptAsync(true, false, null, token);
                _pending.Add((vault, input.Password!));
            }
        }
        token.ThrowIfCancellationRequested();
        progress.ClearStep();
    }

    private async Task UnlockAsync(Vault vault, ILocalTransferProgress progress, CancellationToken token)
    {
        progress.ShowBusy("Prüfe Entsperroptionen …");
        var status = await attempts.GetStatusAsync(vault.Access);
        var hasBiometrics = status.CanUseBiometrics && await CanUseBiometricsAsync(vault, token);
        string? error = null;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            if (status.LockedUntil is { } until)
                throw new InvalidOperationException($"{vault.Name} ist bis {until.ToLocalTime():g} gesperrt. " +
                    "Danach kannst du den Abgleich erneut starten.");

            var allowBiometrics = hasBiometrics && status.CanUseBiometrics;
            var input = await progress.PromptAsync(false, allowBiometrics, error, token);
            token.ThrowIfCancellationRequested();
            var useBiometrics = input.UseBiometrics && allowBiometrics;
            progress.ShowBusy(useBiometrics ? "Warte auf Bestätigung …" : "Prüfe Passwort …");
            // Await the real operation even on cancellation so no late unlock can outlive Dispose.
            var outcome = useBiometrics ? await vault.UnlockBiometric(token) : null;
            var unlocked = useBiometrics
                ? outcome is null
                : await Task.Run(() => vault.Unlock(input.Password!, token), token);
            token.ThrowIfCancellationRequested();
            if (unlocked && vault.IsUnlocked()) return;

            status = await attempts.GetStatusAsync(vault.Access);
            // An obsolete key can only be renewed inside its vault. Keep this
            // transfer on the same step, with the local password still available.
            if (useBiometrics)
                hasBiometrics = outcome != BiometricAuthOutcome.RequiresEnrollment &&
                    status.CanUseBiometrics && await CanUseBiometricsAsync(vault, token);
            var remaining = status.PasswordAttemptsRemaining == 1
                ? "Noch ein Versuch."
                : $"Noch {status.PasswordAttemptsRemaining} Versuche.";
            error = useBiometrics
                ? outcome == BiometricAuthOutcome.RequiresEnrollment
                    ? $"Die Biometrie-Freigabe ist ungültig. Verwende dein lokales Passwort. {remaining}"
                    : $"Entsperrung nicht abgeschlossen. Du kannst dein Passwort verwenden. {remaining}"
                : $"Passwort falsch. {remaining}";
        }
    }

    private async Task<bool> CanUseBiometricsAsync(Vault vault, CancellationToken token)
    {
        try
        {
            return await vault.HasBiometricKey() &&
                (_biometricsAvailable ??= await biometrics.IsAvailableAsync(token));
        }
        catch (Exception) when (!token.IsCancellationRequested)
        {
            // A device or key-store failure must still allow password entry.
            return false;
        }
    }

    // Called inside the local transaction after the agreed result has been checked.
    internal async Task CreateMissingAsync(CancellationToken token)
    {
        foreach (var (vault, password) in _pending)
        {
            token.ThrowIfCancellationRequested();
            await vault.Create(password, token).ConfigureAwait(false);
        }
        _pending.Clear();
    }

    public void Dispose()
    {
        _pending.Clear();
        foreach (var vault in _required)
            if (vault.IsUnlocked()) vault.Lock();
        _required.Clear();
    }
}
