using PasswordPhraseProducer.Updates;

namespace Password_Phrase_Producer.Services.DeviceSync;

/// <summary>Serializes a sync or backup with the owning service's normal editor operations.</summary>
internal sealed class VaultStateStore(
    VaultKind kind, SemaphoreSlim gate, Func<long> generation, Action ensureUnlocked,
    Func<CancellationToken, bool, Task<VaultState>> load, Func<VaultState, CancellationToken, Task> save,
    Action notify)
{
    internal Task<VaultState> GetStateAsync(CancellationToken token) =>
        AccessAsync(null, token);

    internal Task SaveStateAsync(VaultState state, string expectedFingerprint, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentException.ThrowIfNullOrEmpty(expectedFingerprint);
        var replacement = state.Clone();
        replacement.Validate();
        if (replacement.Kind != kind) throw new InvalidDataException("Der Tresortyp stimmt nicht überein.");
        return AccessAsync(current =>
        {
            if (current.Fingerprint() != expectedFingerprint)
                throw new InvalidOperationException("Der Tresor wurde geändert. Bitte den Abgleich erneut starten.");
            return replacement;
        }, token);
    }

    internal Task ImportAsync(VaultState incoming, CancellationToken token) =>
        AccessAsync(current =>
        {
            var preview = MergeEngine.Compare([current], [incoming], Guid.NewGuid(), DateTimeOffset.UtcNow, SyncIdentity.LocalId);
            if (!preview.Complete)
                throw new InvalidOperationException("Die Sicherung enthält Konflikte. Bitte im Gesamtimport prüfen.");
            return preview.Vaults.Single();
        }, token);

    private async Task<VaultState> AccessAsync(Func<VaultState, VaultState>? replace, CancellationToken token)
    {
        using var operation = AppDataOperations.Shared.BeginOperation();
        try
        {
            var started = generation();
            CheckSession();
            // A local editor must not read the previous file while this replacement is staged.
            // The same transaction may read and write a vault several times before commit.
            var staged = SyncTransaction.IsStaging;
            if (staged) await SyncTransaction.HoldAsync(gate, token).ConfigureAwait(false);
            else await gate.WaitAsync(token).ConfigureAwait(false);
            VaultState state;
            try
            {
                CheckSession();
                // load always returns an independent snapshot. Never cache it on a long-lived service.
                state = await load(token, replace == null).ConfigureAwait(false);
                CheckSession();
                if (replace != null)
                {
                    state = replace(state);
                    CheckSession();
                    await save(state, token).ConfigureAwait(false);
                }
            }
            finally
            {
                if (!staged) gate.Release();
            }

            if (replace != null) SyncTransaction.AfterCommit(notify);
            return state;

            void CheckSession()
            {
                token.ThrowIfCancellationRequested();
                ensureUnlocked();
                if (generation() != started) throw new OperationCanceledException("Der Tresor wurde gesperrt.");
            }
        }
        catch
        {
            operation.Failed();
            throw;
        }
    }
}
