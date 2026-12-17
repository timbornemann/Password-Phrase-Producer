using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Storage;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class DeviceBackupTests
{
    private const string Phrase = "synthetic example";
    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };

    [Fact]
    public async Task EntireBackupIsAuthenticatedAndDoesNotIncludeLocalKeysOrDecisions()
    {
        var account = VaultState.FromTotp([new() { Id = Guid.NewGuid(), Issuer = "Example Issuer", Secret = [1,2,3] }]);
        var old = new PasswordVaultEntryDto
        {
            Id = Guid.NewGuid(), Password = "example prior password", PendingPassword = "private draft",
            AuthenticatorEntryId = account.Items.Keys.Single(), BackupCodes = ["00001", "00002"]
        };
        var passwords = VaultState.FromPasswords(VaultKind.Password, [old]);
        old.Password = "new example password";
        old.PendingPassword = "";
        passwords.UpdatePasswords([old]);
        var data = VaultState.FromPasswords(VaultKind.Data, [new() { FreeText = "synthetic note" }]);
        var report = new SyncReport
        {
            OperationId = Guid.NewGuid(), HostDevice = Guid.NewGuid(), PeerDevice = Guid.NewGuid(),
            HostName = "Test Android", PeerName = "Test PC", Started = DateTimeOffset.UtcNow, Completed = true
        };
        var snapshot = new DeviceSnapshot { Vaults = [data, account, passwords] };
        snapshot.History.Reports.Add(report.OperationId, report);
        var bytes = DeviceBackup.Export(snapshot, Phrase);
        var json = Encoding.UTF8.GetString(bytes);
        foreach (var value in new[] { "example prior", "synthetic note", "Test Android", "Example Issuer",
            report.OperationId.ToString(), "private draft", "Pending", "PrivateKey" }) Assert.DoesNotContain(value, json);
        var restored = await Read(bytes);
        Assert.Equal(snapshot.Fingerprint(), restored.Fingerprint());
        var result = DeviceBackup.Compare(snapshot, restored, Guid.NewGuid(), DateTimeOffset.UtcNow, report.HostDevice,
            new Dictionary<string, MergeChoice>());
        Assert.Equal(snapshot.Fingerprint(), result.Fingerprint());
        Assert.Empty(result.Preview.Conflicts);
        await Assert.ThrowsAsync<InvalidDataException>(() => Read(bytes, "wrong passphrase"));
        foreach (var name in new[] { "vaults", "history", "salt" })
        {
            var tampered = JsonNode.Parse(bytes)!;
            var section = Convert.FromBase64String(tampered[name]!.GetValue<string>());
            section[^1] ^= 1;
            tampered[name] = Convert.ToBase64String(section);
            await Assert.ThrowsAsync<InvalidDataException>(() => Read(Encoding.UTF8.GetBytes(tampered.ToJsonString())));
        }
    }

    private static async Task<DeviceSnapshot> Read(byte[] file, string password = Phrase) =>
        (await DeviceBackup.ReadAsync(new MemoryStream(file), password,
            () => throw new InvalidOperationException("Unexpected legacy warning"), default))!;

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public async Task OldEncryptedBackupRequiresConsentForV2AndStabilizesIncompleteRows(int version)
    {
        var backup = new FullBackupDto
        {
            Version = version, PasswordVault = LegacySection("""{"entries":[{"password":"recovered","previousPassword":"older"}]}"""),
            DataVault = LegacySection("""{"entries":[{"freeText":"example"}]}"""),
            AuthenticatorEncrypted = LegacySection("""{"entries":[{"secret":"AQID","issuer":"sample"}]}""")
        };
        if (version == 3) FullBackupIntegrity.Seal(backup, Phrase, Options);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(backup, Options);
        if (version == 2)
            Assert.Null(await DeviceBackup.ReadAsync(new MemoryStream(bytes), Phrase, () => Task.FromResult(false), default));
        var prompts = 0;
        Task<DeviceSnapshot?> Import() => DeviceBackup.ReadAsync(new MemoryStream(bytes), Phrase, () =>
        {
            prompts++;
            return Task.FromResult(true);
        }, default);
        var first = (await Import())!;
        var second = (await Import())!;
        Assert.Equal(version == 2 ? 2 : 0, prompts);
        Assert.Equal(3, first.Vaults.Count);
        var p = first.Vaults.Single(s => s.Kind == VaultKind.Password);
        Assert.Equal("recovered", p.Passwords().Single().Password);
        Assert.Equal("older", p.Trash.Values.Single().Item.Password!.Password);
        var compared = DeviceBackup.Compare(first, second, Guid.NewGuid(), DateTimeOffset.UtcNow,
            Guid.NewGuid(), new Dictionary<string, MergeChoice>());
        Assert.Empty(compared.Preview.Conflicts);
        Assert.Equal(first.Fingerprint(), compared.Fingerprint());
    }

    private static PortableBackupDto LegacySection(string json)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(Phrase, salt, 10_000, HashAlgorithmName.SHA256, 32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var clear = Encoding.UTF8.GetBytes(json);
        var cipher = new byte[clear.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, clear, cipher, tag);
        return new()
        {
            Salt = Convert.ToBase64String(salt), Verifier = Convert.ToBase64String(SHA256.HashData(key)),
            Iterations = 10_000, CipherText = Convert.ToBase64String(nonce.Concat(cipher).Concat(tag).ToArray())
        };
    }

    [Fact]
    public void RestoreRequiresActualTargetKeepsAgeAndDoesNotReactivateUsedCodesOrDrafts()
    {
        var time = DateTimeOffset.UtcNow;
        var old = new PasswordVaultEntryDto
        {
            Id = Guid.NewGuid(), Password = "first", PendingPassword = "discard", Url = "https://old.example",
            PasswordChangedAt = time.AddYears(-1), ModifiedAt = time.AddDays(-1), BackupCodes = ["0001"],
            AuthenticatorEntryId = Guid.NewGuid()
        };
        var state = VaultState.FromPasswords(VaultKind.Password, [old]);
        var current = state.Passwords().Single();
        current.Password = "current";
        current.BackupCodeUses = [new(time, time)];
        current.PendingPassword = "new draft";
        current.ModifiedAt = time;
        current.PasswordChangedAt = time;
        current.Url = "https://new.example";
        state.UpdatePasswords([current]);
        var archive = Assert.Single(state.Trash.Values);
        var info = state.PrepareRestore(archive.Id, null, time.AddMinutes(1));
        Assert.Contains("https://old.example", info.AutofillTargets);
        Assert.True(info.DiscardsDraft);
        Assert.True(info.Unlinked);
        var restored = Assert.Single(state.Passwords());
        Assert.Null(restored.AuthenticatorEntryId);
        Assert.Equal("first", restored.Password);
        Assert.Equal(old.PasswordChangedAt, restored.PasswordChangedAt);
        Assert.Equal(time, restored.BackupCodeUses.Single()!.UsedAt);
        Assert.Empty(restored.PendingPassword);
        Assert.Equal(2, state.Trash.Count);
        Assert.Equal(ArchiveReason.Restored, state.Trash.Values.Single(a => a.Id != archive.Id).Reason);
    }

    [Fact]
    public void RestorePreviewOfDeletedLoginOnlyListsActualFields()
    {
        var entry = new PasswordVaultEntryDto { Id = Guid.NewGuid(), Label = "Example", Password = "test" };
        var state = VaultState.FromPasswords(VaultKind.Password, [entry]);
        entry.IsDeleted = true;
        state.UpdatePasswords([entry]);
        var preview = state.PrepareRestore(state.Trash.Keys.Single(), null, DateTimeOffset.UtcNow);
        Assert.True(preview.WasDeleted);
        Assert.Equal(2, preview.Differences.Length);
        Assert.DoesNotContain("Passwortentwurf", preview.Differences);
        Assert.DoesNotContain("Backup-Codes", preview.Differences);
        Assert.Empty(preview.AutofillTargets);
    }

    [Fact]
    public void PurgeCannotBeReversedByAnOldBackup()
    {
        var p = new PasswordVaultEntryDto { Id = Guid.NewGuid(), Password = "earlier value" };
        var state = VaultState.FromPasswords(VaultKind.Password, [p]);
        var earlier = state.Clone();
        p.IsDeleted = true;
        state.UpdatePasswords([p]);
        state.Purge(state.Trash.Keys.Single());
        var result = DeviceBackup.Compare(new DeviceSnapshot { Vaults = [state] },
            new DeviceSnapshot { Vaults = [earlier] }, Guid.NewGuid(), DateTimeOffset.UtcNow,
            Guid.NewGuid(), new Dictionary<string, MergeChoice>());
        Assert.Empty(result.Target.Vaults.Single().Trash);
        Assert.True(result.Target.Vaults.Single().Items.Values.Single().IsDeleted);
    }
}
