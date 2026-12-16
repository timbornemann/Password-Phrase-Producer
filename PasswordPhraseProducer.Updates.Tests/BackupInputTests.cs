using System.Security.Cryptography;
using System.Text;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Storage;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class BackupInputTests
{
    [Fact]
    public async Task RejectsOversizedBackupBeforeParsing()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("{\"too\":\"large\"}"));
        await Assert.ThrowsAsync<InvalidDataException>(() => BackupInput.ReadJsonAsync(stream, maxBytes: 8));
    }

    [Fact]
    public void RejectsUnboundedKdfWorkBeforeDerivation()
    {
        var backup = new PortableBackupDto { Iterations = int.MaxValue };
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(backup, "password"));
    }

    [Fact]
    public void MissingBackupMetadataReportsInvalidData()
    {
        var backup = new PortableBackupDto { Iterations = 200_000, Salt = null! };
        Assert.Throws<InvalidDataException>(() => BackupInput.Validate(backup));
    }

    [Theory]
    [InlineData("{\"entries\":[null]}")]
    [InlineData("{\"schemaVersion\":99,\"entries\":[]}")]
    [InlineData("{\"schemaVersion\":2,\"entries\":{\"items\":[false]}}")]
    public void PreflightRejectsUnsupportedSchemasAndInvalidEntries(string json)
    {
        var backup = EncryptSnapshot("backup password", json);
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(backup, "backup password"));
    }

    [Fact]
    public void OnlyThePasswordVaultAcceptsBackupCodeAndAuthenticatorLinkSnapshots()
    {
        const string password = "backup password";
        var backup = EncryptSnapshot(password, """{"schemaVersion":3,"entries":{"items":[{"backupCodes":["000 123"]}]}}""");
        BackupInput.VerifyDecryptable(backup, password, passwordVault: true);
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(backup, password));
        var linked = EncryptSnapshot(password, """{"schemaVersion":4,"entries":{"items":[{"authenticatorEntryId":"a6e90282-4c1c-4c34-8606-d448220330b6"}]}}""");
        BackupInput.VerifyDecryptable(linked, password, passwordVault: true);
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(linked, password));
        var tracked = EncryptSnapshot(password, """{"schemaVersion":5,"entries":{"items":[{"backupCodesReplacedAt":"2026-01-01T10:00:00Z"}]}}""");
        BackupInput.VerifyDecryptable(tracked, password, passwordVault: true);
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(tracked, password));
        var autofill = EncryptSnapshot(password, """{"schemaVersion":6,"entries":{"items":[{"additionalWebsites":["https://example.org"]}]}}""");
        BackupInput.VerifyDecryptable(autofill, password, passwordVault: true);
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(autofill, password));
        var unknown = EncryptSnapshot(password, """{"schemaVersion":7,"entries":{"items":[]}}""");
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(unknown, password, passwordVault: true));
    }

    [Fact]
    public void PreflightVerifiesPasswordCipherAndSnapshot()
    {
        const string password = "backup password";
        var backup = EncryptSnapshot(password, "{\"entries\":[]}");
        BackupInput.VerifyDecryptable(backup, password);
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(backup, password,
            _ => throw new InvalidDataException("Malformed entry")));
        Assert.Throws<InvalidDataException>(() => BackupInput.VerifyDecryptable(backup, "wrong password"));
        var tampered = Convert.FromBase64String(backup.CipherText);
        tampered[^1] ^= 1;
        backup.CipherText = Convert.ToBase64String(tampered);
        Assert.ThrowsAny<CryptographicException>(() => BackupInput.VerifyDecryptable(backup, password));
    }

    private static PortableBackupDto EncryptSnapshot(string password, string json)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, 200_000, HashAlgorithmName.SHA256, 32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = Encoding.UTF8.GetBytes(json);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, plaintext, cipher, tag);
        var backup = new PortableBackupDto
        {
            Salt = Convert.ToBase64String(salt),
            Verifier = Convert.ToBase64String(SHA256.HashData(key)),
            Iterations = 200_000,
            CipherText = Convert.ToBase64String(nonce.Concat(cipher).Concat(tag).ToArray())
        };

        CryptographicOperations.ZeroMemory(key);
        return backup;
    }
}
