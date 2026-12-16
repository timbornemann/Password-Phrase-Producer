using System.Security.Cryptography;
using Password_Phrase_Producer.Services.Security;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class WindowsBiometricCipherTests
{
    [Fact]
    public void ReopeningNamedKeyDecryptsPreviousCiphertext()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = $"PPP-Temporary-Test-{Guid.NewGuid():N}";
        using var key = WindowsBiometricCipher.CreateKey(name, new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyUsage = CngKeyUsages.AllUsages
        });
        try
        {
            var data = RandomNumberGenerator.GetBytes(32);
            var ciphertext = WindowsBiometricCipher.Encrypt(name, data);
            Assert.Equal(64, ciphertext.Length);
            Assert.Equal(data, WindowsBiometricCipher.Decrypt(name, ciphertext));
            Assert.NotEqual(ciphertext, WindowsBiometricCipher.Encrypt(name, data));
        }
        finally { key.Delete(); }
    }
}
