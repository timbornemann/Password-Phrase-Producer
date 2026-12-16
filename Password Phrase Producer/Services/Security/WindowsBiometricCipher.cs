using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Password_Phrase_Producer.Services.Security;

[SupportedOSPlatform("windows")]
internal static class WindowsBiometricCipher
{
    private const int BlockLength = 16;

    public static CngKey CreateKey(string name, CngKeyCreationParameters parameters)
    {
        // Setting AesCng.KeySize after opening a named key discards the association
        // with that key. Set the length only when provisioning a new key.
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(256), CngPropertyOptions.None));
        return CngKey.Create(new CngAlgorithm("AES"), name, parameters);
    }

    private static AesCng Open(string name) =>
        new(name, CngProvider.MicrosoftSoftwareKeyStorageProvider)
        {
            Mode = CipherMode.CBC,
            Padding = PaddingMode.PKCS7
        };

    public static byte[] Encrypt(string name, byte[] data)
    {
        using var aes = Open(name);
        aes.GenerateIV();
        using var encryptor = aes.CreateEncryptor();
        var ciphertext = encryptor.TransformFinalBlock(data, 0, data.Length);
        return [.. aes.IV, .. ciphertext];
    }

    public static void ValidateCiphertext(byte[] data)
    {
        if (data.Length <= BlockLength || data.Length % BlockLength != 0)
            throw new ArgumentException("Ungültige Länge des biometrischen Schlüssels.", nameof(data));
    }

    public static byte[] Decrypt(string name, byte[] data)
    {
        ValidateCiphertext(data);
        using var aes = Open(name);
        aes.IV = data[..BlockLength];
        using var decryptor = aes.CreateDecryptor();
        return decryptor.TransformFinalBlock(data, BlockLength, data.Length - BlockLength);
    }
}
