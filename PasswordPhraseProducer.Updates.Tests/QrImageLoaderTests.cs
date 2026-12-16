using Password_Phrase_Producer.Services.Qr;
using SkiaSharp;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class QrImageLoaderTests
{
    [Fact]
    public void LoadsOrdinaryImage()
    {
        using var bitmap = new SKBitmap(32, 32);
        bitmap.Erase(SKColors.White);
        bitmap.SetPixel(4, 4, SKColors.Black);
        using var encoded = bitmap.Encode(SKEncodedImageFormat.Png, 100);
        using var stream = new MemoryStream(encoded.ToArray());

        var image = QrImageLoader.Load(stream);

        Assert.NotNull(image);
        Assert.Equal(32, image.Value.Width);
        Assert.Equal(32, image.Value.Height);
    }

    [Fact]
    public void DecodesTransparentQrCodeAfterLoadingPng()
    {
        const string payload = "ppp-test-qr-123";
        var matrix = new ZXing.QrCode.QRCodeWriter().encode(payload, ZXing.BarcodeFormat.QR_CODE, 174, 174);
        using var bitmap = new SKBitmap(matrix.Width, matrix.Height);
        bitmap.Erase(SKColors.Transparent);
        for (var y = 0; y < matrix.Height; y++)
            for (var x = 0; x < matrix.Width; x++)
                if (matrix[x, y]) bitmap.SetPixel(x, y, SKColors.Black);

        using var encoded = bitmap.Encode(SKEncodedImageFormat.Png, 100);
        using var stream = new MemoryStream(encoded.ToArray());
        var image = QrImageLoader.Load(stream);

        Assert.NotNull(image);
        Assert.Equal(255, image.Value.Pixels[0]);
        Assert.Contains(payload, new QrCodeDecoder().DecodeImage(image.Value));
    }

    [Fact]
    public void ScalesLongImagesWithAspectRatioIntact()
    {
        using var bitmap = new SKBitmap(6000, 60);
        bitmap.Erase(SKColors.Black);
        using var encoded = bitmap.Encode(SKEncodedImageFormat.Png, 100);
        using var stream = new MemoryStream(encoded.ToArray());
        var image = QrImageLoader.Load(stream);

        Assert.NotNull(image);
        Assert.Equal(3000, image.Value.Width);
        Assert.Equal(30, image.Value.Height);
        Assert.Equal(0, image.Value.Pixels[^1]);
    }

    [Fact]
    public void RejectsEncodedImageAboveLimit()
    {
        using var stream = new MemoryStream(new byte[16 * 1024 * 1024 + 1]);

        Assert.Throws<InvalidDataException>(() => QrImageLoader.Load(stream));
    }
}
