using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.Security;
using Password_Phrase_Producer.Services.Storage;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class VaultStateCodecTests
{
    [Theory]
    [InlineData(VaultKind.Password, """{"password":"current","previousPassword":"previous"}""")]
    [InlineData(VaultKind.Data, """{"freeText":"legacy data"}""")]
    [InlineData(VaultKind.Authenticator, """{"issuer":"legacy otp","secret":"AQID"}""")]
    public void MissingIdentifiersAreStablePerBackupAndSlotAndMissingDatesAreUnknown(VaultKind kind, string entry)
    {
        var source = RandomNumberGenerator.GetBytes(32);
        var bytes = Encoding.UTF8.GetBytes($$"""{"entries":[{{entry}},{{entry}}]}""");
        var first = VaultStateCodec.Read(bytes, kind, out var migrated, legacySource: source);
        Assert.True(migrated);
        var second = VaultStateCodec.Read(bytes, kind, out _, legacySource: source);
        Assert.Equal(2, first.Items.Count);
        Assert.All(first.Items.Values, row =>
        {
            Assert.NotEqual(Guid.Empty, row.Id);
            Assert.Equal(DateTimeOffset.UnixEpoch, row.ModifiedAt);
        });
        Assert.Equal(first.Items.Keys, second.Items.Keys);
        Assert.Equal(first.Trash.Keys, second.Trash.Keys);
        if (kind == VaultKind.Password) Assert.Equal(2, first.Trash.Count);
        var persisted = VaultStateCodec.Read(VaultStateCodec.Write(first), kind, out migrated);
        Assert.False(migrated);
        Assert.Equal(first.Fingerprint(), persisted.Fingerprint());
    }

    [Theory]
    [InlineData(VaultKind.Password)]
    [InlineData(VaultKind.Data)]
    [InlineData(VaultKind.Authenticator)]
    public void NewShapeRejectsOldReadersOtherVaultsAmbiguousAndFutureFields(VaultKind kind)
    {
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        var bytes = VaultStateCodec.Write(new VaultState { Kind = kind });
        Assert.Throws<InvalidDataException>(() => PasswordVaultSnapshotCodec.Read(bytes, options));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<PasswordVaultSnapshotDto>(bytes, options));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<TotpSnapshotDto>(bytes, options));
        var wrongKind = kind == VaultKind.Password ? VaultKind.Data : VaultKind.Password;
        Assert.Throws<InvalidDataException>(() => VaultStateCodec.Read(bytes, wrongKind));

        var json = Encoding.UTF8.GetString(bytes);
        foreach (var broken in new[]
        {
            json.Replace("\"version\":7", "\"version\":8"),
            json.Insert(1, "\"entries\":[],"),
            json.Insert(1, "\"items\":{},"),
            json.Insert(1, "\"newField\":42,"),
            """{"entries":[{"newField":42}]}""",
            """{"entries":[],"metadata":{"unexpected":"field"}}""",
            """{"entries":[{}],"entries":[]}"""
        }) Assert.Throws<InvalidDataException>(() => VaultStateCodec.Read(Encoding.UTF8.GetBytes(broken), kind));
    }
}
