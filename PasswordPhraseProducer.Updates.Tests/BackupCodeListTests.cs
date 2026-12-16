using Password_Phrase_Producer.Models;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class BackupCodeListTests
{
    [Fact]
    public void EmptyAndLegacyInputsAreOptional()
    {
        Assert.Empty(BackupCodeList.Normalize(null));
        Assert.Empty(BackupCodeList.ParseLines(null));
        Assert.Empty(BackupCodeList.ParseLines("  \r\n\t \n"));
        Assert.Empty(new PasswordVaultEntryDto().ToModel().BackupCodes);
    }

    [Fact]
    public void PasteKeepsOrderCaseLeadingZerosAndInternalSeparators()
    {
        var pasted = BackupCodeList.ParseLines("  0000-xy \r\n0000-XY\n\r\n 01 02 03\r0000-xy\n");
        Assert.Equal(new[] { "0000-xy", "0000-XY", "01 02 03" }, pasted);
    }

    [Fact]
    public void OneHundredCodesAreAllowedAndLargerBatchesAreRejectedWithoutTruncation()
    {
        var batch = Enumerable.Range(1, BackupCodeList.MaxCount).Select(n => $"sample-{n}").ToArray();
        Assert.Equal(batch, BackupCodeList.ParseLines(string.Join("\n", batch)));
        Assert.Throws<InvalidDataException>(() => BackupCodeList.Normalize(batch.Append("one more")));
        var longest = new string('a', BackupCodeList.MaxLength);
        Assert.Equal(longest, Assert.Single(BackupCodeList.Normalize([longest])));
        Assert.Throws<InvalidDataException>(() => BackupCodeList.Normalize([longest + "x"]));
    }

    [Fact]
    public void InvalidSingleCodeDoesNotAppearInErrorMessage()
    {
        var error = Assert.Throws<InvalidDataException>(() => BackupCodeList.Normalize(["example\nunexpected"]));
        Assert.DoesNotContain("example", error.Message);
        Assert.DoesNotContain("unexpected", error.Message);
    }
}
