using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.ViewModels;
using Xunit;

namespace PasswordPhraseProducer.Updates.Tests;

public class TotpEntryGroupTests
{
    [Fact]
    public void GroupsByTrimmedCategoryAndSortsByIssuerThenAccount()
    {
        var first = Item(" Arbeit ", "Bank", "anna");
        var last = Item("Arbeit", "Mail", "alex");
        var second = Item("arbeit", "bank", "ben");
        var legacy = Item("  ", "Shop", "alex");

        var groups = TotpEntryGroup.Create([last, second, legacy, first]);

        Assert.Equal(["Allgemein", "Arbeit"], groups.Select(group => group.Category));
        Assert.Same(legacy, Assert.Single(groups[0]));
        Assert.Equal([first, second, last], groups[1]);
    }

    [Theory]
    [InlineData("  ARBEIT ", 2)]
    [InlineData("ank", 1)]
    [InlineData("BEN@", 1)]
    [InlineData("allgemein", 1)]
    [InlineData("  ", 3)]
    [InlineData("123 456", 0)]
    [InlineData("nicht vorhanden", 0)]
    public void SearchesOnlyCategoryIssuerAndAccount(string query, int count)
    {
        var groups = TotpEntryGroup.Create([
            Item("Arbeit", "Bank", "anna"),
            Item("Arbeit", "Mail", "ben@example.org"),
            Item("", "Shop", "anna")
        ]);

        var results = TotpEntryGroup.Filter(groups, query, string.Empty);

        Assert.Equal(count, results.Sum(group => group.Count));
        Assert.All(results, group => Assert.NotEmpty(group));
    }

    [Fact]
    public void CategoryFilterAndSearchKeepTheSameLiveItemsAndLeaveHiddenEntriesIntact()
    {
        var work = Item("Arbeit", "Bank", "anna");
        var home = Item("Privat", "Bank", "anna");
        var groups = TotpEntryGroup.Create([work, home, Item("Arbeit", "Mail", "ben")]);

        var result = Assert.Single(TotpEntryGroup.Filter(groups, "ANNA", "arbeit"));
        Assert.Same(work, Assert.Single(result));
        work.Code = "987 654";
        Assert.Equal(work.Code, result[0].Code);
        Assert.Empty(TotpEntryGroup.Filter(groups, "Arbeit", "Privat"));

        Assert.Same(groups, TotpEntryGroup.Filter(groups, "", ""));
        Assert.Same(home, Assert.Single(groups[1]));
        Assert.Equal(new byte[] { 1, 2, 3 }, home.Entry.Secret);
    }

    private static TotpViewModelItem Item(string category, string issuer, string account)
        => new(new TotpEntry
        {
            Category = category,
            Issuer = issuer,
            AccountName = account,
            Secret = [1, 2, 3]
        }) { Code = "123 456" };
}
