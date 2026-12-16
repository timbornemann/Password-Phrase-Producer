using System.Collections.ObjectModel;

namespace Password_Phrase_Producer.ViewModels;

public sealed class TotpEntryGroup : ReadOnlyCollection<TotpViewModelItem>
{
    private TotpEntryGroup(string category, List<TotpViewModelItem> items) : base(items)
    {
        Category = category;
    }

    public string Category { get; }

    public static IReadOnlyList<TotpEntryGroup> Create(IEnumerable<TotpViewModelItem> entries)
    {
        var comparer = StringComparer.CurrentCultureIgnoreCase;
        return entries
            .GroupBy(item => item.Entry.DisplayCategory, comparer)
            .OrderBy(group => group.Key, comparer)
            .Select(group => new TotpEntryGroup(group.Key, group
                .OrderBy(item => item.Issuer, comparer)
                .ThenBy(item => item.AccountName, comparer)
                .ToList()))
            .ToList();
    }

    // Keep the live items so filtering never copies a secret or resets a countdown.
    public static IReadOnlyList<TotpEntryGroup> Filter(
        IReadOnlyList<TotpEntryGroup> groups, string? searchQuery, string? category)
    {
        var query = searchQuery?.Trim() ?? string.Empty;
        if (query.Length == 0 && string.IsNullOrEmpty(category)) return groups;

        const StringComparison comparison = StringComparison.CurrentCultureIgnoreCase;
        var result = new List<TotpEntryGroup>();
        foreach (var group in groups)
        {
            if (!string.IsNullOrEmpty(category) && !group.Category.Equals(category, comparison))
                continue;

            if (query.Length == 0 || group.Category.Contains(query, comparison))
            {
                result.Add(group);
                continue;
            }

            var matches = group.Where(item => item.Issuer.Contains(query, comparison)
                || item.AccountName.Contains(query, comparison)).ToList();
            if (matches.Count > 0) result.Add(new TotpEntryGroup(group.Category, matches));
        }
        return result;
    }
}
