using System.Globalization;
using System.Text;
using TokenForge.Core;

internal static class CatalogSearchTable
{
    public static void Write(PublishedCatalogCompactResult result, bool trusted, int page, int pageSize)
    {
        string trust = trusted ? "manifest verified" : "caller-labelled";
        Console.WriteLine($"Catalog {result.CatalogRevision}  ({trust})");
        if (result.Count == 0)
        {
            Console.WriteLine("No matches in the selected partitions.");
            return;
        }

        int pages = 1 + (result.Count - 1) / pageSize;
        if (page > pages)
        {
            Console.WriteLine($"Page {page} is empty. Last page: --page {pages} ({result.Count} total).");
            return;
        }

        Console.WriteLine($"Page {page} of {pages}  |  {result.Count} total");
        Console.WriteLine($"{"AppId",-36}  {"Partition",-11}  Matched names");
        foreach (var row in result.Applications)
            Console.WriteLine($"{row.AppId:D}  {row.Partition,-11}  {DisplayNames(row.MatchedNames)}");

        if (page < pages)
            Console.WriteLine($"Next: --page {page + 1}  (keep the same filters and page size)");
    }

    // A catalog label must never inject terminal controls or create another result row.
    private static string DisplayNames(IReadOnlyList<string> names)
    {
        const int maxLength = 80;
        var text = new StringBuilder();
        foreach (string name in names)
        {
            if (string.IsNullOrWhiteSpace(name)) continue;
            if (text.Length > 0)
            {
                if (text.Length + 3 >= maxLength) return text.Append('…').ToString();
                text.Append(" | ");
            }
            foreach (var rune in name.EnumerateRunes())
            {
                if (text.Length + rune.Utf16SequenceLength > maxLength)
                    return text.Append('…').ToString();
                if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                    or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                    text.Append('�');
                else
                    text.Append(rune.ToString());
            }
        }
        return text.Length == 0 ? "(no name)" : text.ToString();
    }
}
