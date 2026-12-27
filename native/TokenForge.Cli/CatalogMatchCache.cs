// A Guid occupies 16 bytes. Bound the retained ID payload to 16 MiB by default.
// The independent filter limit also covers searches with no matches.
internal sealed class CatalogMatchCache<TKey>(int maxIds = 1_048_576) where TKey : notnull
{
    private const int MaxFilters = 64;
    private readonly Dictionary<TKey, Guid[]> matches = new();
    private readonly Queue<TKey> insertionOrder = new();
    private int retainedIds;

    public Guid[] GetOrAdd(TKey key, Func<Guid[]> search)
    {
        if (matches.TryGetValue(key, out var ids))
            return ids;

        ids = search();
        if (ids.Length > maxIds)
            return ids;

        while (matches.Count == MaxFilters || ids.Length > maxIds - retainedIds)
        {
            var oldest = insertionOrder.Dequeue();
            retainedIds -= matches[oldest].Length;
            matches.Remove(oldest);
        }
        matches.Add(key, ids);
        insertionOrder.Enqueue(key);
        retainedIds += ids.Length;
        return ids;
    }
}
