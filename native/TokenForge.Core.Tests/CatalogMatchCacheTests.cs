static class CatalogMatchCacheTests
{
    public static void Run(Action<bool> check)
    {
        var cache = new CatalogMatchCache<string>(maxIds: 5);
        var pair = new[] { Guid.NewGuid(), Guid.NewGuid() };
        var triple = new[] { Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid() };
        int loads = 0;
        Guid[] LoadPair() { loads++; return pair; }

        check(cache.GetOrAdd("a", LoadPair) == pair);
        check(cache.GetOrAdd("b", () => triple) == triple);
        check(cache.GetOrAdd("a", LoadPair) == pair && loads == 1); // Exact fit.
        cache.GetOrAdd("c", LoadPair);
        check(cache.GetOrAdd("b", LoadPair) == triple && loads == 2); // Hits do not reorder FIFO.
        cache.GetOrAdd("full", () => new Guid[5]); // Must evict both b and c.
        cache.GetOrAdd("b", LoadPair);
        cache.GetOrAdd("c", LoadPair);
        check(loads == 4);

        var oversized = new Guid[6];
        check(cache.GetOrAdd("large", () => oversized) == oversized);
        check(cache.GetOrAdd("large", () => []) != oversized);
        cache.GetOrAdd("b", LoadPair);
        check(loads == 4); // Oversized result did not flush a useful entry.

        var empty = new CatalogMatchCache<int>();
        for (int i = 0; i < 65; i++)
            empty.GetOrAdd(i, () => []);
        check(empty.GetOrAdd(1, LoadPair).Length == 0);
        check(empty.GetOrAdd(0, LoadPair) == pair && loads == 5);
    }
}
