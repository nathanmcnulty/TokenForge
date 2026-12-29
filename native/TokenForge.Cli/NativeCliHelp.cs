internal static class NativeCliHelp
{
    private const string Overview = """
        TokenForge
          tokenforge catalog --help     Offline published catalog search, exact lookup, and MCP
          tokenforge --version          Version and runtime information

        Other commands
          tokenforge storage snapshot --help   Create a private SQLite snapshot
          refresh plan/validate/capture/status/project
          admin explain/check/acquire/evidence/packet
          passkey recover
          profile create/show/forget-key/inspect-vault
          login, status, doctor, logout
          scopes explain, token get/acquire, graph permissions
          research changes/snapshot/report/weekly/export-flows/backup/inspect-backup/restore-backup
          evidence import/update/export/plan/cohort/cohort-export/pending/checkpoint/validate
          flows import/export/plan/attempt/validate
          catalog import/update/export

        Start with getting-started.md for an offline catalog example. See README.md for other commands.
        Implicit authentication adapters require PowerShell 7.6+. Browser and software-passkey
        profile login, persisted profile token get/cache/renewal/storage, and explicit token
        acquire also have native paths.
        """;

    private const string Catalog = """
        Offline published catalog
          tokenforge catalog search --help   Search and filter application evidence
          tokenforge catalog get --help      Look up an exact application ID
          tokenforge catalog get-many --help Look up several exact application IDs
          tokenforge catalog get-scope-many --help Look up scope evidence for several exact pairs
          tokenforge catalog check --help    Validate a local snapshot and optional scope evidence
          tokenforge catalog mcp --help      Serve the local snapshot over MCP stdio

        Supply the directory containing applications.json, applications.non-verified.json,
        and applications.verified-evidence.json as --snapshot. Pass the source revision
        as --revision (40 hexadecimal characters). Supply --trusted-manifest PATH from
        an independently trusted source to verify the revision and all three files.
        Without a manifest, the revision is a caller-supplied label.
        """;

    private const string Search = """
        tokenforge catalog search --snapshot DIRECTORY --revision REVISION
          [--id GUID] [--name TEXT] [--resource GUID] [--scope SCOPE]...
          [--trusted-manifest PATH] [--tenancy-evidence VALUE] [--include-non-verified] [--json | --table]
          [--projection full|compact] [--page-size N] [--page N | --offset N]

        Use --table for a readable page of IDs, partitions and matched names.
        Start at --page 1 and keep the filters and page size when changing pages.
        The table uses compact results and cannot be combined with --offset or --json.
        JSON remains the default. Searches verified entries by default. Use --include-non-verified
        to search both partitions. Repeated --scope values must match the same grant row.
        Name and grant filters must match the same claim. For other names and sources,
        run catalog get with the AppId and the same partition selection.
        Tenancy evidence describes ownership. Check SignInAudience separately.
        Tenancy evidence values are owner-outside-target-tenant,
        owner-not-outside-target-tenant, and unknown.
        Use --projection compact for candidate IDs, matched names and verification.
        Use --page-size 1–100 or --offset N to return a page in AppId order.
        The default page size is 25 with --page, --table or --offset.
        Reuse the same filters and pass NextOffset as --offset to continue.
        """;

    private const string Get = """
        tokenforge catalog get --snapshot DIRECTORY --revision REVISION --id GUID
          [--trusted-manifest PATH] [--include-non-verified] [--evidence-summary] [--json]

        Returns JSON. Looks up the exact application ID in verified entries by default.
        Use --include-non-verified to include the other partition.
        Compare names and sources in MatchingEvidence. Published grants do not establish consent.
        Use --evidence-summary to show snapshot trust and evidence availability.
        For scope evidence, also pass --resource GUID and one of the following inputs
          --public-scope-export PATH with a version 2 --trusted-manifest
          --private-scope-audit PATH with a version 3 --trusted-manifest
        """;

    private static readonly string GetMany = $$"""
        tokenforge catalog get-many --snapshot DIRECTORY --revision REVISION --id GUID [--id GUID]...
          [--trusted-manifest PATH] [--include-non-verified] [--json]

        Loads the snapshot once and looks up 1–{{NativePublishedCatalogCommand.MaxBatchIds}} application IDs.
        JSON Results preserve input order and duplicates. Each includes the requested
        AppId and the regular catalog get result, including empty results for misses.
        """;

    private static readonly string GetScopeMany = $$"""
        tokenforge catalog get-scope-many --snapshot DIRECTORY --revision REVISION
          --pair APP_GUID/RESOURCE_GUID [--pair APP_GUID/RESOURCE_GUID]...
          --trusted-manifest PATH (--public-scope-export PATH | --private-scope-audit PATH)
          [--include-non-verified] [--evidence-summary] [--json]

        Looks up 1–{{NativePublishedCatalogCommand.MaxBatchPairs}} exact application/resource pairs
        using one verified catalog and scope evidence load. Use a version 2 manifest
        for a public export or a version 3 manifest for a private audit.
        JSON Results preserve input order and duplicates. Each item includes AppId,
        ResourceId, and the same Result as the corresponding catalog get.
        """;

    private const string Mcp = """
        tokenforge catalog mcp --snapshot DIRECTORY --revision REVISION
          [--trusted-manifest PATH] [--authorized-client-id GUID] [--structured-catalog-results]
          [--public-scope-export PATH | --private-scope-audit PATH]
          [--batch-catalog-lookups] [--evidence-summary]

        Serves the snapshot offline over MCP stdio. An authorized client ID enables
        the configured-client handoff planning tool. To enable get_scope_evidence,
        supply a public export with a version 2 trusted manifest or a private audit
        with a version 3 trusted manifest.
        Use --structured-catalog-results with clients that consume structuredContent
        to omit the duplicate JSON text from catalog search and lookup results.
        Use --batch-catalog-lookups to expose get_applications for 1–25 known AppIds.
        With scope evidence loaded, that flag also enables get_scope_evidence_batch
        for 1–25 application/resource pairs.
        Use --evidence-summary to label trust and evidence availability in exact lookups.
        """;

    private const string Check = """
        tokenforge catalog check --snapshot DIRECTORY --revision REVISION
          [--trusted-manifest PATH] [--public-scope-export PATH | --private-scope-audit PATH] [--json]

        Checks the local snapshot without starting a server. Returns a JSON summary
        with the revision, application counts, manifest validation and scope evidence status.
        A public scope export requires a version 2 trusted manifest.
        A private scope audit requires a version 3 trusted manifest.
        """;

    private const string StorageSnapshot = """
        tokenforge storage snapshot --database SOURCE --output-path DESTINATION
          --domain scopes|flows|applications [--json]

        Creates a private snapshot of one SQLite store on Linux. Use a new destination
        path. Returns JSON with the snapshot size and SHA-256 digest.
        """;

    public static bool TryWrite(string[] args)
    {
        // Match whole invocations so help cannot consume a value from an operation.
        string? usage = args switch
        {
            ["catalog", "--help"] or ["help", "catalog"] => Catalog,
            ["catalog", "search", "--help"] or ["help", "catalog", "search"] => Search,
            ["catalog", "get", "--help"] or ["help", "catalog", "get"] => Get,
            ["catalog", "get-many", "--help"] or ["help", "catalog", "get-many"] => GetMany,
            ["catalog", "get-scope-many", "--help"] or ["help", "catalog", "get-scope-many"] => GetScopeMany,
            ["catalog", "check", "--help"] or ["help", "catalog", "check"] => Check,
            ["catalog", "mcp", "--help"] or ["help", "catalog", "mcp"] => Mcp,
            ["storage", "--help"] or ["help", "storage"] or
                ["storage", "snapshot", "--help"] or ["help", "storage", "snapshot"] => StorageSnapshot,
            [] or ["help" or "--help", ..] => Overview,
            _ => null
        };
        if (usage is null) return false;
        Console.WriteLine(usage);
        return true;
    }
}
