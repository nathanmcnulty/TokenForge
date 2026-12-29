using System.Text.Json;
using TokenForge.Core;

internal static class NativePublishedCatalogCommand
{
    internal const int MaxBatchIds = 100;
    internal const int MaxBatchPairs = 25;
    internal const int DefaultPageSize = 25;
    internal const int MaxPageSize = 100;
    // The batch object, Results array and item object add three levels to catalog get.
    private static readonly JsonSerializerOptions BatchJsonOptions = new() { MaxDepth = 64 + 3 };

    public static int Run(string[] args)
    {
        bool search = args[1] == "search";
        bool detail = args[1] == "get";
        bool batch = args[1] == "get-many";
        bool scopeBatch = args[1] == "get-scope-many";
        bool check = args[1] == "check";
        bool mcp = args[1] == "mcp";
        string? snapshot = null, revision = null, trustedManifest = null, name = null;
        string? publicScopeExport = null, privateScopeAudit = null;
        Guid? id = null, resource = null, authorizedClient = null;
        CatalogTenancyEvidence? tenancy = null;
        bool includeNonVerified = false;
        bool structuredCatalogResults = false, batchCatalogLookups = false, evidenceSummary = false;
        string projection = "full";
        int? pageSize = null, offset = null, page = null;
        var ids = new List<Guid>();
        var pairs = new List<(Guid AppId, Guid ResourceId)>();
        var scopes = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string? repeatable = args[1] switch
        {
            "search" => "--scope",
            "get-many" => "--id",
            "get-scope-many" => "--pair",
            _ => null
        };
        string ReadValue(ref int index)
        {
            if (++index >= args.Length || string.IsNullOrWhiteSpace(args[index]) ||
                args[index].StartsWith("--", StringComparison.Ordinal) || args[index].Length > 4096)
                throw new NativeCatalogArgumentException("Expected a non-blank option value of at most 4096 characters.");
            return args[index];
        }

        for (int i = 2; i < args.Length; i++)
        {
            string option = args[i];
            if (scopeBatch && option is not ("--snapshot" or "--revision" or "--trusted-manifest" or "--public-scope-export" or "--private-scope-audit" or "--include-non-verified" or "--evidence-summary" or "--pair" or "--json"))
                throw new NativeCatalogArgumentException("Unrecognized option for catalog get-scope-many.");
            if (check && option is not ("--snapshot" or "--revision" or "--trusted-manifest" or "--public-scope-export" or "--private-scope-audit" or "--json"))
                throw new NativeCatalogArgumentException("Catalog check accepts --snapshot, --revision, and optional --trusted-manifest, --public-scope-export, --private-scope-audit, and --json.");
            if (mcp && option is not ("--snapshot" or "--revision" or "--trusted-manifest" or "--authorized-client-id" or "--public-scope-export" or "--private-scope-audit" or "--structured-catalog-results" or "--batch-catalog-lookups" or "--evidence-summary"))
                throw new NativeCatalogArgumentException("MCP accepts --snapshot, --revision, and optional --trusted-manifest, --authorized-client-id, --public-scope-export, --private-scope-audit, --structured-catalog-results, --batch-catalog-lookups, and --evidence-summary.");
            if (!seen.Add(option) && option != repeatable)
                throw new NativeCatalogArgumentException(repeatable == null
                    ? "An option may only be specified once."
                    : $"An option may only be specified once, except {repeatable}.");
            if (option == "--include-non-verified")
            {
                includeNonVerified = true;
                continue;
            }
            if (option == "--json")
                continue;
            switch (option)
            {
                case "--snapshot": snapshot = ReadValue(ref i); break;
                case "--revision": revision = ReadValue(ref i); break;
                case "--trusted-manifest": trustedManifest = ReadValue(ref i); break;
                case "--public-scope-export" when detail || scopeBatch || check || mcp: publicScopeExport = ReadValue(ref i); break;
                case "--private-scope-audit" when detail || scopeBatch || check || mcp: privateScopeAudit = ReadValue(ref i); break;
                case "--structured-catalog-results" when mcp: structuredCatalogResults = true; break;
                case "--evidence-summary" when detail || scopeBatch || mcp: evidenceSummary = true; break;
                case "--pair" when scopeBatch:
                    if (pairs.Count == MaxBatchPairs)
                        throw new NativeCatalogArgumentException($"catalog get-scope-many accepts at most {MaxBatchPairs} --pair values.");
                    pairs.Add(ParseScopePair(ReadValue(ref i)));
                    break;
                case "--batch-catalog-lookups" when mcp: batchCatalogLookups = true; break;
                case "--authorized-client-id" when mcp:
                    if (!Guid.TryParseExact(ReadValue(ref i), "D", out var client) || client == Guid.Empty)
                        throw new NativeCatalogArgumentException("--authorized-client-id requires a non-empty GUID.");
                    authorizedClient = client;
                    break;
                case "--id" when batch:
                    if (ids.Count == MaxBatchIds)
                        throw new NativeCatalogArgumentException($"catalog get-many accepts at most {MaxBatchIds} --id values.");
                    ids.Add(ParseGuid(ReadValue(ref i)));
                    break;
                case "--id": id = ParseGuid(ReadValue(ref i)); break;
                case "--table" when search:
                    break;
                case "--page" when search:
                    if (!int.TryParse(ReadValue(ref i), out int number) || number < 1)
                        throw new NativeCatalogArgumentException("--page requires a positive 32-bit integer starting at 1.");
                    page = number;
                    break;
                case "--page-size" when search:
                    if (!int.TryParse(ReadValue(ref i), out int size) || size is < 1 or > MaxPageSize)
                        throw new NativeCatalogArgumentException($"--page-size requires an integer from 1 to {MaxPageSize}.");
                    pageSize = size;
                    break;
                case "--offset" when search:
                    if (!int.TryParse(ReadValue(ref i), out int start) || start < 0)
                        throw new NativeCatalogArgumentException("--offset requires a non-negative 32-bit integer.");
                    offset = start;
                    break;
                case "--projection" when search:
                    projection = ReadValue(ref i);
                    if (projection is not ("full" or "compact"))
                        throw new NativeCatalogArgumentException("--projection must be full or compact.");
                    break;
                case "--name" when !detail && !batch: name = ReadValue(ref i); break;
                case "--resource" when !batch: resource = ParseGuid(ReadValue(ref i)); break;
                case "--scope" when search: scopes.Add(ReadValue(ref i)); break;
                case "--tenancy-evidence" when !detail && !batch:
                    tenancy = ReadTenancy(ReadValue(ref i)) ?? throw new NativeCatalogArgumentException("Invalid --tenancy-evidence filter.");
                    break;
                default: throw new NativeCatalogArgumentException("Unrecognized option for this catalog command.");
            }
        }
        if (snapshot == null || revision == null)
            throw new NativeCatalogArgumentException("--snapshot and --revision are required.");
        if (detail && !id.HasValue)
            throw new NativeCatalogArgumentException("catalog get requires --id.");
        if (batch && ids.Count == 0)
            throw new NativeCatalogArgumentException("catalog get-many requires at least one --id.");

        if (publicScopeExport != null && trustedManifest == null)
            throw new NativeCatalogArgumentException("--public-scope-export requires a trusted version 2 manifest.");
        if (privateScopeAudit != null && (trustedManifest == null || publicScopeExport != null))
            throw new NativeCatalogArgumentException("--private-scope-audit requires a trusted version 3 manifest and cannot be combined with --public-scope-export.");
        bool withScopeEvidence = publicScopeExport != null || privateScopeAudit != null;
        if (scopeBatch && (pairs.Count == 0 || !withScopeEvidence))
            throw new NativeCatalogArgumentException("catalog get-scope-many requires at least one --pair and one trusted scope evidence input.");
        if (detail && (resource.HasValue || withScopeEvidence) &&
            (!withScopeEvidence || resource == null || resource == Guid.Empty || id == Guid.Empty))
            throw new NativeCatalogArgumentException("Scope evidence lookup requires --public-scope-export or --private-scope-audit and non-empty --id and --resource GUIDs.");

        if (check || mcp)
            return RunStartup(snapshot, revision, trustedManifest, authorizedClient, publicScopeExport, privateScopeAudit,
                structuredCatalogResults, batchCatalogLookups, check, evidenceSummary);

        bool table = seen.Contains("--table");
        if (table && (seen.Contains("--json") || (seen.Contains("--projection") && projection != "compact")))
            throw new NativeCatalogArgumentException("--table cannot be combined with --json or --projection full.");
        if (table) page ??= 1;
        if (page.HasValue)
        {
            if (offset.HasValue)
                throw new NativeCatalogArgumentException("Use --page or --table without --offset.");
            pageSize ??= DefaultPageSize;
            long pageOffset = (page.Value - 1L) * pageSize.Value;
            if (pageOffset > int.MaxValue)
                throw new NativeCatalogArgumentException("The requested page exceeds the supported offset range.");
            offset = (int)pageOffset;
        }
        else if (offset.HasValue)
            pageSize ??= DefaultPageSize;
        PublishedCatalog? catalog = null;
        IReadOnlyDictionary<Guid, PublishedCatalogResult>? lookups = null;
        IReadOnlyDictionary<(Guid AppId, Guid ResourceId), PublishedScopeEvidenceResult>? pairLookups = null;
        PublishedScopeEvidenceResult? scopeEvidence = null;
        PublishedCatalogResult? exactEvidence = null;
        try
        {
            if (scopeBatch)
            {
                CheckRevision(revision);
                pairLookups = PublishedCatalog.LookupScopeEvidenceBatch(snapshot, revision, trustedManifest!,
                    publicScopeExport, privateScopeAudit, pairs, includeNonVerified, evidenceSummary);
            }
            else if (privateScopeAudit != null)
            {
                CheckRevision(revision);
                scopeEvidence = PublishedCatalog.LookupPrivateScopeAudit(snapshot, revision, trustedManifest!,
                    privateScopeAudit, id!.Value, resource!.Value, includeNonVerified, evidenceSummary);
            }
            else if (publicScopeExport != null)
            {
                CheckRevision(revision);
                scopeEvidence = PublishedCatalog.LookupScopeEvidence(snapshot, revision, trustedManifest!,
                    publicScopeExport, id!.Value, resource!.Value, includeNonVerified, evidenceSummary);
            }
            else if (detail && evidenceSummary)
            {
                CheckRevision(revision);
                var selected = PublishedCatalog.LoadSelection(snapshot, revision, [id!.Value], trustedManifest);
                exactEvidence = selected.GetApplicationWithEvidence(id.Value, includeNonVerified);
            }
            else if (detail || batch)
            {
                CheckRevision(revision);
                if (detail)
                    ids.Add(id!.Value);
                lookups = PublishedCatalog.LookupApplications(snapshot, revision, ids, includeNonVerified, trustedManifest);
            }
            else if (id is Guid appId)
            {
                CheckRevision(revision);
                catalog = PublishedCatalog.LoadSelection(snapshot, revision, [appId], trustedManifest);
            }
            else
            {
                catalog = Load(snapshot, revision, trustedManifest, null);
            }
        }
        catch (Exception error) when (privateScopeAudit != null && IsInvalidCatalogInput(error))
        {
            return CatalogInputError("Check the published catalog, private scope audit and trusted version 3 manifest.");
        }
        catch (Exception error) when (publicScopeExport != null && IsInvalidCatalogInput(error))
        {
            return CatalogInputError("Check the published catalog, public scope export and trusted version 2 manifest.");
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return CatalogInputError("Put all three published catalog files in the directory passed to --snapshot and ensure any file passed to --trusted-manifest exists.");
        }
        catch (Exception error) when (IsInvalidCatalogInput(error))
        {
            return CatalogInputError("Use readable, valid published catalog files in --snapshot. If using --trusted-manifest, use the trusted manifest for those files and pass its catalog revision to --revision.");
        }

        if (pairLookups != null)
        {
            foreach (var lookup in pairLookups.Values)
                JsonSerializer.Serialize(Stream.Null, lookup);
            var results = pairs.Select(pair => new { pair.AppId, pair.ResourceId, Result = pairLookups[pair] }).ToArray();
            return WriteBatch(new { SchemaVersion = 1, CatalogRevision = results[0].Result.CatalogRevision, Results = results });
        }
        if (batch)
        {
            // Check each distinct result with the single-lookup serializer before emitting stdout.
            // Reuse the validated objects for repeated IDs without buffering their serialized JSON.
            foreach (var lookup in lookups!.Values)
                JsonSerializer.Serialize(Stream.Null, lookup);
            var results = ids.Select(appId => new
            {
                AppId = appId,
                Result = lookups[appId]
            }).ToArray();
            return WriteBatch(new { SchemaVersion = 1, CatalogRevision = results[0].Result.CatalogRevision, Results = results });
        }

        var query = new PublishedCatalogQuery(id, name, resource, scopes, tenancy, includeNonVerified);
        if (table)
        {
            var matches = catalog!.SearchCompact(query, offset!.Value, pageSize!.Value);
            CatalogSearchTable.Write(matches, catalog.ManifestValidated, page!.Value, pageSize.Value);
            return 0;
        }
        object result = scopeEvidence != null
            ? scopeEvidence
            : detail ? exactEvidence ?? lookups![id!.Value]
            : Search(catalog!, query, projection, pageSize, offset.GetValueOrDefault());
        Console.WriteLine(JsonSerializer.Serialize(result));
        return 0;
    }

    internal static object Search(PublishedCatalog catalog, PublishedCatalogQuery query,
        string projection, int? pageSize, int offset)
    {
        int limit = pageSize ?? int.MaxValue;
        if (projection == "compact")
        {
            var compact = catalog.SearchCompact(query, offset, limit);
            return pageSize.HasValue ? Page(compact.SchemaVersion, compact.CatalogRevision, compact.Count, compact.Applications)
                : compact;
        }

        var full = catalog.Search(query, offset, limit);
        return pageSize.HasValue ? Page(full.SchemaVersion, full.CatalogRevision, full.Count, full.Applications)
            : full;

        object Page<T>(int schemaVersion, string revision, int count, IReadOnlyList<T> applications)
        {
            int? nextOffset = offset < count - applications.Count ? offset + applications.Count : null;
            return new
            {
                SchemaVersion = schemaVersion, CatalogRevision = revision, Count = count,
                Offset = offset, PageSize = limit, NextOffset = nextOffset, Applications = applications
            };
        }
    }

    private static int RunStartup(string snapshot, string revision, string? trustedManifest, Guid? authorizedClient,
        string? publicScopeExport, string? privateScopeAudit, bool structuredCatalogResults, bool batchCatalogLookups, bool check,
        bool evidenceSummary)
    {
        PublishedCatalog catalog;
        try
        {
            catalog = Load(snapshot, revision, trustedManifest, publicScopeExport, privateScopeAudit);
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return StartupError("MissingCatalogInput", ScopeInputHint(publicScopeExport, privateScopeAudit,
                "Provide all three published catalog files in --snapshot and any explicitly supplied manifest."));
        }
        catch (Exception error) when (IsInvalidCatalogInput(error))
        {
            string? hint = error is InvalidDataException invalid
                ? PublishedCatalog.GetPinMismatchHint(invalid) : null;
            return StartupError("InvalidCatalogInput", hint ?? ScopeInputHint(publicScopeExport, privateScopeAudit,
                "Check the published catalog files, revision and any explicitly supplied manifest."));
        }

        if (!check)
            return NativeCatalogMcpServer.Run(catalog, authorizedClient, structuredCatalogResults, batchCatalogLookups, evidenceSummary, privateAudit: privateScopeAudit != null);

        Console.WriteLine(JsonSerializer.Serialize(new
        {
            SchemaVersion = 1,
            Succeeded = true,
            CatalogRevision = catalog.Revision,
            catalog.ManifestValidated,
            catalog.VerifiedApplicationCount,
            catalog.NonVerifiedApplicationCount,
            ScopeEvidenceLoaded = catalog.HasScopeEvidence
        }));
        return 0;
    }

    private static string ScopeInputHint(string? publicScopeExport, string? privateScopeAudit, string snapshotHint)
    {
        if (privateScopeAudit != null)
            return "Check the published catalog, private scope audit and trusted version 3 manifest.";
        if (publicScopeExport != null)
            return "Check the published catalog, public scope export and trusted version 2 manifest.";
        return snapshotHint;
    }

    private static bool IsInvalidCatalogInput(Exception error) =>
        error is JsonException or InvalidDataException or FormatException or KeyNotFoundException
            or InvalidOperationException or ArgumentException or IOException or UnauthorizedAccessException;

    private static int CatalogInputError(string message)
    {
        Console.Error.WriteLine(JsonSerializer.Serialize(new
        {
            SchemaVersion = 1,
            Succeeded = false,
            Code = "OperationFailed",
            Message = message
        }));
        return 1;
    }

    private static int StartupError(string reason, string message)
    {
        Console.Error.WriteLine(JsonSerializer.Serialize(new
        {
            SchemaVersion = 1,
            Succeeded = false,
            Code = "OperationFailed",
            Reason = reason,
            Message = message
        }));
        return 1;
    }

    private static int WriteBatch<T>(T result)
    {
        using var stdout = Console.OpenStandardOutput();
        JsonSerializer.Serialize(stdout, result, BatchJsonOptions);
        stdout.WriteByte((byte)'\n');
        return 0;
    }

    private static (Guid AppId, Guid ResourceId) ParseScopePair(string value)
    {
        if (value.Length != 73 || value[36] != '/' ||
            !Guid.TryParseExact(value.AsSpan(0, 36), "D", out var appId) || appId == Guid.Empty ||
            !Guid.TryParseExact(value.AsSpan(37, 36), "D", out var resourceId) || resourceId == Guid.Empty)
            throw new NativeCatalogArgumentException("--pair requires non-empty GUIDs in APP_GUID/RESOURCE_GUID form.");
        return (appId, resourceId);
    }

    private static Guid ParseGuid(string value) =>
        Guid.TryParseExact(value, "D", out var id) ? id
            : throw new NativeCatalogArgumentException("--id and --resource require a GUID in hyphenated form.");

    internal static CatalogTenancyEvidence ParseTenancy(string value) =>
        ReadTenancy(value) ?? throw new InvalidOperationException("Invalid tenancy evidence filter.");

    private static CatalogTenancyEvidence? ReadTenancy(string value) => value switch
    {
        "owner-outside-target-tenant" => CatalogTenancyEvidence.OwnerOutsideTargetTenant,
        "owner-not-outside-target-tenant" => CatalogTenancyEvidence.OwnerNotOutsideTargetTenant,
        "unknown" => CatalogTenancyEvidence.Unknown,
        _ => null
    };

    private static PublishedCatalog Load(string snapshot, string revision, string? trustedManifest,
        string? publicScopeExport, string? privateScopeAudit = null)
    {
        CheckRevision(revision);

        if (privateScopeAudit != null)
            return PublishedCatalog.LoadVerifiedPrivateScopeAudit(snapshot, revision, trustedManifest!, privateScopeAudit);
        if (publicScopeExport != null)
            return PublishedCatalog.LoadVerifiedScopeEvidence(snapshot, revision, trustedManifest!, publicScopeExport);

        return trustedManifest == null
            ? PublishedCatalog.Load(snapshot, revision)
            : PublishedCatalog.LoadVerified(snapshot, revision, trustedManifest);
    }

    private static void CheckRevision(string revision)
    {
        if (!PublishedCatalog.IsValidRevision(revision))
            throw new NativeCatalogArgumentException("--revision requires a full 40-character hexadecimal catalog revision.");
    }
}

internal sealed class NativeCatalogArgumentException(string message) : Exception(message);
