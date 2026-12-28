using System.Buffers;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using TokenForge.Core;

internal static class NativeCatalogMcpServer
{
    private const int DefaultPageSize = NativePublishedCatalogCommand.DefaultPageSize;
    private const int MaxPageSize = NativePublishedCatalogCommand.MaxPageSize;
    private const int MaxBatchIds = 25;
    private const int MaxBatchRowBytes = 4 * 1024 * 1024;
    private const int MaxResponseBytes = 8 * 1024 * 1024;
    private const string ResponseLimitMessage = "Catalog response exceeds 8 MiB. Use a smaller search page or batch, compact or structured-only results, or a CLI lookup.";
    private const string BatchLimitMessage = "Batch result exceeds 4 MiB. Use fewer appIds or individual get_application calls.";
    private const string ScopeBatchLimitMessage = "Scope evidence batch exceeds 4 MiB. Use fewer pairs or individual get_scope_evidence calls.";
    private const string ProtocolVersion = "2025-11-25";
    // Allow the same depth as a standalone catalog result inside the two MCP envelope objects.
    // A batch adds two levels around each independently validated row.
    private static readonly JsonSerializerOptions PayloadOptions = BoundedOutputOptions(64);
    private static readonly JsonSerializerOptions ResponseOptions = BoundedOutputOptions(64 + 2);
    private static readonly JsonSerializerOptions BatchResponseOptions = BoundedOutputOptions(64 + 4);

    private static readonly JsonSerializerOptions ToolArguments = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false
    };

    private static readonly JsonElement CatalogToolList = JsonSerializer.Deserialize<JsonElement>("""
        {"tools":[
          {
            "name":"search_applications",
            "description":"Search verified catalog entries by default. Name and grant filters must match the same claim. Count covers all matches in AppId order. Repeat the query with offset set to NextOffset until null.",
            "annotations":{"readOnlyHint":true,"openWorldHint":false},
            "inputSchema":{
              "type":"object","additionalProperties":false,
              "properties":{
                "appId":{"type":"string","format":"uuid"},
                "name":{"type":"string","pattern":"\\S","maxLength":4096,"description":"Case-insensitive substring of a published claim name. Use get_application to compare other names for the same AppId."},
                "resourceId":{"type":"string","format":"uuid"},
                "scopes":{"type":"array","items":{"type":"string","pattern":"\\S","maxLength":4096},"description":"All case-sensitive scopes must match one grant row on the matching claim, for resourceId when set."},
                "tenancyEvidence":{"description":"Ownership relative to the target tenant. Check SignInAudience separately for the sign-in audience.","enum":["owner-outside-target-tenant","owner-not-outside-target-tenant","unknown"]},
                "includeNonVerified":{"type":"boolean","default":false},
                "pageSize":{"type":"integer","minimum":1,"maximum":100,"default":25},
                "offset":{"type":"integer","minimum":0,"maximum":2147483647,"default":0},
                "projection":{"enum":["full","compact"],"default":"full","description":"Compact returns IDs, verification and only matching labels in MatchedNames. Full returns filter-matched evidence. Keep includeNonVerified unchanged for exact lookups."}
              }
            }
          },
          {
            "name":"get_application",
            "description":"Get all published claims for one AppId. Report conflicting names with their sources from MatchingEvidence. A miss means no match in the selected partitions. Set includeNonVerified for both. Published grants do not establish consent.",
            "annotations":{"readOnlyHint":true,"openWorldHint":false},
            "inputSchema":{
              "type":"object","additionalProperties":false,"required":["appId"],
              "properties":{
                "appId":{"type":"string","format":"uuid"},
                "includeNonVerified":{"type":"boolean","default":false}
              }
            }
          }
        ]}
        """);

    private static readonly JsonElement PlanTool = JsonSerializer.Deserialize<JsonElement>("""
        {
          "name":"plan_token_request",
          "description":"Prepare a PowerShell CLI handoff for the operator using the configured authorized client. Requires local private state and fresh observer coverage when run.",
          "annotations":{"readOnlyHint":true,"openWorldHint":false},
          "inputSchema":{
            "type":"object","additionalProperties":false,"required":["resourceId","scopes"],
            "properties":{
              "resourceId":{"type":"string","format":"uuid"},
              "scopes":{"type":"array","minItems":1,"maxItems":64,"items":{
                "type":"string","maxLength":256,"pattern":"^[A-Za-z0-9_-][A-Za-z0-9_.-]*$",
                "not":{"enum":["openid","profile","email","offline_access"]}
              }}
            }
          }
        }
        """);

    private static readonly JsonElement ScopeEvidenceTool = JsonSerializer.Deserialize<JsonElement>("""
        {
          "name":"get_scope_evidence",
          "description":"Get scope evidence for an exact app and resource. includeNonVerified applies to published claims.",
          "annotations":{"readOnlyHint":true,"openWorldHint":false},
          "inputSchema":{
            "type":"object","additionalProperties":false,"required":["appId","resourceId"],
            "properties":{
              "appId":{"type":"string","format":"uuid"},
              "resourceId":{"type":"string","format":"uuid"},
              "includeNonVerified":{"type":"boolean","default":false}
            }
          }
        }
        """);

    private static readonly JsonElement BatchLookupTool = JsonSerializer.Deserialize<JsonElement>("""
        {
          "name":"get_applications",
          "description":"Get published catalog claims for 1 to 25 known AppIds in one call. Results preserve request order and repeats. A miss has a null Application. Use smaller batches if results are large.",
          "annotations":{"readOnlyHint":true,"openWorldHint":false},
          "inputSchema":{
            "type":"object","additionalProperties":false,"required":["appIds"],
            "properties":{
              "appIds":{"type":"array","minItems":1,"maxItems":25,"items":{"type":"string","format":"uuid"}},
              "includeNonVerified":{"type":"boolean","default":false}
            }
          }
        }
        """);

    private static readonly JsonElement BatchScopeEvidenceTool = JsonSerializer.Deserialize<JsonElement>("""
        {
          "name":"get_scope_evidence_batch",
          "description":"Get scope evidence for 1 to 25 exact application/resource pairs in one call. Results are the same as individual scope lookups and preserve order and repeats.",
          "annotations":{"readOnlyHint":true,"openWorldHint":false},
          "inputSchema":{
            "type":"object","additionalProperties":false,"required":["pairs"],
            "properties":{
              "pairs":{"type":"array","minItems":1,"maxItems":25,"items":{
                "type":"object","additionalProperties":false,"required":["appId","resourceId"],
                "properties":{"appId":{"type":"string","format":"uuid"},"resourceId":{"type":"string","format":"uuid"}}
              }},
              "includeNonVerified":{"type":"boolean","default":false}
            }
          }
        }
        """);

    private sealed record ScopeEvidenceArguments(string AppId, string ResourceId, bool IncludeNonVerified = false);
    private sealed record ScopePairArguments(string AppId, string ResourceId);
    private sealed record BatchScopeEvidenceArguments(ScopePairArguments?[] Pairs, bool IncludeNonVerified = false);

    private sealed record PlanArguments(string ResourceId, string[] Scopes);

    private sealed record SearchArguments(string? AppId, string? Name, string? ResourceId,
        string[]? Scopes, string? TenancyEvidence, bool IncludeNonVerified = false,
        int PageSize = DefaultPageSize, int Offset = 0, string Projection = "full");

    private sealed record GetArguments(string AppId, bool IncludeNonVerified = false);
    private sealed record GetManyArguments(string[] AppIds, bool IncludeNonVerified = false);
    private sealed record ToolResult(object Payload, bool Structured, bool IncludeText, bool Batch);

    private sealed class ResponseBudgetExceeded(string message) : InvalidOperationException(message) { }

    private sealed class ResponseBuffer(int limit, string errorMessage) : IBufferWriter<byte>
    {
        private const int MaxReusableCapacity = 512 * 1024;
        // Utf8JsonWriter requests a working span when it grows, even near the final byte.
        private const int WriterSlack = 4096;
        private byte[] buffer = [];
        private int written;

        public ReadOnlyMemory<byte> WrittenMemory => buffer.AsMemory(0, written);

        public void Advance(int count)
        {
            if (count > limit - written)
                throw new ResponseBudgetExceeded(errorMessage);
            written += count;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            int capacityLimit = limit + WriterSlack;
            int requested = Math.Max(sizeHint, 1);
            if (requested > capacityLimit - written)
                throw new ResponseBudgetExceeded(errorMessage);
            if (requested > buffer.Length - written)
            {
                int nextSize = Math.Max(written + requested, Math.Max(256, buffer.Length * 2));
                Array.Resize(ref buffer, Math.Min(nextSize, capacityLimit));
            }
            return buffer.AsMemory(written);
        }

        public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;

        public void Reset()
        {
            if (buffer.Length > MaxReusableCapacity)
                buffer = [];
            written = 0;
        }
    }

    private sealed class BoundedStringConverter : JsonConverter<string>
    {
        // Keep the writer's pessimistic UTF-16 escaping and transcoding hint under its working slack.
        private const int SegmentLength = 224;

        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.GetString();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            if (value.Length <= SegmentLength)
            {
                writer.WriteStringValue(value);
                return;
            }
            var remaining = value.AsSpan();
            while (remaining.Length > SegmentLength)
            {
                int length = char.IsHighSurrogate(remaining[SegmentLength - 1]) ? SegmentLength - 1 : SegmentLength;
                writer.WriteStringValueSegment(remaining[..length], isFinalSegment: false);
                remaining = remaining[length..];
            }
            writer.WriteStringValueSegment(remaining, isFinalSegment: true);
        }

        public override void WriteAsPropertyName(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            if (value.Length <= SegmentLength)
                writer.WritePropertyName(value);
            else
                writer.WritePropertyName(JsonEncodedText.Encode(value, options.Encoder));
        }
    }

    private sealed record CatalogBatch(string CatalogRevision, ReadOnlyMemory<byte>[] Results);

    private sealed class CatalogBatchConverter : JsonConverter<CatalogBatch>
    {
        public override CatalogBatch Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException();

        public override void Write(Utf8JsonWriter writer, CatalogBatch batch, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            writer.WriteNumber("SchemaVersion", 1);
            writer.WriteString("CatalogRevision", batch.CatalogRevision);
            writer.WriteStartArray("Results");
            foreach (var row in batch.Results)
                writer.WriteRawValue(row.Span, skipInputValidation: true);
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
    }

    private static JsonSerializerOptions BoundedOutputOptions(int maxDepth) =>
        new() { MaxDepth = maxDepth, Converters = { new BoundedStringConverter(), new CatalogBatchConverter() } };

    private static JsonElement Describe(JsonElement tool, string suffix)
    {
        if (suffix.Length == 0)
            return tool;
        var descriptor = tool.Deserialize<JsonObject>()!;
        descriptor["description"] = tool.GetProperty("description").GetString() + suffix;
        return JsonSerializer.SerializeToElement(descriptor);
    }

    public static int Run(PublishedCatalog catalog, Guid? authorizedClient, bool structuredCatalogResults,
        bool batchLookups, bool evidenceSummary, bool privateAudit)
    {
        var searches = new SearchCache(catalog);
        string summary = evidenceSummary ? " Includes EvidenceSummary for trust and evidence availability." : "";
        string scopeMode = privateAudit
            ? " Private audit results include Audit metadata, tenant consent evidence and source provenance where available."
            : " Public export results include published claims and dated anonymous observations.";
        var tools = CatalogToolList.GetProperty("tools").EnumerateArray()
            .Select(tool => tool.GetProperty("name").ValueEquals("get_application") ? Describe(tool, summary) : tool)
            .ToList();
        if (authorizedClient.HasValue)
            tools.Add(PlanTool);
        if (catalog.HasScopeEvidence)
            tools.Add(Describe(ScopeEvidenceTool, scopeMode + summary));
        if (batchLookups)
        {
            tools.Add(BatchLookupTool);
            if (catalog.HasScopeEvidence)
                tools.Add(Describe(BatchScopeEvidenceTool, scopeMode + summary));
        }
        var toolList = new { tools };
        string? version = null;
        bool ready = false;
        using var stdout = Console.OpenStandardOutput();
        var frame = new ResponseBuffer(MaxResponseBytes, ResponseLimitMessage);
        var payload = new ResponseBuffer(MaxResponseBytes - 1, ResponseLimitMessage);
        string? line;
        while ((line = Console.ReadLine()) != null)
        {
            JsonElement? id = null;
            int errorCode = -32700;
            object result;
            try
            {
                using var document = JsonDocument.Parse(line);
                var request = document.RootElement;
                errorCode = -32600;
                if (request.ValueKind != JsonValueKind.Object || !HasUniqueProperties(request) ||
                    !request.TryGetProperty("jsonrpc", out var jsonrpc) || jsonrpc.ValueKind != JsonValueKind.String ||
                    jsonrpc.GetString() != "2.0" || !request.TryGetProperty("method", out var method) ||
                    method.ValueKind != JsonValueKind.String)
                    throw new InvalidOperationException("Invalid JSON-RPC request.");
                string? methodName = method.GetString();

                if (request.TryGetProperty("id", out var requestId))
                {
                    // Check the JSON token directly to preserve integers of any width without rounding.
                    if (requestId.ValueKind is not (JsonValueKind.String or JsonValueKind.Number) ||
                        requestId.ValueKind == JsonValueKind.Number && requestId.GetRawText().AsSpan().ContainsAny('.', 'e', 'E'))
                        throw new InvalidOperationException("Expected a string or integer request ID.");
                    // JsonDocument defers decoding strings, including malformed Unicode escapes.
                    if (requestId.ValueKind == JsonValueKind.String)
                        _ = requestId.GetString();
                    id = requestId.Clone();
                }

                errorCode = -32602;
                request.TryGetProperty("params", out var parameters);
                bool validParams = parameters.ValueKind == JsonValueKind.Undefined ||
                    (parameters.ValueKind == JsonValueKind.Object && HasUniqueProperties(parameters));
                if (id == null)
                {
                    if (validParams && version != null && methodName == "notifications/initialized")
                        ready = true;
                    continue;
                }
                if (!validParams)
                    throw new InvalidOperationException("Expected params to be an object with unique properties.");

                switch (methodName)
                {
                    case "initialize" when version == null:
                        string requested = RequiredString(parameters, "protocolVersion");
                        version = requested switch
                        {
                            ProtocolVersion or "2025-06-18" or "2025-03-26" => requested,
                            _ => ProtocolVersion
                        };
                        result = new
                        {
                            protocolVersion = version,
                            capabilities = new { tools = new { listChanged = false } },
                            serverInfo = new { name = "tokenforge-catalog", version = CredentialRuntime.Version }
                        };
                        break;
                    case "ping":
                        result = new { };
                        break;
                    case "tools/list" when ready:
                        result = toolList;
                        break;
                    case "tools/call" when ready:
                        result = Call(catalog, searches, authorizedClient, parameters, version != "2025-03-26",
                            structuredCatalogResults, batchLookups, evidenceSummary);
                        break;
                    default:
                        errorCode = -32601;
                        throw new InvalidOperationException("Method unavailable.");
                }
            }
            catch (Exception error) when (error is JsonException or InvalidOperationException or FormatException)
            {
                string message = error is JsonException
                    ? (errorCode == -32700 ? "Invalid JSON." : "Invalid tool argument types or properties.")
                    : error.Message;
                WriteLine(stdout, SerializeError(id, errorCode, message));
                continue;
            }
            if (result is not ToolResult tool)
            {
                WriteLine(stdout, JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, result }));
                continue;
            }
            ReadOnlyMemory<byte> response;
            try
            {
                response = SerializeToolFrame(id, tool, frame, payload);
            }
            catch (ResponseBudgetExceeded)
            {
                WriteLine(stdout, SerializeError(id, -32603, ResponseLimitMessage));
                frame.Reset();
                payload.Reset();
                continue;
            }
            catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
            {
                WriteLine(stdout, SerializeError(id, -32603, "Catalog response could not be serialized."));
                frame.Reset();
                payload.Reset();
                continue;
            }
            stdout.Write(response.Span);
            stdout.Flush();
            frame.Reset();
            payload.Reset();
        }
        return 0;
    }

    private static ToolResult Call(PublishedCatalog catalog, SearchCache searches, Guid? authorizedClient, JsonElement parameters,
        bool structured, bool structuredCatalogResults, bool batchLookups, bool evidenceSummary)
    {
        var tool = RequiredString(parameters, "name");
        var arguments = parameters.TryGetProperty("arguments", out var provided)
            ? provided : JsonSerializer.SerializeToElement(new { });
        if (arguments.ValueKind != JsonValueKind.Object ||
            arguments.EnumerateObject().Any(property => property.Value.ValueKind == JsonValueKind.Null))
            throw new InvalidOperationException("Tool arguments must be an object with non-null values.");

        object result = tool switch
        {
            "search_applications" => Search(searches, arguments.Deserialize<SearchArguments>(ToolArguments)!),
            "get_application" => Get(catalog, arguments.Deserialize<GetArguments>(ToolArguments)!, evidenceSummary),
            "get_applications" when batchLookups =>
                GetMany(catalog, arguments.Deserialize<GetManyArguments>(ToolArguments)!),
            "get_scope_evidence" when catalog.HasScopeEvidence =>
                GetScopeEvidence(catalog, arguments.Deserialize<ScopeEvidenceArguments>(ToolArguments)!, evidenceSummary),
            "get_scope_evidence_batch" when batchLookups && catalog.HasScopeEvidence =>
                GetScopeEvidenceBatch(catalog, arguments.Deserialize<BatchScopeEvidenceArguments>(ToolArguments)!, evidenceSummary),
            "plan_token_request" when authorizedClient.HasValue =>
                Plan(catalog, authorizedClient.Value, arguments.Deserialize<PlanArguments>(ToolArguments)!),
            _ => throw new InvalidOperationException("Unknown catalog tool.")
        };
        bool includeText = !structured || !structuredCatalogResults || tool == "plan_token_request";
        return new ToolResult(result, structured, includeText, tool is "get_applications" or "get_scope_evidence_batch");
    }

    private static object Plan(PublishedCatalog catalog, Guid client, PlanArguments args)
    {
        var resource = ParseId(args.ResourceId, "resourceId");
        if (resource == Guid.Empty)
            throw new InvalidOperationException("resourceId must be a non-empty GUID.");
        if (args.Scopes is not { Length: >= 1 and <= 64 } || args.Scopes.Any(scope =>
            scope == null || !Regex.IsMatch(scope, @"\A[A-Za-z0-9_-][A-Za-z0-9_.-]{0,255}\z") ||
            scope is "openid" or "profile" or "email" or "offline_access"))
            throw new InvalidOperationException("Provide 1 to 64 explicit API scope names.");

        return new
        {
            SchemaVersion = 1,
            CatalogRevision = catalog.Revision,
            Script = "./scripts/Invoke-TokenForge.ps1",
            Parameters = new
            {
                Action = "Token",
                ClientId = client,
                ResourceId = resource,
                Scope = args.Scopes.Distinct(StringComparer.Ordinal).ToArray()
            },
            RequiredLocalParameters = new[] { "StatePath" }
        };
    }

    private static object Search(SearchCache searches, SearchArguments args)
    {
        if (args.PageSize is < 1 or > MaxPageSize || args.Offset < 0)
            throw new InvalidOperationException($"Expected pageSize between 1 and {MaxPageSize} and a non-negative offset.");
        if (args.Name != null && !ValidFilter(args.Name))
            throw new InvalidOperationException("name must be non-blank and at most 4096 characters.");
        if (args.Scopes?.Any(scope => !ValidFilter(scope)) == true)
            throw new InvalidOperationException("Each scope must be non-blank and at most 4096 characters.");
        if (args.Projection is not ("full" or "compact"))
            throw new InvalidOperationException("projection must be full or compact.");

        var query = new PublishedCatalogQuery(
            args.AppId == null ? null : ParseId(args.AppId, "appId"),
            args.Name,
            args.ResourceId == null ? null : ParseId(args.ResourceId, "resourceId"),
            args.Scopes,
            args.TenancyEvidence == null ? null : NativePublishedCatalogCommand.ParseTenancy(args.TenancyEvidence),
            args.IncludeNonVerified);
        return searches.Page(query, args);
    }

    // One immutable catalog per stdio session. Retain only ordered IDs, never serialized evidence.
    private sealed class SearchCache(PublishedCatalog catalog)
    {
        private sealed record Filter(string? Name, Guid? ResourceId, string[] Scopes,
            CatalogTenancyEvidence? Tenancy, bool IncludeNonVerified)
        {
            public bool Equals(Filter? other) => other != null && ResourceId == other.ResourceId &&
                Tenancy == other.Tenancy && IncludeNonVerified == other.IncludeNonVerified &&
                StringComparer.OrdinalIgnoreCase.Equals(Name, other.Name) &&
                Scopes.AsSpan().SequenceEqual(other.Scopes);

            public override int GetHashCode()
            {
                var hash = new HashCode();
                hash.Add(Name, StringComparer.OrdinalIgnoreCase);
                hash.Add(ResourceId);
                hash.Add(Tenancy);
                hash.Add(IncludeNonVerified);
                foreach (var scope in Scopes)
                    hash.Add(scope, StringComparer.Ordinal);
                return hash.ToHashCode();
            }
        }

        private readonly CatalogMatchCache<Filter> matches = new();

        public object Page(PublishedCatalogQuery query, SearchArguments args)
        {
            // Exact IDs and unfiltered partitions already support direct access.
            if (query.AppId.HasValue || (query.Name == null && !query.ResourceId.HasValue &&
                query.Scopes is not { Count: > 0 } && !query.TenancyEvidence.HasValue))
                return NativePublishedCatalogCommand.Search(catalog, query, args.Projection, args.PageSize, args.Offset);

            // Scope order and repetition are immaterial, but case and element boundaries matter.
            var scopes = (query.Scopes ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            var filter = new Filter(query.Name, query.ResourceId, scopes, query.TenancyEvidence, query.IncludeNonVerified);
            var ids = matches.GetOrAdd(filter, () => catalog.SearchAppIds(query));

            // Preserve claim and grant filtering when projecting just the requested slice.
            int length = Math.Min(args.PageSize, Math.Max(0, ids.Length - args.Offset));
            var applications = new object[length];
            for (int i = 0; i < length; i++)
            {
                var exact = query with { AppId = ids[args.Offset + i] };
                applications[i] = args.Projection == "compact"
                    ? catalog.SearchCompact(exact, 0, 1).Applications[0]
                    : catalog.Search(exact, 0, 1).Applications[0];
            }
            return new
            {
                SchemaVersion = 1, CatalogRevision = catalog.Revision, Count = ids.Length,
                args.Offset, args.PageSize,
                NextOffset = args.Offset < ids.Length - length ? args.Offset + length : (int?)null,
                Applications = applications
            };
        }
    }

    private static PublishedScopeEvidenceResult GetScopeEvidence(PublishedCatalog catalog, ScopeEvidenceArguments args, bool summary)
    {
        var app = ParseId(args.AppId, "appId");
        var resource = ParseId(args.ResourceId, "resourceId");
        return summary ? catalog.GetScopeEvidenceWithSummary(app, resource, args.IncludeNonVerified)
            : catalog.GetScopeEvidence(app, resource, args.IncludeNonVerified);
    }

    private static PublishedCatalogResult Get(PublishedCatalog catalog, GetArguments args, bool summary)
    {
        var app = ParseId(args.AppId, "appId");
        return summary ? catalog.GetApplicationWithEvidence(app, args.IncludeNonVerified)
            : catalog.GetApplication(app, args.IncludeNonVerified);
    }

    private static object GetMany(PublishedCatalog catalog, GetManyArguments args)
    {
        if (args.AppIds is not { Length: >= 1 and <= MaxBatchIds })
            throw new InvalidOperationException($"Provide 1 to {MaxBatchIds} appIds.");
        var ids = args.AppIds.Select(value => ParseId(value, "Each appId")).ToArray();
        return Batch(catalog, ids, id => new
        {
            AppId = id, Application = catalog.GetApplication(id, args.IncludeNonVerified).Applications.SingleOrDefault(),
        }, BatchLimitMessage);
    }

    private static object GetScopeEvidenceBatch(PublishedCatalog catalog, BatchScopeEvidenceArguments args, bool summary)
    {
        if (args.Pairs is not { Length: >= 1 and <= MaxBatchIds })
            throw new InvalidOperationException($"Provide 1 to {MaxBatchIds} exact application/resource pairs.");
        var pairs = args.Pairs.Select(value =>
        {
            var app = ParseId(value?.AppId, "Each appId");
            var resource = ParseId(value?.ResourceId, "Each resourceId");
            if (app == Guid.Empty || resource == Guid.Empty)
                throw new InvalidOperationException("Scope evidence lookup requires non-empty application and resource IDs.");
            return (AppId: app, ResourceId: resource);
        }).ToArray();
        return Batch(catalog, pairs, pair => summary
            ? catalog.GetScopeEvidenceWithSummary(pair.AppId, pair.ResourceId, args.IncludeNonVerified)
            : catalog.GetScopeEvidence(pair.AppId, pair.ResourceId, args.IncludeNonVerified), ScopeBatchLimitMessage);
    }

    private static object Batch<TKey, TRow>(PublishedCatalog catalog, TKey[] keys, Func<TKey, TRow> buildRow,
        string limitMessage) where TKey : notnull
    {
        var rows = new Dictionary<TKey, ReadOnlyMemory<byte>>();
        var results = new ReadOnlyMemory<byte>[keys.Length];
        int remaining = MaxBatchRowBytes;
        for (int i = 0; i < keys.Length; i++)
        {
            TKey key = keys[i];
            if (!rows.TryGetValue(key, out var row))
            {
                var rowBuffer = new ResponseBuffer(remaining, limitMessage);
                row = SerializePayload(rowBuffer, buildRow(key)!, PayloadOptions);
                rows.Add(key, row);
            }
            if (row.Length > remaining)
                throw new ResponseBudgetExceeded(limitMessage);
            remaining -= row.Length;
            results[i] = row;
        }
        return new CatalogBatch(catalog.Revision, results);
    }

    private static Guid ParseId(string? value, string field) =>
        value?.Length == 36 && Guid.TryParseExact(value, "D", out var id)
            ? id : throw new InvalidOperationException($"{field} must be a full hyphenated GUID.");

    private static bool ValidFilter(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 4096;

    private static string RequiredString(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()! : throw new InvalidOperationException($"Expected {name} to be a string.");

    private static bool HasUniqueProperties(JsonElement element)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                    return false;
            }
        }
        catch (InvalidOperationException)
        {
            // A property name can contain an invalid Unicode escape.
            return false;
        }
        return true;
    }

    private static ReadOnlyMemory<byte> SerializePayload(ResponseBuffer buffer, object value, JsonSerializerOptions options)
    {
        using var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { MaxDepth = options.MaxDepth });
        JsonSerializer.Serialize(writer, value, options);
        writer.Flush();
        return buffer.WrittenMemory;
    }

    private static ReadOnlyMemory<byte> SerializeToolFrame(JsonElement? id, ToolResult tool,
        ResponseBuffer frame, ResponseBuffer payload)
    {
        var result = tool.IncludeText
            ? SerializePayload(payload, tool.Payload, tool.Batch ? ResponseOptions : PayloadOptions)
            : default;
        var options = tool.Batch ? BatchResponseOptions : ResponseOptions;
        using var writer = new Utf8JsonWriter(frame, new JsonWriterOptions { MaxDepth = options.MaxDepth });
        writer.WriteStartObject();
        writer.WriteString("jsonrpc", "2.0");
        writer.WritePropertyName("id");
        if (id.HasValue)
            id.Value.WriteTo(writer);
        else
            writer.WriteNullValue();
        writer.WriteStartObject("result");
        writer.WriteStartArray("content");
        if (tool.IncludeText)
        {
            writer.WriteStartObject();
            writer.WriteString("type", "text");
            writer.WritePropertyName("text");
            WriteText(writer, result.Span);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        if (tool.Structured)
        {
            writer.WritePropertyName("structuredContent");
            if (tool.IncludeText)
                writer.WriteRawValue(result.Span, skipInputValidation: true);
            else
                JsonSerializer.Serialize(writer, tool.Payload, options);
        }
        writer.WriteEndObject();
        writer.WriteEndObject();
        writer.Flush();
        frame.GetSpan(1)[0] = (byte)'\n';
        frame.Advance(1);
        return frame.WrittenMemory;
    }

    private static void WriteText(Utf8JsonWriter writer, ReadOnlySpan<byte> text)
    {
        // Encode text in segments to avoid a full-size temporary copy for JSON escaping.
        const int segmentBytes = 4096;
        if (text.Length <= segmentBytes)
        {
            writer.WriteStringValue(text);
            return;
        }
        while (text.Length > segmentBytes)
        {
            writer.WriteStringValueSegment(text[..segmentBytes], isFinalSegment: false);
            text = text[segmentBytes..];
        }
        writer.WriteStringValueSegment(text, isFinalSegment: true);
    }

    private static byte[] SerializeError(JsonElement? id, int code, string message) =>
        JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, error = new { code, message } });

    private static void WriteLine(Stream stdout, ReadOnlySpan<byte> message)
    {
        stdout.Write(message);
        stdout.WriteByte((byte)'\n');
        stdout.Flush();
    }
}
