using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using TokenForge.Core;

internal static class NativeCatalogMcpServer
{
    private const int DefaultPageSize = NativePublishedCatalogCommand.DefaultPageSize;
    private const int MaxPageSize = NativePublishedCatalogCommand.MaxPageSize;
    private const int MaxBatchIds = 25;
    private const int MaxBatchRowBytes = 4 * 1024 * 1024;
    private const string ProtocolVersion = "2025-11-25";
    // Allow the same depth as a standalone catalog result inside the two MCP envelope objects.
    // A batch adds two payload levels around each independently validated row.
    private static readonly JsonSerializerOptions ResponseOptions = new() { MaxDepth = 64 + 2 };
    private static readonly JsonSerializerOptions BatchPayloadOptions = new() { MaxDepth = 64 + 2 };
    private static readonly JsonSerializerOptions BatchResponseOptions = new() { MaxDepth = 64 + 4 };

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
            "description":"Find candidates by name, grant or tenancy. Filters combine. Ascending AppId order. If NextOffset is non-null, reuse the query with that offset.",
            "annotations":{"readOnlyHint":true,"openWorldHint":false},
            "inputSchema":{
              "type":"object","additionalProperties":false,
              "properties":{
                "appId":{"type":"string","format":"uuid"},
                "name":{"type":"string","pattern":"\\S","maxLength":4096,"description":"Case-insensitive application name substring."},
                "resourceId":{"type":"string","format":"uuid"},
                "scopes":{"type":"array","items":{"type":"string","pattern":"\\S","maxLength":4096},"description":"All case-sensitive scopes must match one grant row on the matching claim, for resourceId when set."},
                "tenancyEvidence":{"enum":["owner-outside-target-tenant","owner-not-outside-target-tenant","unknown"]},
                "includeNonVerified":{"type":"boolean","default":false},
                "pageSize":{"type":"integer","minimum":1,"maximum":100,"default":25},
                "offset":{"type":"integer","minimum":0,"maximum":2147483647,"default":0},
                "projection":{"enum":["full","compact"],"default":"full","description":"Use compact for candidate IDs, matched names and verification. Use full for filter-matched evidence or get_application for exact AppId details with the same includeNonVerified."}
              }
            }
          },
          {
            "name":"get_application",
            "description":"Get full evidence by exact AppId (zero or one match). Both tools default to verified only. Set includeNonVerified for both partitions.",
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
          "description":"Get published claims and dated anonymous observations for an exact app and resource. includeNonVerified applies to published claims.",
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
          "description":"Get full evidence for 1 to 25 known AppIds in one call. Results preserve request order and repeats. A miss has a null Application. Use smaller batches if results are large.",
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

    private sealed record ScopeEvidenceArguments(string AppId, string ResourceId, bool IncludeNonVerified = false);

    private sealed record PlanArguments(string ResourceId, string[] Scopes);

    private sealed record SearchArguments(string? AppId, string? Name, string? ResourceId,
        string[]? Scopes, string? TenancyEvidence, bool IncludeNonVerified = false,
        int PageSize = DefaultPageSize, int Offset = 0, string Projection = "full");

    private sealed record GetArguments(string AppId, bool IncludeNonVerified = false);
    private sealed record GetManyArguments(string[] AppIds, bool IncludeNonVerified = false);
    private sealed record ToolResult(object Payload, bool Structured, bool IncludeText, bool Batch);

    public static int Run(PublishedCatalog catalog, Guid? authorizedClient, bool structuredCatalogResults, bool batchLookups)
    {
        var tools = CatalogToolList.GetProperty("tools").EnumerateArray().ToList();
        if (authorizedClient.HasValue)
            tools.Add(PlanTool);
        if (catalog.HasScopeEvidence)
            tools.Add(ScopeEvidenceTool);
        if (batchLookups)
            tools.Add(BatchLookupTool);
        object toolList = authorizedClient.HasValue || catalog.HasScopeEvidence || batchLookups
            ? new { tools }
            : CatalogToolList;
        string? version = null;
        bool ready = false;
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
                    if (requestId.ValueKind is not (JsonValueKind.String or JsonValueKind.Number))
                        throw new InvalidOperationException("Expected a string or numeric request ID.");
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
                        result = Call(catalog, authorizedClient, parameters, version != "2025-03-26",
                            structuredCatalogResults, batchLookups);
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
                Write(SerializeError(id, errorCode, message));
                continue;
            }
            string response;
            try
            {
                response = SerializeResponse(id, result);
            }
            catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException)
            {
                response = SerializeError(id, -32603, "Catalog response could not be serialized.");
            }
            Write(response);
        }
        return 0;
    }

    private static ToolResult Call(PublishedCatalog catalog, Guid? authorizedClient, JsonElement parameters,
        bool structured, bool structuredCatalogResults, bool batchLookups)
    {
        var tool = RequiredString(parameters, "name");
        var arguments = parameters.TryGetProperty("arguments", out var provided)
            ? provided : JsonSerializer.SerializeToElement(new { });
        if (arguments.ValueKind != JsonValueKind.Object ||
            arguments.EnumerateObject().Any(property => property.Value.ValueKind == JsonValueKind.Null))
            throw new InvalidOperationException("Tool arguments must be an object with non-null values.");

        object result = tool switch
        {
            "search_applications" => Search(catalog, arguments.Deserialize<SearchArguments>(ToolArguments)!),
            "get_application" => Get(catalog, arguments.Deserialize<GetArguments>(ToolArguments)!),
            "get_applications" when batchLookups =>
                GetMany(catalog, arguments.Deserialize<GetManyArguments>(ToolArguments)!),
            "get_scope_evidence" when catalog.HasScopeEvidence =>
                GetScopeEvidence(catalog, arguments.Deserialize<ScopeEvidenceArguments>(ToolArguments)!),
            "plan_token_request" when authorizedClient.HasValue =>
                Plan(catalog, authorizedClient.Value, arguments.Deserialize<PlanArguments>(ToolArguments)!),
            _ => throw new InvalidOperationException("Unknown catalog tool.")
        };
        bool includeText = !structured || !structuredCatalogResults || tool == "plan_token_request";
        return new ToolResult(result, structured, includeText, tool == "get_applications");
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

    private static object Search(PublishedCatalog catalog, SearchArguments args)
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
        return NativePublishedCatalogCommand.Search(catalog, query, args.Projection, args.PageSize, args.Offset);
    }

    private static PublishedScopeEvidenceResult GetScopeEvidence(PublishedCatalog catalog, ScopeEvidenceArguments args) =>
        catalog.GetScopeEvidence(ParseId(args.AppId, "appId"), ParseId(args.ResourceId, "resourceId"), args.IncludeNonVerified);

    private static PublishedCatalogResult Get(PublishedCatalog catalog, GetArguments args) =>
        catalog.GetApplication(ParseId(args.AppId, "appId"), args.IncludeNonVerified);

    private static object GetMany(PublishedCatalog catalog, GetManyArguments args)
    {
        if (args.AppIds is not { Length: >= 1 and <= MaxBatchIds })
            throw new InvalidOperationException($"Provide 1 to {MaxBatchIds} appIds.");
        var ids = args.AppIds.Select(value => ParseId(value, "Each appId")).ToArray();
        var rows = new Dictionary<Guid, (JsonElement Value, int Bytes)>();
        var results = new JsonElement[ids.Length];
        int remaining = MaxBatchRowBytes;
        for (int i = 0; i < ids.Length; i++)
        {
            Guid id = ids[i];
            if (!rows.TryGetValue(id, out var row))
            {
                var match = catalog.GetApplication(id, args.IncludeNonVerified).Applications.SingleOrDefault();
                var bytes = JsonSerializer.SerializeToUtf8Bytes(new { AppId = id, Application = match });
                CheckBatchSize(bytes.Length, remaining);
                row = (JsonElement.Parse(bytes), bytes.Length);
                rows.Add(id, row);
            }
            CheckBatchSize(row.Bytes, remaining);
            remaining -= row.Bytes;
            results[i] = row.Value;
        }
        return new { SchemaVersion = 1, CatalogRevision = catalog.Revision, Results = results };
    }

    private static void CheckBatchSize(int bytes, int remaining)
    {
        if (bytes > remaining)
            throw new InvalidOperationException("Batch result exceeds 4 MiB. Use fewer appIds or individual get_application calls.");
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

    private static string SerializeResponse(JsonElement? id, object result)
    {
        var options = ResponseOptions;
        if (result is ToolResult tool)
        {
            if (tool.Batch)
                options = BatchResponseOptions;
            object[] content = tool.IncludeText
                ? [new { type = "text", text = JsonSerializer.Serialize(tool.Payload, tool.Batch ? BatchPayloadOptions : null) }]
                : [];
            result = tool.Structured ? new { content, structuredContent = tool.Payload } : new { content };
        }
        return JsonSerializer.Serialize(new { jsonrpc = "2.0", id, result }, options);
    }

    private static string SerializeError(JsonElement? id, int code, string message) =>
        JsonSerializer.Serialize(new { jsonrpc = "2.0", id, error = new { code, message } });

    private static void Write(string message)
    {
        Console.WriteLine(message);
        Console.Out.Flush();
    }
}
