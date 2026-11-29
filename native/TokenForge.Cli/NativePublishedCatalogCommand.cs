using System.Text.Json;
using TokenForge.Core;

internal static class NativePublishedCatalogCommand
{
    public static int Run(string[] args)
    {
        bool detail = args[1] == "get";
        bool mcp = args[1] == "mcp";
        string? snapshot = null, revision = null, name = null;
        Guid? id = null, resource = null, authorizedClient = null;
        CatalogTenancyEvidence? tenancy = null;
        bool includeNonVerified = false;
        var scopes = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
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
            if (mcp && option is not ("--snapshot" or "--revision" or "--authorized-client-id"))
                throw new NativeCatalogArgumentException("MCP accepts --snapshot, --revision, and optional --authorized-client-id.");
            if (!seen.Add(option) && option != "--scope")
                throw new NativeCatalogArgumentException("An option may only be specified once, except --scope.");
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
                case "--authorized-client-id" when mcp:
                    if (!Guid.TryParseExact(ReadValue(ref i), "D", out var client) || client == Guid.Empty)
                        throw new NativeCatalogArgumentException("--authorized-client-id requires a non-empty GUID.");
                    authorizedClient = client;
                    break;
                case "--id": id = ParseGuid(ReadValue(ref i)); break;
                case "--name" when !detail: name = ReadValue(ref i); break;
                case "--resource" when !detail: resource = ParseGuid(ReadValue(ref i)); break;
                case "--scope" when !detail: scopes.Add(ReadValue(ref i)); break;
                case "--tenancy-evidence" when !detail:
                    tenancy = ReadTenancy(ReadValue(ref i)) ?? throw new NativeCatalogArgumentException("Invalid --tenancy-evidence filter.");
                    break;
                default: throw new NativeCatalogArgumentException("Unrecognized option for this catalog command.");
            }
        }
        if (snapshot == null || revision == null)
            throw new NativeCatalogArgumentException("--snapshot and --revision are required.");
        if (detail && !id.HasValue)
            throw new NativeCatalogArgumentException("catalog get requires --id.");

        if (mcp)
            return StartMcp(snapshot, revision, authorizedClient);

        var catalog = Load(snapshot, revision);

        var result = detail
            ? catalog.GetApplication(id!.Value, includeNonVerified)
            : catalog.Search(new PublishedCatalogQuery(id, name, resource, scopes, tenancy, includeNonVerified));
        Console.WriteLine(JsonSerializer.Serialize(result));
        return 0;
    }

    private static int StartMcp(string snapshot, string revision, Guid? authorizedClient)
    {
        PublishedCatalog catalog;
        try
        {
            catalog = Load(snapshot, revision);
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return StartupError("MissingCatalogInput", "Provide all three published catalog files in --snapshot.");
        }
        catch (Exception error) when (error is JsonException or InvalidDataException or FormatException
            or KeyNotFoundException or InvalidOperationException or ArgumentException)
        {
            return StartupError("InvalidCatalogInput", "Replace the files in --snapshot with a valid published catalog.");
        }

        return NativeCatalogMcpServer.Run(catalog, authorizedClient);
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

    private static PublishedCatalog Load(string snapshot, string revision)
    {
        if (!PublishedCatalog.IsValidRevision(revision))
            throw new NativeCatalogArgumentException("--revision requires a full 40-character hexadecimal catalog revision.");

        using var verified = Read(snapshot, "applications.json");
        using var nonVerified = Read(snapshot, "applications.non-verified.json");
        using var evidence = Read(snapshot, "applications.verified-evidence.json");
        return new PublishedCatalog(revision, verified.RootElement, nonVerified.RootElement, evidence.RootElement);
    }

    private static JsonDocument Read(string directory, string file)
    {
        using var stream = File.OpenRead(Path.Combine(directory, file));
        if (stream.Length > 128 * 1024 * 1024)
            throw new InvalidDataException("Published catalog file exceeds the size limit.");
        return JsonDocument.Parse(stream);
    }
}

internal sealed class NativeCatalogArgumentException(string message) : Exception(message);
