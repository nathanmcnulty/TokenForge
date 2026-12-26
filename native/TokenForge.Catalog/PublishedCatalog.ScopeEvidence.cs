using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace TokenForge.Core;

public sealed record PublishedScopeObservation(Guid ClientId, Guid ResourceId, DateTimeOffset ObservedAt,
    IReadOnlyList<string> Scopes, string Evidence, bool SignatureValidated);

public sealed record PublishedScopeEvidenceResult(int SchemaVersion, string CatalogRevision,
    Guid AppId, Guid ResourceId, PublishedCatalogResult PublishedClaims,
    string? PublicScopeExportSha256, IReadOnlyList<PublishedScopeObservation> AnonymousObservations,
    string Disclaimer)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PublishedScopeAuditResult? Audit { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PublishedCatalogEvidenceSummary? EvidenceSummary { get; init; }
}

public sealed partial class PublishedCatalog
{
    private const int MaxScopeExportBytes = 64 * 1024 * 1024;
    private const string AnonymousEvidence = "AnonymousTenantTokenObservation";
    private const string ExportDisclaimer =
        "Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.";
    private const string LookupDisclaimer =
        "Claims and observations describe specific sources and contexts. Missing evidence leaves access unknown.";
    private static readonly Regex ScopeName = new(@"\A[A-Za-z0-9_.-]{1,256}\z", RegexOptions.CultureInvariant);

    private sealed record ScopeEvidence(string Sha256, ILookup<(Guid, Guid), PublishedScopeObservation> Observations);
    private ScopeEvidence? scopeEvidence;

    public bool HasScopeEvidence => scopeEvidence != null || privateScopeAudit != null;

    /// <summary>Loads the catalog and anonymous public scope export using a trusted v2 manifest
    /// that pins the catalog revision and all four input digests.</summary>
    public static PublishedCatalog LoadVerifiedScopeEvidence(string snapshotDirectory, string revision,
        string trustedManifestPath, string publicScopeExportPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publicScopeExportPath);
        return LoadVerified(snapshotDirectory, revision, trustedManifestPath, publicScopeExportPath);
    }

    /// <summary>Validates the complete pinned snapshot and scope export and returns evidence for one pair.</summary>
    public static PublishedScopeEvidenceResult LookupScopeEvidence(string snapshotDirectory, string revision,
        string trustedManifestPath, string publicScopeExportPath, Guid appId, Guid resourceId,
        bool includeNonVerified = false) => LookupScopeEvidence(snapshotDirectory, revision, trustedManifestPath,
            publicScopeExportPath, appId, resourceId, includeNonVerified, false);

    public static PublishedScopeEvidenceResult LookupScopeEvidence(string snapshotDirectory, string revision,
        string trustedManifestPath, string publicScopeExportPath, Guid appId, Guid resourceId,
        bool includeNonVerified, bool evidenceSummary)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publicScopeExportPath);
        var result = LoadVerified(snapshotDirectory, revision, trustedManifestPath, publicScopeExportPath,
            [appId], [(appId, resourceId)]).GetScopeEvidence(appId, resourceId, includeNonVerified);
        return evidenceSummary ? SummarizePinnedScopeEvidence(result) : result;
    }

    /// <summary>Validates a pinned snapshot and one scope evidence input, retaining only requested pairs.</summary>
    public static IReadOnlyDictionary<(Guid AppId, Guid ResourceId), PublishedScopeEvidenceResult> LookupScopeEvidenceBatch(
        string snapshotDirectory, string revision, string trustedManifestPath, string? publicScopeExportPath,
        string? privateAuditPath, IEnumerable<(Guid AppId, Guid ResourceId)> pairs,
        bool includeNonVerified = false, bool evidenceSummary = false)
    {
        if ((publicScopeExportPath is null) == (privateAuditPath is null))
            throw new ArgumentException("Supply exactly one scope evidence input.");
        ArgumentException.ThrowIfNullOrWhiteSpace(publicScopeExportPath ?? privateAuditPath);
        var selected = pairs.ToHashSet();
        if (selected.Count == 0 || selected.Any(pair => pair.AppId == Guid.Empty || pair.ResourceId == Guid.Empty))
            throw new ArgumentException("Scope evidence requires at least one non-empty application/resource pair.", nameof(pairs));
        var catalog = LoadVerified(snapshotDirectory, revision, trustedManifestPath, publicScopeExportPath,
            selected.Select(pair => pair.AppId).ToHashSet(), selected, privateAuditPath);
        return selected.ToDictionary(pair => pair, pair => evidenceSummary
            ? catalog.GetScopeEvidenceWithSummary(pair.AppId, pair.ResourceId, includeNonVerified)
            : catalog.GetScopeEvidence(pair.AppId, pair.ResourceId, includeNonVerified));
    }

    public PublishedScopeEvidenceResult GetScopeEvidence(Guid appId, Guid resourceId, bool includeNonVerified = false)
    {
        if (appId == Guid.Empty || resourceId == Guid.Empty)
            throw new InvalidOperationException("Scope evidence lookup requires non-empty application and resource IDs.");
        if (privateScopeAudit != null)
            return GetAuditedScopeEvidence(appId, resourceId, includeNonVerified);
        var evidence = scopeEvidence ?? throw new InvalidOperationException("Public scope evidence is unavailable.");
        return new PublishedScopeEvidenceResult(1, Revision, appId, resourceId,
            Search(new PublishedCatalogQuery(AppId: appId, ResourceId: resourceId, IncludeNonVerified: includeNonVerified)),
            evidence.Sha256, evidence.Observations[(appId, resourceId)].ToArray(), LookupDisclaimer);
    }

    private static ScopeEvidence ReadScopeEvidence(string path, JsonElement digest,
        HashSet<(Guid ClientId, Guid ResourceId)>? selectedPairs)
    {
        if (digest.ValueKind != JsonValueKind.String ||
            digest.GetString() is not { Length: 64 } hex || !hex.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid public scope export digest.");

        var bytes = ReadBoundedBytes(path, MaxScopeExportBytes);
        if (!SHA256.HashData(bytes).AsSpan().SequenceEqual(Convert.FromHexString(hex)))
            throw PinMismatch("The public scope export digest does not match the trusted manifest. Restore the pinned export or correct --public-scope-export.");

        using var document = ParseBytes(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 3 ||
            root.GetProperty("SchemaVersion").GetInt32() != 1 || Text(root, "Disclaimer") != ExportDisclaimer)
            throw new InvalidDataException("Invalid public scope export.");

        // Validate each row before restricting the retained observations to the requested pair.
        var observations = root.GetProperty("Observations").EnumerateArray().Select(ReadScopeObservation);
        if (selectedPairs != null)
            observations = observations.Where(row => selectedPairs.Contains((row.ClientId, row.ResourceId)));
        return new ScopeEvidence(hex.ToLowerInvariant(), observations.ToLookup(row => (row.ClientId, row.ResourceId)));
    }

    private static PublishedScopeObservation ReadScopeObservation(JsonElement row) => ReadScopeObservation(row, false);

    private static PublishedScopeObservation ReadScopeObservation(JsonElement row, bool audit)
    {
        if (row.ValueKind != JsonValueKind.Object || row.EnumerateObject().Count() != (audit ? 7 : 6) ||
            !TryReadId(row, "ClientId", out var client) || !TryReadId(row, "ResourceId", out var resource) ||
            Text(row, "Evidence") != AnonymousEvidence)
            throw new InvalidDataException("Invalid public scope observation.");
        var signature = row.GetProperty("SignatureValidated").ValueKind;
        if (signature != JsonValueKind.False && (!audit || signature != JsonValueKind.True))
            throw new InvalidDataException("Invalid public scope observation signature status.");

        var date = row.GetProperty("ObservedAt");
        // Require an explicit zone so a publication denotes the same instant on every host.
        if (date.GetString() is not string timestamp || timestamp.Length <= 19 ||
            !(timestamp.EndsWith('Z') || (timestamp.Length >= 25 && timestamp[^6] is '+' or '-')) ||
            !date.TryGetDateTimeOffset(out var observedAt))
            throw new InvalidDataException("Invalid public scope observation timestamp.");

        var scopes = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var scope in row.GetProperty("Scopes").EnumerateArray())
        {
            if (scope.GetString() is not string name || !ScopeName.IsMatch(name) || !seen.Add(name))
                throw new InvalidDataException("Invalid or duplicate public scope name.");
            scopes.Add(name);
        }
        if (scopes.Count == 0)
            throw new InvalidDataException("A scope observation must contain at least one scope.");
        return new PublishedScopeObservation(client, resource, observedAt.ToUniversalTime(),
            scopes.AsReadOnly(), AnonymousEvidence, signature == JsonValueKind.True);
    }

    private static bool TryReadId(JsonElement row, string field, out Guid id)
    {
        string? text = Text(row, field);
        return Guid.TryParseExact(text, "D", out id) && id != Guid.Empty && text == id.ToString("D");
    }
}
