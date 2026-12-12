using System.Security.Cryptography;
using System.Text.Json;

namespace TokenForge.Core;

public sealed record PublishedScopeAuditResult(string Sha256, JsonElement? Metadata, JsonElement? CatalogVerification,
    JsonElement? PublishedPermissionClaims, JsonElement? TenantConsentEvidence, JsonElement? TokenScopeObservations,
    IReadOnlyDictionary<string, string> ScopeSourceSha256);

public sealed partial class PublishedCatalog
{
    private sealed record AuditedClient(JsonElement Metadata, JsonElement Verification);
    private sealed record AuditedPair(JsonElement Claims, JsonElement Consent, JsonElement Rows,
        PublishedScopeObservation[] Observations, Dictionary<string, string> SourceHashes);
    private sealed record PrivateScopeAudit(string Sha256, Dictionary<Guid, AuditedClient> Clients,
        Dictionary<(Guid, Guid), AuditedPair> Pairs);
    private PrivateScopeAudit? privateScopeAudit;

    /// <summary>Loads an operator-selected private audit, independently pinned by a v3 manifest.</summary>
    public static PublishedCatalog LoadVerifiedPrivateScopeAudit(string snapshotDirectory, string revision,
        string trustedManifestPath, string privateAuditPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privateAuditPath);
        return LoadVerified(snapshotDirectory, revision, trustedManifestPath, null, privateAuditPath: privateAuditPath);
    }

    public static PublishedScopeEvidenceResult LookupPrivateScopeAudit(string snapshotDirectory, string revision,
        string trustedManifestPath, string privateAuditPath, Guid appId, Guid resourceId, bool includeNonVerified = false) =>
        LookupPrivateScopeAudit(snapshotDirectory, revision, trustedManifestPath, privateAuditPath, appId, resourceId,
            includeNonVerified, false);

    public static PublishedScopeEvidenceResult LookupPrivateScopeAudit(string snapshotDirectory, string revision,
        string trustedManifestPath, string privateAuditPath, Guid appId, Guid resourceId, bool includeNonVerified,
        bool evidenceSummary)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privateAuditPath);
        var result = LoadVerified(snapshotDirectory, revision, trustedManifestPath, null, [appId], [(appId, resourceId)],
            privateAuditPath).GetScopeEvidence(appId, resourceId, includeNonVerified);
        return evidenceSummary ? SummarizePinnedScopeEvidence(result) : result;
    }

    private PublishedScopeEvidenceResult GetAuditedScopeEvidence(Guid appId, Guid resourceId, bool includeNonVerified)
    {
        var audit = privateScopeAudit!;
        audit.Clients.TryGetValue(appId, out var client);
        audit.Pairs.TryGetValue((appId, resourceId), out var pair);
        return new PublishedScopeEvidenceResult(2, Revision, appId, resourceId,
            Search(new PublishedCatalogQuery(AppId: appId, ResourceId: resourceId, IncludeNonVerified: includeNonVerified)),
            null, pair?.Observations ?? [], LookupDisclaimer)
        {
            Audit = new PublishedScopeAuditResult(audit.Sha256, client?.Metadata, client?.Verification,
                pair?.Claims, pair?.Consent, pair?.Rows, pair?.SourceHashes ?? new Dictionary<string, string>()),
        };
    }

    private static PrivateScopeAudit ReadPrivateScopeAudit(string path, JsonElement digest, string revision,
        Dictionary<string, byte[]> snapshotHashes, HashSet<Guid>? selectedClients,
        HashSet<(Guid ClientId, Guid ResourceId)>? selectedPairs)
    {
        if (digest.ValueKind != JsonValueKind.String ||
            digest.GetString() is not { Length: 64 } hex || !hex.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid private scope audit digest.");
        var bytes = ReadBoundedBytes(path, MaxScopeExportBytes);
        if (!SHA256.HashData(bytes).AsSpan().SequenceEqual(Convert.FromHexString(hex)))
            throw PinMismatch("The private scope audit digest does not match the trusted manifest.");

        using var document = ParseBytes(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var root = document.RootElement;
        var catalog = root.GetProperty("catalog");
        if (Text(root, "format") != "TokenForgeObservedClientAudit" ||
            root.GetProperty("schemaVersion").GetInt32() != 1 ||
            Text(catalog, "commit") != revision || Text(root, "disclaimer") != ExportDisclaimer)
            throw new InvalidDataException("Invalid private scope audit format or revision.");

        var pinnedFiles = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in catalog.GetProperty("sources").EnumerateArray())
        {
            if (Text(file, "path") is not string name || !pinnedFiles.Add(name) ||
                !snapshotHashes.TryGetValue(name, out var expected) ||
                !string.Equals(Text(file, "sha256"), Convert.ToHexString(expected), StringComparison.OrdinalIgnoreCase))
                throw PinMismatch("The private scope audit was built from different catalog files.");
        }
        if (pinnedFiles.Count != snapshotHashes.Count)
            throw new InvalidDataException("The private scope audit must identify all three catalog files.");

        var verifiedIds = new HashSet<Guid>();
        foreach (var item in catalog.GetProperty("verifiedIds").EnumerateArray())
        {
            if (item.GetString() is not string id || !Guid.TryParseExact(id, "D", out Guid appId) ||
                appId == Guid.Empty || id != appId.ToString("D") || !verifiedIds.Add(appId))
                throw new InvalidDataException("Invalid private scope audit verified IDs.");
        }
        var sources = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in root.GetProperty("scopeSources").EnumerateArray())
        {
            if (Text(source, "path") is not { Length: > 0 } sourcePath ||
                Text(source, "sha256") is not { Length: 64 } hash || !hash.All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid scope observation source.");
            sources.Add(sourcePath, hash);
        }
        var clients = new Dictionary<Guid, AuditedClient>();
        var clientIds = new HashSet<Guid>();
        foreach (var row in root.GetProperty("clients").EnumerateArray())
        {
            if (!TryReadId(row, "AppId", out var client) || !verifiedIds.Contains(client) || !clientIds.Add(client))
                throw new InvalidDataException("Invalid private scope audit client.");
            var metadata = row.GetProperty("after");
            var verification = row.GetProperty("catalogVerification");
            RequireObject(metadata, "private audit metadata");
            RequireObject(verification, "private audit verification");
            if (selectedClients == null || selectedClients.Contains(client))
                clients.Add(client, new AuditedClient(metadata.Clone(), verification.Clone()));
        }
        var pairs = new Dictionary<(Guid, Guid), AuditedPair>();
        var pairIds = new HashSet<(Guid, Guid)>();
        var observedClientIds = new HashSet<Guid>();
        long observationCount = 0;
        foreach (var row in root.GetProperty("pairs").EnumerateArray())
        {
            if (!TryReadId(row, "AppId", out var client) || !clientIds.Contains(client) ||
                !TryReadId(row, "ResourceId", out var resource) || !verifiedIds.Contains(resource) ||
                !pairIds.Add((client, resource)))
                throw new InvalidDataException("Invalid private scope audit pair.");
            var claims = row.GetProperty("publishedPermissionClaims");
            var consent = row.GetProperty("tenantConsentEvidence");
            var observations = row.GetProperty("tokenScopeObservations");
            var events = consent.GetProperty("observations");
            if (claims.ValueKind != JsonValueKind.Array || observations.GetArrayLength() == 0 ||
                Text(consent, "status") != (events.GetArrayLength() == 0 ? "unknown" : "observed"))
                throw new InvalidDataException("Invalid private scope audit evidence.");
            observedClientIds.Add(client);
            observationCount += observations.GetArrayLength();
            bool retain = selectedPairs == null || selectedPairs.Contains((client, resource));
            var hashes = retain ? new Dictionary<string, string>(StringComparer.Ordinal) : null;
            var decoded = retain ? new List<PublishedScopeObservation>() : null;
            foreach (var observation in observations.EnumerateArray())
            {
                var parsed = ReadScopeObservation(observation, true);
                if (parsed.ClientId != client || parsed.ResourceId != resource ||
                    Text(observation, "SourcePath") is not string sourcePath || !sources.TryGetValue(sourcePath, out var hash))
                    throw new InvalidDataException("Invalid private scope audit observation binding.");
                hashes?.TryAdd(sourcePath, hash);
                decoded?.Add(parsed);
            }
            if (retain)
                pairs.Add((client, resource), new AuditedPair(claims.Clone(), consent.Clone(), observations.Clone(),
                    decoded!.ToArray(), hashes!));
        }
        var coverage = root.GetProperty("coverage");
        if (!clientIds.SetEquals(observedClientIds) || coverage.GetProperty("clients").GetInt32() != clientIds.Count ||
            coverage.GetProperty("pairs").GetInt32() != pairIds.Count ||
            coverage.GetProperty("observations").GetInt64() != observationCount)
            throw new InvalidDataException("Private scope audit coverage does not match its evidence.");
        return new PrivateScopeAudit(hex.ToLowerInvariant(), clients, pairs);
    }
}
