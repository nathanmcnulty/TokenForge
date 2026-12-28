using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TokenForge.Core;

public enum CatalogTenancyEvidence { OwnerOutsideTargetTenant, Unknown, OwnerNotOutsideTargetTenant }

public sealed record PublishedCatalogQuery(Guid? AppId = null, string? Name = null,
    Guid? ResourceId = null, IReadOnlyList<string>? Scopes = null,
    CatalogTenancyEvidence? TenancyEvidence = null, bool IncludeNonVerified = false);

public sealed record PublishedCatalogResult(int SchemaVersion, string CatalogRevision,
    int Count, IReadOnlyList<PublishedCatalogMatch> Applications)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PublishedCatalogEvidenceSummary? EvidenceSummary { get; init; }
}

public sealed record PublishedCatalogMatch(Guid AppId, string Partition,
    JsonElement? VerificationEvidence, string? Disposition, string? Reason,
    IReadOnlyList<PublishedCatalogMetadata> MatchingEvidence, IReadOnlyList<string> UnknownFields);

public sealed record PublishedCatalogCompactResult(int SchemaVersion, string CatalogRevision,
    int Count, IReadOnlyList<PublishedCatalogCompactMatch> Applications);

public sealed record PublishedCatalogCompactMatch(Guid AppId, string Partition,
    JsonElement? VerificationEvidence, string? Disposition, string? Reason,
    IReadOnlyList<string> UnknownFields, IReadOnlyList<string> MatchedNames);

public sealed record PublishedCatalogMetadata(string Record, string? ObservedAtUtc,
    JsonElement? MetadataConflicts, IReadOnlyList<PublishedCatalogClaim> Claims);

public sealed record PublishedCatalogClaim(string? Source, IReadOnlyDictionary<string, JsonElement> Claim,
    IReadOnlyList<JsonElement> MatchingGrants);

public sealed partial class PublishedCatalog
{
    private const int MaxSnapshotBytes = 128 * 1024 * 1024;
    private const int MaxManifestBytes = 16 * 1024;
    private const int MaxIndexedResources = 4096;
    private const int MaxIndexedResourceMemberships = 250_000;
    private const int MaxIndexedNames = 50_000;
    private const int MaxIndexedNameCharacters = 4 * 1024 * 1024;
    private const string VerifiedFile = "applications.json";
    private const string NonVerifiedFile = "applications.non-verified.json";
    private const string EvidenceFile = "applications.verified-evidence.json";
    private static readonly object PinMismatchHintKey = new();

    public string Revision { get; }
    public bool ManifestValidated { get; private init; }
    public int VerifiedApplicationCount => orderedVerifiedEntries.Length;
    public int NonVerifiedApplicationCount => orderedEntries.Length - orderedVerifiedEntries.Length;
    private readonly Dictionary<Guid, Entry> entries = new();
    private readonly Lazy<Dictionary<Guid, List<Entry>>?> resourceCandidates;
    private readonly Lazy<NameIndex?> nameCandidates;
    private int resourceSearchSeen;
    private int nameSearchSeen;
    private Entry[] orderedEntries = [];
    private Entry[] orderedVerifiedEntries = [];

    private sealed record Entry(Guid Id, bool Verified, JsonElement Records,
        JsonElement? Evidence, string? Disposition, string? Reason);
    private readonly record struct NamedEntry(Entry Entry, string[] Names);
    private sealed record NameIndex(List<NamedEntry> Entries, Dictionary<Guid, string[]> ById);

    public static bool IsValidRevision(string? revision) =>
        revision is { Length: 40 } && revision.All(Uri.IsHexDigit);

    /// <summary>Returns the redacted recovery hint for a trusted catalog pin mismatch, if present.</summary>
    public static string? GetPinMismatchHint(InvalidDataException error) =>
        error.Data[PinMismatchHintKey] as string;

    private static InvalidDataException PinMismatch(string hint)
    {
        var error = new InvalidDataException(hint);
        error.Data[PinMismatchHintKey] = hint;
        return error;
    }

    /// <summary>Loads the three catalog files using a caller-supplied revision label.</summary>
    /// <exception cref="FileNotFoundException">A required snapshot file is missing.</exception>
    /// <exception cref="DirectoryNotFoundException">The snapshot directory is missing.</exception>
    /// <exception cref="InvalidDataException">A file exceeds 128 MiB or the catalog fails validation.</exception>
    /// <exception cref="JsonException">A snapshot file contains malformed JSON.</exception>
    public static PublishedCatalog Load(string snapshotDirectory, string revision)
        => LoadSnapshot(snapshotDirectory, revision, null);

    /// <summary>Checks the expected revision and all three file digests against an independently
    /// trusted local manifest before returning the catalog.</summary>
    /// <remarks>The caller supplies the manifest through a trusted channel and protects it from
    /// modification. The loader checks integrity against its contents.</remarks>
    public static PublishedCatalog LoadVerified(string snapshotDirectory, string revision, string trustedManifestPath)
        => LoadVerified(snapshotDirectory, revision, trustedManifestPath, null);

    /// <summary>Validates the complete snapshot and returns exact results for the distinct requested IDs.</summary>
    public static IReadOnlyDictionary<Guid, PublishedCatalogResult> LookupApplications(string snapshotDirectory,
        string revision, IEnumerable<Guid> appIds, bool includeNonVerified = false, string? trustedManifestPath = null)
    {
        var selectedIds = appIds.ToHashSet();
        var catalog = LoadSelection(snapshotDirectory, revision, selectedIds, trustedManifestPath);
        return selectedIds.ToDictionary(id => id, id => catalog.GetApplication(id, includeNonVerified));
    }

    /// <summary>Validates the complete snapshot and returns a catalog containing only the selected IDs.
    /// Searches and application counts on the returned catalog are scoped to that selection.</summary>
    public static PublishedCatalog LoadSelection(string snapshotDirectory, string revision,
        IEnumerable<Guid> appIds, string? trustedManifestPath = null) =>
        LoadSelection(snapshotDirectory, revision, appIds.ToHashSet(), trustedManifestPath);

    private static PublishedCatalog LoadSelection(string snapshotDirectory, string revision,
        HashSet<Guid> selectedIds, string? trustedManifestPath) =>
        trustedManifestPath == null
            ? LoadSnapshot(snapshotDirectory, revision, null, selectedIds)
            : LoadVerified(snapshotDirectory, revision, trustedManifestPath, null, selectedIds);

    private static PublishedCatalog LoadVerified(string snapshotDirectory, string revision,
        string trustedManifestPath, string? publicScopeExportPath, HashSet<Guid>? selectedIds = null,
        HashSet<(Guid ClientId, Guid ResourceId)>? selectedScopePairs = null, string? privateAuditPath = null)
    {
        if (!IsValidRevision(revision))
            throw new ArgumentException("Expected a full catalog revision.", nameof(revision));

        bool withScopes = publicScopeExportPath != null;
        bool withAudit = privateAuditPath != null;
        using var manifest = ParseBytes(ReadBoundedBytes(trustedManifestPath, MaxManifestBytes),
            new JsonDocumentOptions { AllowDuplicateProperties = false });
        var root = manifest.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != (withScopes || withAudit ? 4 : 3) ||
            !root.TryGetProperty("SchemaVersion", out var version) ||
            version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int schema) ||
            schema != (withAudit ? 3 : withScopes ? 2 : 1) ||
            !root.TryGetProperty("CatalogRevision", out var manifestRevision) ||
            manifestRevision.ValueKind != JsonValueKind.String ||
            !IsValidRevision(manifestRevision.GetString()) ||
            !root.TryGetProperty("Files", out var files) || files.ValueKind != JsonValueKind.Object ||
            files.EnumerateObject().Count() != 3)
            throw new InvalidDataException("Invalid catalog manifest.");

        var hashes = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string file in new[] { VerifiedFile, NonVerifiedFile, EvidenceFile })
        {
            if (!files.TryGetProperty(file, out var digest) || digest.ValueKind != JsonValueKind.String ||
                digest.GetString() is not { Length: 64 } hex || !hex.All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid catalog manifest file digest.");
            hashes.Add(file, Convert.FromHexString(hex));
        }
        if (!string.Equals(manifestRevision.GetString(), revision, StringComparison.OrdinalIgnoreCase))
            throw PinMismatch("--revision does not match the trusted manifest. Use the catalog revision in the independently trusted manifest.");

        var catalog = LoadSnapshot(snapshotDirectory, revision, hashes, selectedIds);
        if (publicScopeExportPath != null)
            catalog.scopeEvidence = ReadScopeEvidence(publicScopeExportPath,
                root.GetProperty("PublicScopeExportSha256"), selectedScopePairs);
        if (privateAuditPath != null)
            catalog.privateScopeAudit = ReadPrivateScopeAudit(privateAuditPath,
                root.GetProperty("PrivateAuditSha256"), catalog.Revision, hashes, selectedIds, selectedScopePairs);
        return catalog;
    }

    private static PublishedCatalog LoadSnapshot(string snapshotDirectory, string revision,
        Dictionary<string, byte[]>? hashes, HashSet<Guid>? selectedIds = null)
    {
        var catalog = new PublishedCatalog(revision) { ManifestValidated = hashes != null };
        // A selective lookup still checks duplicates across the complete snapshot.
        var seenIds = selectedIds == null ? null : new HashSet<Guid>();
        using (var verified = ReadSnapshotFile(snapshotDirectory, VerifiedFile, hashes))
        using (var evidence = ReadSnapshotFile(snapshotDirectory, EvidenceFile, hashes))
            catalog.AddVerified(verified.RootElement, evidence.RootElement, selectedIds, seenIds);
        using (var nonVerified = ReadSnapshotFile(snapshotDirectory, NonVerifiedFile, hashes))
            catalog.AddNonVerified(nonVerified.RootElement, selectedIds, seenIds);
        catalog.OrderEntries();
        return catalog;
    }

    private static JsonDocument ReadSnapshotFile(string directory, string file, Dictionary<string, byte[]>? hashes)
    {
        var bytes = ReadBoundedBytes(Path.Combine(directory, file), MaxSnapshotBytes);
        if (hashes != null && !SHA256.HashData(bytes).AsSpan().SequenceEqual(hashes[file]))
            throw PinMismatch($"The digest of {file} does not match the trusted manifest. Restore that file from the pinned revision.");
        return ParseBytes(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
    }

    private static byte[] ReadBoundedBytes(string path, int maxBytes)
    {
        using var stream = File.OpenRead(path);
        long length = stream.Length;
        if (length > maxBytes)
            throw new InvalidDataException("Published catalog input exceeds the size limit.");

        var bytes = new byte[(int)length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
            throw new InvalidDataException("Published catalog input grew during reading.");
        return bytes;
    }

    private static JsonDocument ParseBytes(ReadOnlyMemory<byte> bytes, JsonDocumentOptions options = default)
    {
        // Keep stream-parser BOM compatibility. Hash the complete file before taking this slice.
        if (bytes.Span.StartsWith("\uFEFF"u8))
            bytes = bytes[3..];
        return JsonDocument.Parse(bytes, options);
    }

    // Revision is the identity of the caller-supplied snapshot.
    public PublishedCatalog(string revision, JsonElement verified, JsonElement nonVerified,
        JsonElement verifiedEvidence)
        : this(revision)
    {
        // Callers can construct JsonElements with different parser options than the file reader.
        ValidateDocumentProperties(verified, 0);
        ValidateDocumentProperties(nonVerified, 0);
        ValidateDocumentProperties(verifiedEvidence, 0);
        AddVerified(verified, verifiedEvidence, null, null);
        AddNonVerified(nonVerified, null, null);
        OrderEntries();
    }

    private static void ValidateDocumentProperties(JsonElement element, int parentDepth)
    {
        if (element.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array))
            return;
        int depth = parentDepth + 1;
        if (depth > 64)
            throw new InvalidDataException("Published catalog input exceeds the JSON depth limit.");
        if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
                ValidateDocumentProperties(item, depth);
            return;
        }
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!names.Add(property.Name))
                throw new InvalidDataException("Duplicate published catalog JSON property.");
            ValidateDocumentProperties(property.Value, depth);
        }
    }

    private PublishedCatalog(string revision)
    {
        if (!IsValidRevision(revision))
            throw new ArgumentException("Expected a full catalog revision.", nameof(revision));
        Revision = revision.ToLowerInvariant();
        resourceCandidates = new(BuildResourceCandidates);
        nameCandidates = new(BuildNameCandidates);
    }

    private void AddVerified(JsonElement verified, JsonElement verifiedEvidence,
        HashSet<Guid>? selectedIds, HashSet<Guid>? seenIds)
    {
        var evidence = Applications(verifiedEvidence, "TokenForgeVerifiedApplicationEvidence", 1)
            .EnumerateObject().ToDictionary(row => Guid.ParseExact(row.Name, "D"), row => row.Value);
        foreach (var row in Applications(verified, "TokenForgeApplicationMetadata", 2).EnumerateObject())
        {
            var id = Guid.ParseExact(row.Name, "D");
            if (!evidence.Remove(id, out var observation) || observation.ValueKind != JsonValueKind.Object ||
                string.IsNullOrWhiteSpace(Text(observation, "EvidenceSource")) ||
                string.IsNullOrWhiteSpace(Text(observation, "ObservedAtUtc")))
                throw new InvalidDataException("Verified application has no observation.");
            Add(id, true, row.Value, observation, null, null, selectedIds, seenIds);
        }
        if (evidence.Count != 0)
            throw new InvalidDataException("Verified evidence does not match the verified partition.");
    }

    private void AddNonVerified(JsonElement nonVerified, HashSet<Guid>? selectedIds, HashSet<Guid>? seenIds)
    {
        foreach (var row in Applications(nonVerified, "TokenForgeNonVerifiedApplications", 1).EnumerateObject())
        {
            var id = Guid.ParseExact(row.Name, "D");
            Add(id, false, row.Value.GetProperty("CatalogRecord"), Field(row.Value, "Evidence"),
                Text(row.Value, "Disposition"), Text(row.Value, "Reason"), selectedIds, seenIds);
        }
    }

    private void Add(Guid id, bool verified, JsonElement application, JsonElement? evidence,
        string? disposition, string? reason, HashSet<Guid>? selectedIds, HashSet<Guid>? seenIds)
    {
        if (Guid.ParseExact(application.GetProperty("AppId").GetString()!, "D") != id)
            throw new InvalidDataException("Catalog AppId mismatch.");
        if (!application.TryGetProperty("Records", out var records) || records.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Catalog application Records must be an object.");

        if (evidence is JsonElement observation)
        {
            RequireObject(observation, "verification evidence");
            RequireOptionalKind(observation, "EvidenceSource", JsonValueKind.String);
            RequireOptionalKind(observation, "ObservedAtUtc", JsonValueKind.String);
            RequireOptionalKind(observation, "OwnerOutsideTargetTenant", JsonValueKind.True, JsonValueKind.False);
            RequireOptionalKind(observation, "Result", JsonValueKind.String);
            RequireOptionalKind(observation, "GraphErrorCode", JsonValueKind.String);
            RequireOptionalKind(observation, "ServicePrincipalType", JsonValueKind.String);
        }

        foreach (var record in records.EnumerateObject())
        {
            if (record.Value.ValueKind != JsonValueKind.Object ||
                !record.Value.TryGetProperty("Attributes", out var attributes) ||
                attributes.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Catalog record Attributes must be an object.");
            RequireOptionalKind(record.Value, "LastSeenAt", JsonValueKind.String);
            ValidateAttributes(attributes);
        }

        if (seenIds != null && !seenIds.Add(id))
            throw new InvalidDataException("Duplicate catalog application ID.");
        if (selectedIds == null || selectedIds.Contains(id))
            entries.Add(id, new Entry(id, verified, records.Clone(), evidence?.Clone(), disposition, reason));
    }

    private static void ValidateAttributes(JsonElement attributes)
    {
        RequireOptionalKind(attributes, "SourceClaims", JsonValueKind.Array);
        foreach (var claim in ArrayField(attributes, "SourceClaims"))
        {
            RequireObject(claim, "source claim");
            RequireOptionalKind(claim, "SourceName", JsonValueKind.String);
            RequireOptionalKind(claim, "Name", JsonValueKind.String);
            RequireOptionalKind(claim, "Grants", JsonValueKind.Array);
            foreach (var grant in ArrayField(claim, "Grants"))
            {
                RequireObject(grant, "grant");
                RequireOptionalKind(grant, "ResourceId", JsonValueKind.String);
                RequireOptionalKind(grant, "Scopes", JsonValueKind.Array);
                foreach (var scope in ArrayField(grant, "Scopes"))
                {
                    if (scope.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                        throw new InvalidDataException("Invalid published catalog scope value.");
                    _ = scope.GetString();
                }
            }
        }

        RequireOptionalKind(attributes, "MetadataConflicts", JsonValueKind.Array);
        foreach (var conflict in ArrayField(attributes, "MetadataConflicts"))
        {
            RequireObject(conflict, "metadata conflict");
            if (Field(conflict, "Field") is not { ValueKind: JsonValueKind.String } ||
                Field(conflict, "Values") is not { ValueKind: JsonValueKind.Array })
                throw new InvalidDataException("Invalid published catalog metadata conflict.");
        }
    }

    private static void RequireObject(JsonElement element, string label)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException($"Invalid published catalog {label}.");
    }

    private static void RequireOptionalKind(JsonElement element, string field, JsonValueKind kind,
        JsonValueKind alternative = JsonValueKind.Undefined)
    {
        if (Field(element, field) is not JsonElement value)
            return;
        if (value.ValueKind != kind && value.ValueKind != alternative)
            throw new InvalidDataException($"Invalid published catalog {field}.");
        if (kind == JsonValueKind.String)
            _ = value.GetString();
    }

    private void OrderEntries()
    {
        // Guid comparison follows the canonical hexadecimal AppId order used by pagination.
        orderedEntries = entries.Values.ToArray();
        Array.Sort(orderedEntries, static (left, right) => left.Id.CompareTo(right.Id));
        orderedVerifiedEntries = orderedEntries.Where(entry => entry.Verified).ToArray();
    }

    public PublishedCatalogResult GetApplication(Guid id, bool includeNonVerified = false) =>
        Search(new PublishedCatalogQuery(AppId: id, IncludeNonVerified: includeNonVerified));

    public PublishedCatalogResult Search(PublishedCatalogQuery query) =>
        Search(query, 0, int.MaxValue);

    /// <summary>Returns the requested slice in AppId order and the total number of matches.</summary>
    public PublishedCatalogResult Search(PublishedCatalogQuery query, int offset, int pageSize)
    {
        var (count, matches) = SearchPage(query, offset, pageSize, ProjectFull);
        return new PublishedCatalogResult(1, Revision, count, matches);
    }

    public PublishedCatalogCompactResult SearchCompact(PublishedCatalogQuery query, int offset, int pageSize)
    {
        var (count, matches) = SearchPage(query, offset, pageSize, ProjectCompact);
        return new PublishedCatalogCompactResult(1, Revision, count, matches);
    }

    /// <summary>Returns matching IDs in AppId order without projecting names or evidence.</summary>
    public Guid[] SearchAppIds(PublishedCatalogQuery query)
    {
        var ids = new List<Guid>();
        var scopes = query.Scopes ?? Array.Empty<string>();
        foreach (var (candidate, _) in SearchCandidates(query))
        {
            if (!MatchesMetadata(candidate, query, scopes))
                continue;
            // Compact projection decoded this optional string even on off-page matches.
            // Preserve its malformed JSON string error without building UnknownFields.
            _ = ReadAudience(candidate);
            ids.Add(candidate.Id);
        }
        return ids.ToArray();
    }

    private (int Count, List<T> Matches) SearchPage<T>(PublishedCatalogQuery query, int offset, int pageSize,
        Func<Entry, PublishedCatalogQuery, IReadOnlyList<string>, bool, bool, CatalogTenancyEvidence, T?> project)
        where T : class
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(pageSize);

        var scopes = query.Scopes ?? Array.Empty<string>();
        bool grantFilter = query.ResourceId.HasValue || scopes.Count > 0;
        bool metadataFilter = query.Name != null || grantFilter;
        int count = 0;
        var matches = new List<T>();
        var partition = query.IncludeNonVerified ? orderedEntries : orderedVerifiedEntries;
        if (query.AppId == null && !metadataFilter && !query.TenancyEvidence.HasValue)
        {
            // Every entry in the partition qualifies. Project just the requested page.
            if (offset < partition.Length)
            {
                foreach (var candidate in partition.AsSpan(offset, Math.Min(pageSize, partition.Length - offset)))
                    matches.Add(project(candidate, query, scopes, false, false, ReadTenancy(candidate))!);
            }
            return (partition.Length, matches);
        }

        foreach (var (candidate, tenancy) in SearchCandidates(query))
        {
            // Outside the requested page, only establish whether the application matches.
            if (count < offset || matches.Count == pageSize)
            {
                if (MatchesMetadata(candidate, query, scopes))
                    count++;
                continue;
            }

            var match = project(candidate, query, scopes, grantFilter, metadataFilter, tenancy);
            if (match != null)
            {
                count++;
                matches.Add(match);
            }
        }
        return (count, matches);
    }

    private IEnumerable<(Entry Candidate, CatalogTenancyEvidence Tenancy)> SearchCandidates(PublishedCatalogQuery query)
    {
        IEnumerable<Entry> candidates = query.IncludeNonVerified ? orderedEntries : orderedVerifiedEntries;
        if (query.AppId is Guid id)
            candidates = entries.TryGetValue(id, out var entry) ? new[] { entry } : Array.Empty<Entry>();
        else if (query.ResourceId is Guid resource &&
            (resourceCandidates.IsValueCreated ||
                (query.Name == null && Interlocked.Exchange(ref resourceSearchSeen, 1) != 0)) &&
            resourceCandidates.Value is { } index)
        {
            candidates = index.TryGetValue(resource, out var bucket) ? bucket : Array.Empty<Entry>();
            if (bucket is { Count: > 0 } && query.Name is string resourceName &&
                FindNameIndex() is { } names)
                candidates = bucket.Where(candidate => names.ById.TryGetValue(candidate.Id, out var values) &&
                    MatchesAnyName(values, resourceName));
        }
        else if (query.Name is string name && FindNameIndex() is { } named)
            candidates = MatchNames(named.Entries, name, query.IncludeNonVerified);

        foreach (var candidate in candidates)
        {
            if (!candidate.Verified && !query.IncludeNonVerified)
                continue;
            var tenancy = ReadTenancy(candidate);
            if (query.TenancyEvidence.HasValue && query.TenancyEvidence.Value != tenancy)
                continue;

            yield return (candidate, tenancy);
        }
    }

    private NameIndex? FindNameIndex() =>
        Interlocked.Exchange(ref nameSearchSeen, 1) != 0 ? nameCandidates.Value : null;

    private static IEnumerable<Entry> MatchNames(List<NamedEntry> candidates, string name, bool includeNonVerified)
    {
        // This only narrows candidates. The normal search still matches grants and name on one claim.
        foreach (var candidate in candidates)
        {
            if ((candidate.Entry.Verified || includeNonVerified) && MatchesAnyName(candidate.Names, name))
                yield return candidate.Entry;
        }
    }

    private static bool MatchesAnyName(string[] values, string name)
    {
        foreach (var value in values)
        {
            if (value.Contains(name, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private NameIndex? BuildNameCandidates()
    {
        var index = new List<NamedEntry>();
        var names = new List<string>();
        int nameCount = 0, characterCount = 0;
        try
        {
            foreach (var entry in orderedEntries)
            {
                if (entry.Evidence is JsonElement evidence && evidence.ValueKind != JsonValueKind.Object)
                    return null;
                foreach (var record in entry.Records.EnumerateObject())
                {
                    foreach (var claim in ArrayField(record.Value.GetProperty("Attributes"), "SourceClaims"))
                    {
                        if (Text(claim, "Name") is not string name)
                            continue;
                        if (++nameCount > MaxIndexedNames ||
                            name.Length > MaxIndexedNameCharacters - characterCount)
                            return null;
                        characterCount += name.Length;
                        names.Add(name);
                    }
                }
                if (names.Count > 0)
                {
                    index.Add(new NamedEntry(entry, names.ToArray()));
                    names.Clear();
                }
            }
        }
        catch (InvalidOperationException)
        {
            // Preserve the scan's behavior when a query would skip malformed metadata.
            return null;
        }
        return new NameIndex(index, index.ToDictionary(row => row.Entry.Id, row => row.Names));
    }

    private Dictionary<Guid, List<Entry>>? BuildResourceCandidates()
    {
        // A single broad query, including CLI search, uses the normal scan.
        var index = new Dictionary<Guid, List<Entry>>();
        int memberships = 0;
        try
        {
            foreach (var entry in orderedEntries)
            {
                if (entry.Evidence is JsonElement evidence && evidence.ValueKind != JsonValueKind.Object)
                    return null;
                foreach (var record in entry.Records.EnumerateObject())
                {
                    var attributes = record.Value.GetProperty("Attributes");
                    foreach (var claim in ArrayField(attributes, "SourceClaims"))
                    {
                        foreach (var grant in ArrayField(claim, "Grants"))
                        {
                            if (!TryReadGrantResource(grant, out var resource))
                                continue;
                            if (!index.TryGetValue(resource, out var bucket))
                            {
                                if (index.Count == MaxIndexedResources)
                                    return null;
                                index.Add(resource, bucket = []);
                            }
                            if (bucket.Count > 0 && bucket[^1].Id == entry.Id)
                                continue;
                            if (++memberships > MaxIndexedResourceMemberships)
                                return null;
                            bucket.Add(entry);
                        }
                    }
                }
            }
        }
        catch (InvalidOperationException)
        {
            // Preserve the normal scan's error behavior for malformed metadata.
            return null;
        }
        return index;
    }

    private static CatalogTenancyEvidence ReadTenancy(Entry candidate)
    {
        var ownerOutside = candidate.Evidence is JsonElement observation
            ? Field(observation, "OwnerOutsideTargetTenant") : null;
        return ownerOutside?.ValueKind switch
        {
            JsonValueKind.True => CatalogTenancyEvidence.OwnerOutsideTargetTenant,
            JsonValueKind.False => CatalogTenancyEvidence.OwnerNotOutsideTargetTenant,
            _ => CatalogTenancyEvidence.Unknown
        };
    }

    private static bool MatchesMetadata(Entry candidate, PublishedCatalogQuery query, IReadOnlyList<string> scopes)
    {
        bool grantFilter = query.ResourceId.HasValue || scopes.Count > 0;
        if (query.Name == null && !grantFilter)
            return true;

        foreach (var record in candidate.Records.EnumerateObject())
        {
            var attributes = record.Value.GetProperty("Attributes");
            foreach (var claim in ArrayField(attributes, "SourceClaims"))
            {
                if (MatchesName(claim, query.Name) &&
                    (!grantFilter || HasMatchingGrant(claim, query.ResourceId, scopes)))
                    return true;
            }
        }
        return false;
    }

    private static PublishedCatalogMatch? ProjectFull(Entry candidate, PublishedCatalogQuery query,
        IReadOnlyList<string> scopes, bool grantFilter, bool metadataFilter, CatalogTenancyEvidence tenancy)
    {
        var metadata = new List<PublishedCatalogMetadata>();
        foreach (var record in candidate.Records.EnumerateObject().OrderBy(row => row.Name, StringComparer.Ordinal))
        {
            var attributes = record.Value.GetProperty("Attributes");
            var claims = new List<PublishedCatalogClaim>();
            foreach (var claim in ArrayField(attributes, "SourceClaims"))
            {
                if (!MatchesName(claim, query.Name))
                    continue;
                var grants = MatchingGrants(claim, query.ResourceId, scopes);
                if (grantFilter && grants.Length == 0)
                    continue;
                var fields = claim.EnumerateObject().Where(field => !field.NameEquals("Grants"u8))
                    .ToDictionary(field => field.Name, field => field.Value, StringComparer.Ordinal);
                claims.Add(new PublishedCatalogClaim(Text(claim, "SourceName"), fields, grants));
            }
            if (claims.Count > 0 || !metadataFilter)
                metadata.Add(new PublishedCatalogMetadata(record.Name, Text(record.Value, "LastSeenAt"),
                    Field(attributes, "MetadataConflicts"), claims));
        }

        if (metadataFilter && metadata.Count == 0)
            return null;

        return new PublishedCatalogMatch(candidate.Id, Partition(candidate), candidate.Evidence,
            candidate.Disposition, candidate.Reason, metadata, UnknownFields(candidate, tenancy));
    }

    private static PublishedCatalogCompactMatch? ProjectCompact(Entry candidate, PublishedCatalogQuery query,
        IReadOnlyList<string> scopes, bool grantFilter, bool metadataFilter, CatalogTenancyEvidence tenancy)
    {
        var names = new SortedSet<string>(StringComparer.Ordinal);
        bool matchedClaim = false;
        foreach (var record in candidate.Records.EnumerateObject())
        {
            foreach (var claim in ArrayField(record.Value.GetProperty("Attributes"), "SourceClaims"))
            {
                if (!MatchesName(claim, query.Name) ||
                    (grantFilter && !HasMatchingGrant(claim, query.ResourceId, scopes)))
                    continue;
                matchedClaim = true;
                if (Field(claim, "Name") is { ValueKind: JsonValueKind.String } name)
                    names.Add(name.GetString()!);
            }
        }

        if (metadataFilter && !matchedClaim)
            return null;

        return new PublishedCatalogCompactMatch(candidate.Id, Partition(candidate), candidate.Evidence,
            candidate.Disposition, candidate.Reason, UnknownFields(candidate, tenancy), names.ToArray());
    }

    private static string Partition(Entry entry) => entry.Verified ? "Verified" : "NonVerified";

    private static string? ReadAudience(Entry candidate) =>
        candidate.Evidence is JsonElement evidence &&
        Field(evidence, "SignInAudience") is { ValueKind: JsonValueKind.String } audience
            ? audience.GetString() : null;

    private static IReadOnlyList<string> UnknownFields(Entry candidate, CatalogTenancyEvidence tenancy)
    {
        bool knownAudience = ReadAudience(candidate) is "AzureADMyOrg" or "AzureADMultipleOrgs" or
            "AzureADandPersonalMicrosoftAccount" or "PersonalMicrosoftAccount";
        if (tenancy == CatalogTenancyEvidence.Unknown)
            return knownAudience ? ["OwnerOutsideTargetTenant"] : ["SignInAudience", "OwnerOutsideTargetTenant"];
        return knownAudience ? [] : ["SignInAudience"];
    }

    private static bool MatchesName(JsonElement claim, string? name) =>
        name == null || Text(claim, "Name")?.Contains(name, StringComparison.OrdinalIgnoreCase) == true;

    private static bool HasMatchingGrant(JsonElement claim, Guid? resource, IReadOnlyList<string> scopes)
    {
        foreach (var grant in ArrayField(claim, "Grants"))
        {
            if (MatchesGrant(grant, resource, scopes))
                return true;
        }
        return false;
    }

    private static JsonElement[] MatchingGrants(JsonElement claim, Guid? resource, IReadOnlyList<string> scopes)
    {
        List<JsonElement>? matches = null;
        foreach (var grant in ArrayField(claim, "Grants"))
        {
            if (MatchesGrant(grant, resource, scopes))
                (matches ??= []).Add(grant);
        }
        return matches?.ToArray() ?? [];
    }

    private static bool MatchesGrant(JsonElement grant, Guid? resource, IReadOnlyList<string> scopes)
    {
        // An explicitly unknown resource can still supply all requested scopes on this row.
        if (TryReadGrantResource(grant, out var grantResource))
        {
            if (resource.HasValue && resource.Value != grantResource)
                return false;
        }
        else if (resource.HasValue || !grant.TryGetProperty("ResourceId", out var id) || id.ValueKind != JsonValueKind.Null)
            return false;
        var observed = ArrayField(grant, "Scopes");
        foreach (var scope in scopes)
        {
            if (!ContainsScope(observed, scope))
                return false;
        }
        return true;
    }

    private static bool TryReadGrantResource(JsonElement grant, out Guid resource)
    {
        resource = Guid.Empty;
        return Field(grant, "ResourceId") is JsonElement value &&
            (value.TryGetGuid(out resource) || Guid.TryParseExact(value.GetString(), "D", out resource));
    }

    private static bool ContainsScope(JsonElement.ArrayEnumerator observed, string scope)
    {
        bool ascii = scope != null && Ascii.IsValid(scope);
        foreach (var value in observed)
        {
            if (ascii && value.ValueKind == JsonValueKind.String
                ? value.ValueEquals(scope)
                : string.Equals(value.GetString(), scope, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static JsonElement Applications(JsonElement root, string format, int version)
    {
        if (Text(root, "Format") != format || root.GetProperty("SchemaVersion").GetInt32() != version)
            throw new InvalidDataException("Unsupported published catalog format.");
        return root.GetProperty("Applications");
    }

    private static JsonElement? Field(JsonElement row, string name) =>
        row.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null ? value : null;

    private static string? Text(JsonElement row, string name) => Field(row, name)?.GetString();

    private static JsonElement.ArrayEnumerator ArrayField(JsonElement row, string name) =>
        Field(row, name) is JsonElement value ? value.EnumerateArray() : default;
}
