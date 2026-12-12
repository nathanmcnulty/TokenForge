namespace TokenForge.Core;

public sealed record PublishedCatalogEvidenceSummary(string SnapshotTrust, string LookupStatus,
    string TokenScopeStatus, string TenantConsentStatus);

public sealed partial class PublishedCatalog
{
    public PublishedCatalogResult GetApplicationWithEvidence(Guid appId, bool includeNonVerified = false)
    {
        var result = GetApplication(appId, includeNonVerified);
        return result with { EvidenceSummary = new PublishedCatalogEvidenceSummary(
            ManifestValidated ? "manifestVerified" : "callerLabelled",
            result.Count == 0 ? "noMatchInSelectedPartition" : "matched",
            "scopeEvidenceNotRequested", "scopeEvidenceNotRequested") };
    }

    internal static PublishedScopeEvidenceResult SummarizePinnedScopeEvidence(PublishedScopeEvidenceResult result)
    {
        string tokenStatus = result.AnonymousObservations.Count != 0 ? "observed" : result.Audit switch
        {
            null => "noMatchInSuppliedExport",
            { TokenScopeObservations: null } => "outsideSuppliedAudit",
            _ => "noMatchInSuppliedAudit"
        };
        string consentStatus = result.Audit switch
        {
            null => "consentEvidenceNotSupplied",
            { TenantConsentEvidence: null } => "outsideSuppliedAudit",
            { TenantConsentEvidence: { } consent } when consent.GetProperty("status").GetString() == "observed"
                => "observed",
            _ => "noMatchInSuppliedAudit"
        };
        return result with { EvidenceSummary = new PublishedCatalogEvidenceSummary("manifestVerified",
            result.PublishedClaims.Count != 0 || result.AnonymousObservations.Count != 0 || consentStatus == "observed"
                ? "matched" : "noMatchInSuppliedEvidence",
            tokenStatus, consentStatus) };
    }

    public PublishedScopeEvidenceResult GetScopeEvidenceWithSummary(Guid appId, Guid resourceId, bool includeNonVerified = false) =>
        SummarizePinnedScopeEvidence(GetScopeEvidence(appId, resourceId, includeNonVerified));
}
