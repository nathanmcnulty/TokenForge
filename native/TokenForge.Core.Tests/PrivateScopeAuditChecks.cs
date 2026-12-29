using System.Security.Cryptography;
using System.Text.Json;
using TokenForge.Core;

static class PrivateScopeAuditChecks
{
    public static void Run(Action<bool> check, Action<Action> reject)
    {
        var directory = Directory.CreateTempSubdirectory("TokenForge-private-audit-");
        const string revision = "0123456789abcdef0123456789abcdef01234567";
        string auditPath = Path.Combine(directory.FullName, "audit.json");
        string manifestPath = Path.Combine(directory.FullName, "trusted.json");
        string WritePinnedJson(string name, string json)
        {
            string path = Path.Combine(directory.FullName, name);
            File.WriteAllText(path, json);
            return Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
        }

        try
        {
            var files = new Dictionary<string, string>
            {
                ["applications.json"] = WritePinnedJson("applications.json",
                    """{"Format":"TokenForgeApplicationMetadata","SchemaVersion":2,"Applications":{}}"""),
                ["applications.non-verified.json"] = WritePinnedJson("applications.non-verified.json",
                    """{"Format":"TokenForgeNonVerifiedApplications","SchemaVersion":1,"Applications":{}}"""),
                ["applications.verified-evidence.json"] = WritePinnedJson("applications.verified-evidence.json",
                    """{"Format":"TokenForgeVerifiedApplicationEvidence","SchemaVersion":1,"Applications":{}}""")
            };
            string sources = JsonSerializer.Serialize(files.Select(file => new { path = file.Key, sha256 = file.Value }));
            PublishedCatalog LoadAudit(string extension)
            {
                string hash = WritePinnedJson(Path.GetFileName(auditPath), $$"""
                    {
                        "format":"TokenForgeObservedClientAudit",
                        "schemaVersion":1,
                        "disclaimer":"Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.",
                        "catalog":{"commit":"{{revision}}","sources":{{sources}},"verifiedIds":[]},
                        "scopeSources":[],"clients":[],"pairs":[],
                        "coverage":{"clients":0,"pairs":0,"observations":0},
                        "extension":{{extension}}
                    }
                    """);
                File.WriteAllText(manifestPath, JsonSerializer.Serialize(new
                {
                    SchemaVersion = 3, CatalogRevision = revision, Files = files, PrivateAuditSha256 = hash
                }));
                return PublishedCatalog.LoadVerifiedPrivateScopeAudit(directory.FullName, revision, manifestPath, auditPath);
            }

            check(LoadAudit("""["\uD83D\uDE00"]""").ManifestValidated);
            reject(() => LoadAudit("""["\uD800"]"""));
            reject(() => LoadAudit("\"\\uDFFF\""));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
