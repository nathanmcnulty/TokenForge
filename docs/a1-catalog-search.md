# A1 catalog search plan and receipt

For a first lookup, [find Example Notes offline](getting-started.md).
The [interface comparison](#catalog-capabilities-by-interface) tracks the current
contracts. The [A1 receipt](#receipt) below records the original milestone.

Agent A owns the offline native CLI search, exact-ID detail, shared core query,
and acceptance fixture. The source baseline is
`7efe2609828f6ed136f1feebe10e9a6f89268cb2`. The input is discovery-data revision
`ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62` and its two partitions and verified
evidence file. The validation host is Linux x64. MCP, discovery, authentication,
token requests, hosted compute, and additional platforms are outside A1.

## Search and look up applications offline

Run `tokenforge catalog --help` for snapshot inputs, then
`tokenforge catalog search --help` or `tokenforge catalog get --help` for command
options. Search filters evidence by name and other fields. Use `get --id` for an
exact application ID.

This example uses the fictional catalog fixture from
`tests/PublishedCatalogSearch.test.py`. For your own snapshot, supply its
directory, full 40-character source revision, and the path to an
[independently trusted manifest](#verify-an-offline-snapshot) for that revision.

```sh
tokenforge catalog search --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest "$manifest" --name 'Synthetic App'
tokenforge catalog get --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest "$manifest" --id abcdef00-0000-0000-0000-000000000004
tokenforge catalog get --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest "$manifest" --id abcdef00-0000-0000-0000-000000000004 \
  --include-non-verified
```

Both commands return JSON by default and query only the verified partition
unless you pass `--include-non-verified`. The search finds two verified
fixture entries. The first lookup exits 0 with `"Count": 0` and
`"Applications": []` because the fictional ID is in the non-verified partition.
A search with no matches returns the same empty result. The second lookup
includes both partitions and returns the one exact match.

### Browse a page or find candidate IDs

For a readable list of IDs, partitions and matched names, add `--table`.
Start on page 1 and follow the next-page hint by changing only `--page`.

```sh
tokenforge catalog search --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest "$manifest" --name Example --table --page 1
```

The table uses compact results and previews long names. Use JSON for
exact strings. Omit `--json`, `--projection full` and `--offset` with
`--table`. Numbered pages also work in JSON. Page 1 starts at offset 0.
Use either `--page` or `--offset`, keeping the same revision and filters.
Both numbered pages and tables default to 25 rows.

For scripts, follow the offsets in the JSON response.

```sh
tokenforge catalog search --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest "$manifest" --projection compact --page-size 25
```

With `--page-size`, `--page` or `--offset`, the JSON includes `Offset`, `PageSize`, and
`NextOffset`. Page sizes range from 1 to 100. An offset by itself uses 25.
`Count` reports the total across pages. Pass `NextOffset` as `--offset` with
the same filters, page size, and projection until it is null.

Compact output includes candidate AppIds, matched names, and verification
evidence. Use `--projection full` for matching claims and grants or use
`catalog get` for exact AppId evidence. With neither paging option, the
search returns every match.

The PowerShell and Python bindings accept the same options when used with a
native executable that supports paged catalog search.

```powershell
$catalog = @{
    SnapshotPath = './snapshot'
    CatalogRevision = $revision
    NativeExecutablePath = '/path/to/tokenforge'
    TrustedManifestPath = $manifest
}
$page = Find-TokenForgeApplicationEvidence @catalog -Projection Compact -PageSize 25
if ($null -ne $page.NextOffset) {
    Find-TokenForgeApplicationEvidence @catalog -Projection Compact -PageSize 25 -Offset $page.NextOffset
}
```

See the [Python catalog example](getting-started.md#use-python).

### Catalog capabilities by interface

<!-- BEGIN generated catalog capabilities -->
| Operation | Native CLI | Python | PowerShell | MCP |
| --- | --- | --- | --- | --- |
| Validate inputs only | `catalog check` | `PublishedCatalog.check()` | `Find-TokenForgeApplicationEvidence -Check` | Checked at startup |
| Search a compact page, 1–100 entries | `search --projection compact --page-size` | `search(projection="compact", page_size=…)` | `-Projection Compact -PageSize` | `search_applications` with `projection` and `pageSize` |
| Exact application | `get --id` | `get_application` | `-Lookup -AppId` | `get_application` |
| Application batch | `get-many`, 1–100 IDs | `get_applications`, 1–25 | `-AppIds`, 1–25 | `get_applications`, 1–25 |
| Single scope pair | `get --id … --resource …` | One-pair batch | One-pair batch | `get_scope_evidence` |
| Scope batch, 1–25 pairs | `get-scope-many` | `get_scope_evidence_batch` | `-ScopePairs` | `get_scope_evidence_batch` |

PowerShell search accepts 1–64 filters when you supply `-Scope`, each up to
256 characters. Search filters published claims. To retrieve observations,
use a [pinned scope input](#look-up-dated-anonymous-scope-evidence).
Start [MCP](a2-catalog-mcp.md#tool-reference) with `--batch-catalog-lookups`
to enable either batch tool.
<!-- END generated catalog capabilities -->

From a trusted source checkout with Python 3.10+, PowerShell 7.6+ and a
matching Linux x64 executable, run
`python3 scripts/Generate-CatalogCapabilities.py --check "$TF"`.
Set `TF` to the executable's absolute path. The check uses fictional data,
the checkout's bindings and local stdio. It exits nonzero on a contract
failure or a stale comparison. Use `--write` in place of `--check` to refresh
the marked block after the probes pass. Run
`python3 tests/CatalogGuide.test.py "$TF"` to replay the guide with source
bindings and test drift handling. For the installed check, set `TF_WHEEL`
to the matching local wheel and run
`python3 tests/CatalogGuide.test.py --package /path/to/extracted/linux-x64 --wheel "$TF_WHEEL"`.
The generator and tests run from the checkout and are omitted from the native archive.

### Look up several AppIDs in one command

```sh
tokenforge catalog get-many --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest "$manifest" \
  --id abcdef00-0000-0000-0000-000000000001 \
  --id abcdef00-0000-0000-0000-000000000004
```

Supply 1–100 repeated `--id` options. The command loads and validates the
snapshot once. Its JSON envelope contains `SchemaVersion`, `CatalogRevision`,
and `Results`. Each item includes the requested `AppId` and a `Result`
with the same fields as `catalog get`. Results preserve input order and
duplicates, and misses remain in place with `Count: 0` and
`Applications: []`. Use `--include-non-verified` to include both partitions.

### Try the bundled fictional snapshot

For the native archive's `examples/catalog` and practice manifest, follow
[Find Example Notes offline](getting-started.md). The following example
uses a different fixture from the source repository.

Copy `examples/offline-catalog/snapshot` from a trusted checkout of this
repository to your offline machine to practice without a download. The native
package does not include this snapshot. Its all-zero revision is a fixture label, not a
published catalog pin; this example uses caller-labelled mode and does not
verify provenance. Set `TF` to the installed executable and `snapshot` to the copied directory:

```sh
TF=/absolute/installed/VERSION-linux-x64/tokenforge
snapshot=/absolute/path/to/snapshot
revision=0000000000000000000000000000000000000000
"$TF" catalog check --snapshot "$snapshot" --revision "$revision"
"$TF" catalog search --snapshot "$snapshot" --revision "$revision" --name 'Paper Lantern Archive'
"$TF" catalog get --snapshot "$snapshot" --revision "$revision" --id 00000000-0000-4000-8000-000000000001
```

The check reports the revision, the two application counts, and
`"ManifestValidated": false` for this caller-labelled fixture. The search and
lookup each return one fictional entry. A different name can return
`"Count": 0` and `"Applications": []` with exit 0. Broaden the search or include
the non-verified partition if needed.

For a real snapshot, obtain its revision and trusted manifest independently as
described below. Run `catalog check` with that revision and
`--trusted-manifest PATH`. If the check reports `MissingCatalogInput`, restore
the missing files. For `InvalidCatalogInput`, read its `Message` for the input
to verify against the independently trusted manifest. Then rerun the check.
A malformed revision reports the required 40-character format.

## Plan

1. Read the three local snapshot files, aligning verification evidence by exact AppId.
2. Query individual source claims and resource grant rows, preserving provenance
   and conflicts in stable JSON.
3. Build the Linux x64 CLI and run the focused acceptance script using the pinned
   input and a synthetic fixture. Record commands, outcomes, and unknowns here.

## Receipt

[A1 issue #165](https://github.com/nathanmcnulty/TokenForge/issues/165).
Paseo host `paseo-lxc` reported Linux x86_64. Validation used .NET SDK
10.0.401 and a framework-dependent build targeting Linux x64. The SDK and
local NuGet caches were prepared in `/tmp`. The restore used an intermediate
lock file for the Linux-only framework-dependent configuration.

```sh
DOTNET_CLI_HOME=/tmp/tokenforge-a1-dotnet DOTNET_NOLOGO=1 /tmp/tokenforge-a1-sdk.B8p4La/dotnet build native/TokenForge.Cli -c Release -r linux-x64 --no-restore -p:RuntimeIdentifiers=linux-x64 -p:SelfContained=false -p:PublishSingleFile=false -p:EnableRuntimePackDownload=false -p:UseSharedCompilation=false -m:1 -nr:false
python3 tests/PublishedCatalogSearch.test.py /tmp/tokenforge-a1-sdk.B8p4La/dotnet native/TokenForge.Cli/bin/Release/net10.0/linux-x64/tokenforge.dll
a1_index=$(mktemp -d)/index
export GIT_INDEX_FILE="$a1_index"
git read-tree db2191a887a6ddb50bb3bacad96f96fd6267b9d6
git diff --check
git diff --name-only
unset GIT_INDEX_FILE
```

- Build passed with zero warnings and zero errors. Source scope and fixtures
  were finalized before the build and acceptance run.
- The acceptance script passed with 2,066 verified IDs and 5,500 IDs across
  both partitions, including 3,434 IDs with unknown tenancy evidence. It
  checked exact-ID detail and partition parity, exact verification records,
  byte-stable JSON and parsed round-trip, unknown configured audience,
  conflicting metadata, no match, and grant isolation across claim rows
  and resources. Review round 1 added explicit false tenancy coverage.
  The negative filter matched the false fixture, and only the absent and
  null fixtures matched the unknown filter. The pinned snapshot had zero
  explicit false observations.
- The diff whitespace check passed. `paseo usage --json` returned
  `DAEMON_NOT_RUNNING`, so usage was unavailable.
- The framework-dependent CLI was exercised directly. See the
  [installed Linux x64 receipt](linux-installed-catalog-qualification.md)
  for the later package qualification. Configured sign-in
  audience and the total Microsoft-owned multitenant population remain
  unknown in the pinned input.

## Verify an offline snapshot

Obtain the manifest through an independently trusted channel, such as a
protected copy prepared from an authenticated source revision. Keep it
outside the snapshot's write boundary. A manifest supplied alongside untrusted
payloads by the same source offers no independent assurance.

Supply the expected 40-character hexadecimal revision and a UTF-8 JSON manifest.
Use schema version 1 and exactly the three filenames shown below. Replace each
digest placeholder with the 64 hexadecimal characters of the SHA-256 of that
file's exact bytes, including line endings and any UTF-8 BOM.

```json
{
  "SchemaVersion": 1,
  "CatalogRevision": "ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62",
  "Files": {
    "applications.json": "<SHA-256>",
    "applications.non-verified.json": "<SHA-256>",
    "applications.verified-evidence.json": "<SHA-256>"
  }
}
```

```sh
tokenforge catalog search --snapshot ./snapshot --revision "$revision" --trusted-manifest /trusted/catalog.json
```

The same option works with `catalog get` and `catalog mcp`. The shared loader
checks the revision and every digest before returning a catalog. MCP performs
the checks at startup before serving requests. Each snapshot file is limited
to 128 MiB and the manifest to 16 KiB. Omitting the manifest selects the
existing caller-labelled mode. Both modes use the same result schema, and the
application partition labelled `Verified` describes application observations.

## Look up dated anonymous scope evidence

Use a previously published TokenForge anonymous scope export
(`Export-TokenForgeScopeDatabase` schema 1). Obtain an independently trusted
manifest that attests to both the catalog revision and the published export.
Use the manifest above with `SchemaVersion` set to 2 and a fourth top-level
property, `PublicScopeExportSha256`, containing the SHA-256 of the export's exact
bytes. The three `Files` entries stay the same. Protect the manifest and obtain
it separately from the payloads. Use only exports whose public provenance has
been established. A matching hash checks integrity against that manifest.

```sh
tokenforge catalog get --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest /trusted/catalog-with-scopes.json --public-scope-export ./scopes.json \
  --id "$appId" --resource "$resourceId"
```

Use the same startup options with `catalog mcp`, omitting `--id` and `--resource`.
Call the newly available `get_scope_evidence` tool with `appId` and `resourceId`.
Both interfaces return a schema 1 result with the exact IDs, catalog revision,
export digest, `PublishedClaims` and `AnonymousObservations`. Each observation
retains its own scopes and UTC timestamp. Published claims follow the usual
catalog partition rules (`--include-non-verified` or `includeNonVerified`).
Observations match by exact pair even when no published claim matches. Empty
results mean the selected inputs contain no matching evidence. Consent,
token availability and API access remain unknown for the reader's context.

The export is limited to 64 MiB. Startup checks the digest and validates every
row before serving results. Omit the export and use a version 1 manifest or
caller-labelled mode for existing application lookups and tool discovery.

### Private audits and scope batches

For a reviewed local audit (format v1 or v2), use `--private-scope-audit PATH`
with an independently trusted v3 manifest. Keep the same three `Files` entries
and pin the audit bytes with `PrivateAuditSha256`. Choose exactly one evidence
input per invocation. Pass the same manifest and evidence options to
`catalog check`, single-pair `catalog get`, or `catalog get-scope-many`.

The private audit limit is 64 MiB, including any UTF-8 BOM and trailing
whitespace. The loader verifies the digest before parsing those same bytes.
Only JSON whitespace may follow the single root object. Even a single-pair
lookup rejects invalid evidence, duplicate properties and malformed UTF-8
in property names or string values anywhere in the audit, including unused
extensions and unselected rows. A correctly encoded replacement character
(U+FFFD) is valid UTF-8. Duplicate checks compare decoded names, so a
Unicode escape cannot hide a repeated name.

The loader parses one client or pair at a time. To reduce startup time, it
records row boundaries during validation for up to 65,536 rows in each of
`clients` and `pairs`. The offsets take up to 512 KiB per array, and peak
memory can increase while the index grows. If an array exceeds the cap,
the loader discards its index and scans that array again to locate each
row. All rows still undergo validation. MCP retains all validated pairs for
subsequent requests.

```sh
tokenforge catalog get-scope-many --snapshot ./snapshot --revision "$revision" \
  --trusted-manifest /trusted/private.json --private-scope-audit ./audit.json \
  --pair "$appId/$resourceId" --pair "$otherAppId/$resourceId" --evidence-summary
```

Repeat `--pair APP_GUID/RESOURCE_GUID` for 1–25 non-empty GUID pairs. Each
`Results` row contains `AppId`, `ResourceId`, and `Result` in request order,
including duplicates and misses. For public batches use the v2 manifest and
`--public-scope-export` instead. Add `--evidence-summary` to either lookup
to distinguish a missing pair from a pair with consent events alone.
Private results use schema 2 and include an `Audit` object. Keep these
results local to trusted clients.

## .NET catalog API

Add the `TokenForge.Catalog` package from your local candidate feed to a
`net10.0` project. The library reads the same three local snapshot files as
`tokenforge catalog search` and the MCP server.

```csharp
using TokenForge.Core;

var catalog = PublishedCatalog.LoadVerified(snapshotDirectory, revision, trustedManifestPath);
var matches = catalog.Search(new PublishedCatalogQuery(Name: "Example"));
var application = catalog.GetApplication(appId, includeNonVerified: true);
```

Use `PublishedCatalog.Load(snapshotDirectory, revision)` for caller-labelled mode.
The loader reports missing files or directories through standard I/O exceptions.
Each file is limited to 128 MiB. Malformed JSON and unsupported catalog data
fail during parsing or validation.

Run `python3 tests/PublishedCatalogPackage.test.py` with the pinned SDK on
`PATH` to pack a candidate and check the shared synthetic fixture from a
clean local-feed consumer.

## PowerShell module

Import the module from the extracted module ZIP in PowerShell 7.6 or later.
Supply the path to a separately obtained, trusted native TokenForge executable,
the directory containing all three snapshot files, and its full catalog revision.

```powershell
Import-Module './TokenForge package/src/TokenForge/TokenForge.psd1'
$catalog = @{
    SnapshotPath = './Published snapshot'
    CatalogRevision = $revision
    TrustedManifestPath = '/trusted/catalog.json'
    NativeExecutablePath = './Native package/tokenforge'
}
Find-TokenForgeApplicationEvidence @catalog -Lookup -AppId $appId
Find-TokenForgeApplicationEvidence @catalog -Name 'Example' -ResourceId $resourceId -Scope 'Read','Write'
```

Omit `TrustedManifestPath` for caller-labelled application queries.
Application search and single lookup return one structured result with `SchemaVersion`,
`CatalogRevision`, `Count`, and `Applications`. An empty result has a count of
zero and an empty applications array. Use `-IncludeNonVerified` to include
the non-verified partition and `-TenancyEvidence` to filter searches by the
recorded owner tenancy evidence. Query failures are terminating errors.
PowerShell limits the subprocess response to 128 MiB while reading it.
Use a smaller page if a search reaches that limit.

Keep the application configuration for ordinary queries. Clone it for
scope evidence so the manifest and evidence file always travel together.

```powershell
$scopeCatalog = $catalog.Clone()
$scopeCatalog.TrustedManifestPath = '/trusted/catalog-v2.json'
$scopeCatalog.PublicScopeExportPath = './scopes.json'
Find-TokenForgeApplicationEvidence @scopeCatalog -Check
Find-TokenForgeApplicationEvidence @scopeCatalog -ScopePairs "$appId/$resourceId" -EvidenceSummary
```

For a private audit, clone `$catalog` again and pair a version 3 manifest
with `PrivateScopeAuditPath`. Supply only one evidence file per check.
Use a string array for several pairs.

If a check fails, PowerShell exposes `$_.Exception.Data['Reason']` in a
`catch` block and Python exposes `.reason` on `CatalogProcessError`.
For `MissingCatalogInput`, check that all three snapshot files and any
explicit manifest and evidence files exist. For `InvalidCatalogInput`,
check the formats, revision and independently trusted hashes. The reason
can be absent. Use the general `OperationFailed` code in that case.

Use `-Path` for the application ledger, where `-MaxAgeHours` controls
freshness and `-ObservationPath` accepts anonymous scope exports.
