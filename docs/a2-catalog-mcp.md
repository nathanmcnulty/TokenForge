# A2 published catalog MCP walkthrough and receipt

[A2 tracking issue #168](https://github.com/nathanmcnulty/TokenForge/issues/168)

## Connect a local MCP client

Use an extracted native TokenForge executable and a local snapshot. For your
own catalog, place `applications.json`, `applications.non-verified.json`, and
`applications.verified-evidence.json` from the same revision in one directory.

### Stage a practice snapshot

Start from an offline Linux x64 archive and its independently obtained
SHA-256. Verify the archive, then extract it into a fresh directory. The
package includes three fictional applications and a practice manifest under
`examples`. Run these commands from a shell with `sha256sum` and `tar`.

```sh
printf '%s  %s\n' "$archive_sha256" "$archive" | sha256sum --check || exit 1
mkdir "Local Tools" || exit 1
tar -xzf "$archive" -C "Local Tools" || exit 1
tools="$PWD/Local Tools"
snapshot="$tools/examples/catalog"
manifest="$tools/examples/catalog-trusted.json"
revision=0123456789abcdef0123456789abcdef01234567
"$tools/tokenforge" catalog check --snapshot "$snapshot" --revision "$revision" \
  --trusted-manifest "$manifest" || exit 1
"$tools/tokenforge" catalog search --snapshot "$snapshot" --revision "$revision" \
  --trusted-manifest "$manifest" --name Example || exit 1
"$tools/tokenforge" catalog get --snapshot "$snapshot" --revision "$revision" \
  --trusted-manifest "$manifest" --id abcdef00-0000-0000-0000-000000000002 \
  --evidence-summary || exit 1
```

Expect three verified applications at startup, two search results and an
exact match for Example Notes with `SnapshotTrust: manifestVerified`.
The SHA-256 check binds the fictional snapshot to the manifest supplied in
the package. For real data, obtain the manifest independently of the snapshot.
An exact lookup of an unlisted fictional AppId returns `Count: 0` and
`LookupStatus: noMatchInSelectedPartition` with exit 0. There is no evidence
about that app in the selected partition.

### Configure and browse

Check the snapshot in a terminal before configuring the client. Use the same
executable, revision, and input paths that the client will use.

```sh
"/path/to/Local Tools/tokenforge" catalog check \
  --snapshot "/path/to/Local Tools/examples/catalog" --revision 0123456789abcdef0123456789abcdef01234567
```

The practice snapshot reports three verified applications. If the client will
use `--trusted-manifest`, pass it to the check too, along with any pinned
scope input. Choose `--public-scope-export PATH` with a v2 manifest or
`--private-scope-audit PATH` with a v3 manifest. The check runs the same
input checks as MCP startup and prints a summary
without starting a server.

Configure a stdio server with this command and argument array, using absolute
paths to the executable and snapshot directory. Replace the snapshot path
with the path printed above. Keep each path, including any spaces, in a single
JSON string. The client passes the array elements as individual arguments.

```json
{
  "command": "/path/to/Local Tools/tokenforge",
  "args": ["catalog", "mcp", "--snapshot", "/path/to/Local Tools/examples/catalog", "--revision", "0123456789abcdef0123456789abcdef01234567", "--evidence-summary"]
}
```

The server loads the snapshot once at startup. Restart it to switch snapshots.
For your own snapshot, replace the example revision with its full 40-character
revision. The server echoes the supplied label in `CatalogRevision`. To verify
snapshot integrity before serving any requests, append
`"--trusted-manifest", "/trusted/catalog.json"` to `args` and supply an
[independently trusted manifest](a1-catalog-search.md#verify-an-offline-snapshot).
For a framework-dependent build, use the absolute path to `dotnet` as the
command and prepend the absolute path to `tokenforge.dll` to the arguments.

Connect with your MCP client and list the server's tools (`tools/list`). The
configuration above exposes `search_applications` and `get_application`.
Use these arguments with the practice snapshot.

| Goal | Tool | Arguments | Expected result |
| --- | --- | --- | --- |
| Browse the catalog | `search_applications` | `{"pageSize":2}` | Two applications, `Count: 3`, `NextOffset: 2` |
| Browse the next page | `search_applications` | `{"pageSize":2,"offset":2}` | One application, `NextOffset: null` |
| Find apps with “Example” in the name | `search_applications` | `{"name":"Example","projection":"compact","pageSize":1}` | One application, `Count: 2`, `NextOffset: 1` |
| Find the next name match | `search_applications` | `{"name":"Example","projection":"compact","pageSize":1,"offset":1}` | One application, `NextOffset: null` |
| Inspect the match from page two | `get_application` | `{"appId":"abcdef00-0000-0000-0000-000000000002"}` | Both Example Notes and Field Journal in the claims |
| Check the other name | `search_applications` | `{"name":"Journal","projection":"compact"}` | The same AppId with only Field Journal in `MatchedNames` |

### Recover from a startup error

If the client disconnects before listing tools, check its server stderr log.
For a missing snapshot directory or input file, TokenForge exits with status 1,
writes no stdout, and reports a JSON diagnostic with `Code: OperationFailed`
and `Reason: MissingCatalogInput`.

Check that the argument after `--snapshot` is the absolute path to the
directory containing all three files. If you supplied `--trusted-manifest`,
check that path too. Correct the argument in the client configuration, then
restart the server and list the tools again. If stderr reports
`InvalidCatalogInput`, read its `Message`. A revision mismatch identifies
`--revision`. A digest mismatch identifies the affected catalog file or the
public scope export. Restore that file from the pinned source or correct the
input option, then rerun `catalog check`. Keep stderr separate from stdout,
which carries the MCP messages.

### Tool reference

- `search_applications` accepts optional `appId`, `name`, `resourceId`,
  `scopes`, `tenancyEvidence`, and `includeNonVerified` filters. Verified
  records are included by default. `includeNonVerified: true` includes both
  partitions. Names use case-insensitive substring matching and all requested
  scopes must match one resource grant row with case-sensitive scope names.
  Tenancy values are `owner-outside-target-tenant`,
  `owner-not-outside-target-tenant`, and `unknown`.
- Use `projection: "compact"` for candidate IDs and matching labels.
  The default `"full"` returns only filter-matched claims. Name and grant
  filters must match the same claim. For other names call `get_application`
  with the same `includeNonVerified` choice. Report conflicting names
  with their sources instead of inferring a preferred name.
- Search returns up to `pageSize` applications in ascending AppId order.
  `pageSize` defaults to 25 and accepts 1–100. `offset` defaults to 0.
  Supply the returned `NextOffset` as `offset` with the same filters to
  continue until `NextOffset` is null. `Count` is the total number of
  matches across pages. An offset beyond the last match yields an empty page.
  A session caches at most 64 filters and 1,048,576 matching IDs in total
  (16 MiB of ID data). It evicts the oldest filters first. Larger searches
  still return pages and are recomputed on each request. The limit excludes
  filter keys, array overhead and temporary allocations during a search.
- `get_application` requires a full hyphenated `appId` GUID and accepts
  `includeNonVerified`. It returns the same zero-or-one result as
  `catalog get`. Both tools preserve the A1 result fields, including
  partition, provenance, observation dates and unknown fields in full
  results. Published grants alone cannot establish consent or API access.

For a single scope pair, load one pinned scope input at startup, then call
`get_scope_evidence` with `appId` and `resourceId`. Add `--evidence-summary`
to the server arguments for status fields on `get_application`,
`get_scope_evidence` and `get_scope_evidence_batch`. See the [interface comparison](a1-catalog-search.md#catalog-capabilities-by-interface)
for CLI, Python and PowerShell equivalents.

For several known AppIds, append `--batch-catalog-lookups` to the server
arguments to expose `get_applications`. This request looks up two AppIds.

```json
{"appIds":["abcdef00-0000-0000-0000-000000000001","abcdef00-0000-0000-0000-000000000002"]}
```

Send 1–25 IDs per call. The response gives the catalog revision once and
returns one `Results` row per input, in request order, including repeated IDs.
Each row contains the requested `AppId` and the same evidence object as
`get_application`, or `Application: null` for a miss. Set
`includeNonVerified: true` to include both partitions. If the encoded result
rows exceed 4 MiB, send fewer IDs or use individual lookups.

With a trusted public scope export or private scope audit loaded, the same
flag also exposes `get_scope_evidence_batch`. Pass 1–25 exact pairs as objects.
The CLI equivalent is `catalog get-scope-many` with one
`--pair APP_GUID/RESOURCE_GUID` per pair.

```json
{"pairs":[{"appId":"abcdef00-0000-0000-0000-000000000001","resourceId":"00000003-0000-0000-c000-000000000000"}]}
```

Each `Results` row is the same payload as an individual
`get_scope_evidence` call, including its `AppId` and `ResourceId`. Order, repeated
pairs, empty evidence, and the `includeNonVerified` and evidence summary
options follow the single-pair lookup. Use fewer pairs if the serialized
rows exceed 4 MiB.

The optional [M3 CLI handoff](m3-cli-handoff.md) uses a client AppId configured
at server startup.

### Send structured catalog results without the duplicate text

If your MCP client reads `structuredContent`, append
`--structured-catalog-results` to the server's argument array. Successful
`search_applications`, `get_application`, `get_applications`, `get_scope_evidence`, and `get_scope_evidence_batch` calls
return the same structured data with an empty `content` array. This applies
to protocol versions 2025-06-18 and 2025-11-25. Clients using 2025-03-26
still receive the JSON text. Start MCP without the flag for clients that
depend on the text copy. Tool discovery and the configured-client handoff
use their existing response formats.

Successful catalog tool replies are limited to 8 MiB of UTF-8, including the
JSON-RPC envelope, any text copy and the terminating newline. An oversized
reply returns a JSON-RPC error and leaves the session open. Retry browse or
search with a smaller page or compact results, and batch lookups with fewer IDs.
Structured-only results remove the duplicate text copy on supported clients.
For a single result that still exceeds the MCP limit, use the corresponding
CLI lookup. Batch lookup also enforces its 4 MiB limit on the serialized
result rows before transport framing.

## Review evidence and recover offline

For the practice package, rerun `catalog check` with a different full revision
while keeping the trusted manifest. Expect exit 1 and a revision mismatch
diagnostic. Restore the example revision, rerun the check, then restart MCP.
With trust enabled in both clients, the exact CLI and MCP lookup summaries
agree.

For a reviewed private audit, pass `--private-scope-audit` and its trusted v3
manifest to `catalog check` and then to `catalog mcp`. Use a trusted local MCP
client and call `get_scope_evidence` with exact app and resource IDs. Published
permission claims, consent events and token observations each have their
own fields. An empty result or missing supply leaves access unknown. An
evidence publication date tells you when a source appeared. An observation
date tells you when the value was seen.

## Local validation receipt

The source baseline was `c0c0380a515e85bcb2aefba8b434fddaa6687d33`
(PR #167). The host reported Linux x86_64. Validation used .NET 10.0.401
and a framework-dependent Linux x64 build. The commands use an existing
SDK and local NuGet cache under `/tmp`.

```sh
export DOTNET_CLI_HOME=/tmp/tokenforge-a1-dotnet DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
sdk=/tmp/tokenforge-a1-sdk.B8p4La/dotnet
flags=(-p:RuntimeIdentifiers=linux-x64 -p:SelfContained=false -p:PublishSingleFile=false -p:EnableRuntimePackDownload=false -p:UseSharedCompilation=false -p:NuGetLockFilePath=obj/linux-x64.packages.lock.json -m:1 -nr:false)
unshare -Urn -- "$sdk" restore native/TokenForge.Cli -r linux-x64 --source "$DOTNET_CLI_HOME/.nuget/packages" "${flags[@]}" &&
unshare -Urn -- "$sdk" build native/TokenForge.Cli -c Release -r linux-x64 --no-restore "${flags[@]}"
```

Restore used the local cache. Build succeeded with zero warnings and zero
errors.

The shared fixture in `tests/fixtures/a2-catalog-mcp.json` drives the same
searches and exact detail lookups through both interfaces. The walkthrough
and A1 regression check ran in isolated network namespaces with an empty
credential home and a cleared environment.

```sh
sdk=/tmp/tokenforge-a1-sdk.B8p4La/dotnet
cli=native/TokenForge.Cli/bin/Release/net10.0/linux-x64/tokenforge.dll
scratch=$(mktemp -d)
unshare -Urn -- env -i PATH=/usr/bin:/bin HOME="$scratch" DOTNET_CLI_HOME="$scratch" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_EnableDiagnostics=0 timeout 120s python3 -u tests/PublishedCatalogMcp.test.py "$sdk" "$cli"
```

```text
tools/list: search_applications, get_application
verified: 2066 matches, 21 pages, full CLI/MCP evidence parity
both partitions: 5500 matches, 55 pages, full CLI/MCP evidence parity
name, resource, scopes and tenancy: 1 matches, 1 pages, full CLI/MCP evidence parity
case-sensitive scope miss: 0 matches, 1 pages, full CLI/MCP evidence parity
exact detail 0000000C-0000-0000-C000-000000000000 (includeNonVerified=False): 1 matches
exact detail 00000000-0000-0000-0000-000000000001 (includeNonVerified=False): 0 matches
exact detail 00000000-0000-0000-0000-000000000001 (includeNonVerified=True): 1 matches
exact detail ffffffff-ffff-ffff-ffff-ffffffffffff (includeNonVerified=False): 0 matches
18 invalid calls rejected; default and past-end pagination passed
A2 passed at ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62
```

```sh
sdk=/tmp/tokenforge-a1-sdk.B8p4La/dotnet
cli=native/TokenForge.Cli/bin/Release/net10.0/linux-x64/tokenforge.dll
scratch=$(mktemp -d)
unshare -Urn -- env -i PATH=/usr/bin:/bin HOME="$scratch" DOTNET_CLI_HOME="$scratch" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_EnableDiagnostics=0 timeout 120s python3 -u tests/PublishedCatalogSearch.test.py "$sdk" "$cli"
```

```text
A1 passed: 2066 verified, 5500 total, 3434 unknown tenancy; exact detail, provenance, explicit false vs. missing/null tenancy, byte-stable JSON round-trip, audience, conflicts, no-match and scope isolation.
```

`git diff --cached --check` passed.

## Extracted-package smoke

Run the synthetic protocol checks with Python 3 and the executable from an extracted
package. Copy `PublishedCatalogMcp.test.py` and `PublishedCatalogSearch.test.py`
together to a scratch directory. This mode generates all fixtures, including
the empty public scope export, and works outside a Git checkout.

```sh
python3 /path/to/tests/PublishedCatalogMcp.test.py --synthetic-only /path/to/extracted/tokenforge
```

From the source checkout, the Linux local validation runner covers both the synthetic
protocol checks and the redacted startup diagnostics against a trusted extracted package.
Install prerequisites separately. This preset requires PowerShell 7.6, Pester 6.2.0
and `python3` on PATH, and uses generated fixtures without reading pinned catalog history.

```sh
pwsh -NoProfile -File scripts/Invoke-TokenForgeLocalValidation.ps1 \
  -Preset OfflineCatalog -NativeExecutable /path/to/extracted/tokenforge
```

From the repository root, run these focused qualification regressions on Linux.
They use disposable child processes and a synthetic archive.

```sh
python3 -I tests/QualificationDeadlines.test.py
sh tests/Goal6OperatorRunbook.test.sh
```
