# Offline discovery coverage

Run the report from a TokenForge checkout that already has both pinned discovery-data commits and their partition blobs. Python 3.10 or later and Git are sufficient. Use `--catalog-repo /path/to/local/catalog-repo` if the objects are in a separate local repository.

```sh
python3 -B scripts/Measure-TokenForgeDiscoveryCoverage.py
```

If the three public captures are retained locally, pass the directory containing `microsoftApps.json`, `resources.json` and `roadtools.json`. Their expected revisions and SHA-256 hashes come from the post-review catalog's `Upstream` stamps. The report reads local files and refuses a supplied capture whose bytes fail the pinned hash check.

```sh
python3 -B scripts/Measure-TokenForgeDiscoveryCoverage.py --captures /tmp/tokenforge-b1-public-captures
```

## B1 milestone plan

- Reconcile both catalog partitions before and after review issue #151, verify that every published verified ID has matching evidence, and compare ownership and audience evidence gaps.
- Measure distinct IDs, overlaps and unique contributions for the three public sources. Replay capture membership when the bytes are available and compare each ID with the retained source claims.
- Account for all 17 new review candidates using their original source and labels, exact ownership receipts where available, and aggregate outcomes where the individual mapping is missing.

B1 excludes new collection, candidate ingestion, publication, tenant or authentication operations, generalizing the report to later batches, and hosted or cross-platform validation. Global Microsoft-owned multi-tenant application coverage remains unknown.

### Reproduce the local checks

Validation host was `paseo-lxc`, Linux x86_64, with Python 3.13.5. From the repository root with the two catalog commits and three captures retained on that host, run:

```sh
TOKENFORGE_B1_CAPTURES=/tmp/tokenforge-b1-public-captures python3 -B tests/DiscoveryCoverage.test.py -v
git diff --check
```

The five tests cover byte-stable JSON with and without raw captures, both pinned partitions, 17 review candidates, source overlap and unique IDs, missing versus empty sets, rejection of hash mismatch, and zero per-source membership differences with all three captures. Omit the environment variable if the public captures are unavailable. The pinned catalog replay and all four core tests still run, and the raw replay test is skipped.

## Reading the report

- **Catalog.** The pre-review catalog holds 2,062 verified and 3,434 non-verified IDs. The post-review catalog holds 2,066 verified and 3,434 non-verified IDs. The four added IDs have exact ownership review evidence. An owner tenant recorded in discovery attributes is a published hint. The separate verified evidence ledger records an owner outside the target tenant for 2,064 application service-principal results and two sign-in owner observations. The absence of a recorded sign-in audience leaves tenancy undetermined by that attribute.
- **Public sources.** `retainedCatalogClaims` counts membership by source URL across both post-review partitions. It is derived from retained catalog claims. `rawCaptureReplay` counts membership from locally available hash-verified captures. The compact ID projection uses application keys, resource identifier values and scope resource keys for ROADtools, the public MicrosoftApps ID normalization and quarantine rules for EntraDocs rows, and resource IDs for entrascopes.com. It emits membership only. The exact pinned inputs give 5,471 distinct public-source IDs, leaving 29 catalog IDs outside the public-source union. Pairwise counts include IDs present in all sources. A source's unique count excludes IDs shared with any other source.
- **Missing inputs.** JSON `null` marks an unknown count or value. A count of zero means the available evidence establishes zero. With only some captures, the raw union covers those captures and is a lower bound for the full union. Pairwise overlap is available when both inputs are present. All-source overlap, per-source unique contributions and catalog IDs outside the full union require all three captures.
- **Review candidates.** The two issue edits in the [sanitized receipt](discovery-coverage-issue-151.json) identify the 17 additions, each absent from both pre-review partitions. There were 12 provisioning-only candidates, three sign-in-only candidates and two shared candidates. The two multi-tenant labels and 15 unknown audience labels reflect the issue at discovery time. Sign-in attribution is available only at group level. The hosted run documents terminal pagination across five sources for a requested 30 days. The detailed receipt, source populations and provider retention are unknown. [Issue #151](https://github.com/nathanmcnulty/TokenForge/issues/151) · [Run 45735818610](https://github.com/nathanmcnulty/TokenForge/actions/runs/45735818610)
- **Review outcomes.** Exact service-principal reads verified two owners and exact sign-in records verified two more. The other 13 candidates are absent from both post-review partitions. The retained aggregate documents one managed identity and 12 unresolved owners after lab creation refusals. The managed identity's exact AppId is unknown. Creation refusals leave ownership and tenancy unresolved. [Service-principal review](https://github.com/nathanmcnulty/TokenForge/pull/158) · [Sign-in owner review](https://github.com/nathanmcnulty/TokenForge/pull/160) · [Milestone evidence](signin-review-provisioning-plan.md#milestone-evidence)

## Look up scope observations for a verified client

This separate report uses one catalog revision. From the repository root, run the following in Bash with Python 3.10+, Git and jq. The first pass lists supported exports at the pin. The second selects every weekly and supplemental scope file plus both aggregate receipts. Both passes read local Git objects only.

```bash
pin=d897aaee88f294969514a137b374a8b9f281eae4
measure=(python3 -B scripts/Measure-TokenForgeVerifiedCoverage.py --catalog-commit "$pin")
work=$(mktemp -d) || exit 1
ledger="$work/coverage.json"
"${measure[@]}" > "$work/inventory.json" || exit 1
jq -er '.scopeExports.availablePaths[]' "$work/inventory.json" > "$work/paths.txt" || exit 1
mapfile -t paths < "$work/paths.txt" || exit 1
chunks=()
for path in "${paths[@]}"; do
    chunks+=(--scope-chunk "$path")
done
"${measure[@]}" "${chunks[@]}" --coverage-receipt coverage-shallow.json \
    --coverage-receipt coverage-deep.json > "$ledger" || exit 1
jq -e '.scopeExports.selection == "complete"' "$ledger" > /dev/null || exit 1
sha256sum "$ledger"
```

Set `CLIENT_ID` to the exact lowercase AppId you want to review. To list verified IDs in lexical order, run `jq -r '.catalog.verifiedIds[]' "$ledger"`. The lookup rejects IDs outside the verified partition and returns every matching row, including repeated observations for the same resource.

```bash
jq -e --arg id "${CLIENT_ID:?Set CLIENT_ID to a verified AppId}" '
  if (.catalog.verifiedIds | index($id)) == null then error("AppId outside verified partition") else . end
  | .scopeExports as $s
  | [$s.observations[] | select(.ClientId == $id)] as $rows
  | {commit: .catalog.commit, clientId: $id, selection: $s.selection,
     status: (if ($rows | length) > 0 then "observed" else $s.missingRecordStatus end),
     missingRecordStatus: $s.missingRecordStatus, disclaimer: $s.disclaimer,
     observations: $rows}
' "$ledger"
```

Each row ties one `ResourceId` to its exact `ObservedAt`, `Scopes`, `Evidence`, published `SignatureValidated` flag and `SourcePath`. Match that path to `scopeExports.sources[].path` for the blob SHA-256. The lookup performs no signature validation. Keep rows separate across resources and dates. Only pairs with **both endpoints verified** appear here. A verified ID appearing solely as a resource has no client rows.

For an empty result or a missing resource relationship, use `missingRecordStatus`. With a complete selection, `absentFromSuppliedPublishedExports` means no matching verified pair in those exports. With partial or no selection (including an empty inventory), missing evidence is `unknown` even when some rows were observed. To check the no-selection case, run the lookup against `"$work/inventory.json"`. Neither absence nor aggregate assessment totals establish access, consent or support for a specific client.

### Pinned lookup receipt

At `d897aaee88f294969514a137b374a8b9f281eae4`, the full ledger above has SHA-256 `9135b536e6235a51b28d80fd23c01a3cd704c5803152b09b82de9cdaf003c426` before filtering. The 55 weekly files and one supplemental export contained 479 observations. One client was outside the verified partition. The remaining 478 rows covered 256 verified clients, two verified resources and 276 distinct pairs. All 478 published `SignatureValidated` values were `false`. Of 2,067 verified IDs, 1,811 had no matching client rows.

Both 2026-W42 receipts cover their own assessment populations. Read them separately from the verified observations.

| Receipt | Assessed applications | Successful applications | Assessed pairs | Successful pairs |
| --- | ---: | ---: | ---: | ---: |
| Shallow | 5,455 | 252 | 5,455 | 252 |
| Deep | 100 | 54 | 200 | 74 |

## Audit the verified clients with scope observations

Find prior audit bundles and archive new results using the
[evidence retention runbook](evidence-retention.md).

The local cohort audit selects every supported pinned scope export and retains
each observation with its date, exact scope values, published signature flag
and source path. It reports published permission claims, tenant consent events
and token observations separately. The before-and-after counts distinguish
new sources for an already populated field from clients whose field was
previously unknown. Different source values remain visible.

Use a private directory and generate the report from the pinned Git objects.
Optionally supply an independently retained [Microsoft Learn first-party app
table](https://learn.microsoft.com/en-us/power-platform/admin/apps-to-allow)
and its reviewed SHA-256. That table establishes names and first-party
ownership for its exact AppIds. It supplies no audience, redirect, permission
or token evidence. The optional `--approved-grant-audit` input accepts a
locally approved [minimized schema v2 audit from one tenant](signin-directory-provisioning.md#replay-delegated-grant-and-consent-audits).
The report omits grant identifiers and includes only successful audit rows for
its exact pairs. A consent event with unknown scopes still has unknown scopes.

```bash
umask 077
pin=d897aaee88f294969514a137b374a8b9f281eae4
work=$(mktemp -d) || exit 1
python3 -B scripts/Measure-TokenForgeObservedClientAudit.py --catalog-commit "$pin" \
    --microsoft-first-party-table "$capture" --microsoft-table-sha256 "$capture_sha256" \
    > "$work/audit.json" || exit 1
jq '.coverage' "$work/audit.json"
```

At this pin, the retained Microsoft Learn capture with SHA-256
`ff6888085e2aa9491cafc238a60910b1cc0e6ce0663ce894804d764ea8f25bbd` added name
and ownership provenance for 80 clients. Sixty-four clients gained their first
explicit ownership claim under this report's rules. Sixteen more names had
differing source values. The report reconciled all 478 observations and 276
pairs with no new token observations. It found published permission claims
for 266 pairs. No approved tenant consent input was supplied in that run.

For local exact-pair lookup, extract the three catalog files and prepare a
trusted v3 manifest binding their digests and the reviewed audit file. Keep the
audit and its output private, and provide them only to a trusted local MCP
client. The ordinary catalog and public scope lookup continue to use their
existing manifests.

```bash
mkdir "$work/snapshot" || exit 1
for path in applications.json applications.non-verified.json applications.verified-evidence.json; do
    git --no-replace-objects cat-file blob "$pin:$path" > "$work/snapshot/$path" || exit 1
done
audit_sha256=$(sha256sum "$work/audit.json") || exit 1
jq -e --arg digest "${audit_sha256%% *}" '{
    SchemaVersion: 3, CatalogRevision: .catalog.commit, PrivateAuditSha256: $digest,
    Files: (.catalog.sources | map({key: .path, value: .sha256}) | from_entries)
}' "$work/audit.json" > "$work/trusted-v3.json" || exit 1

tokenforge catalog get --snapshot "$work/snapshot" --revision "$pin" \
    --trusted-manifest "$work/trusted-v3.json" --private-scope-audit "$work/audit.json" \
    --id "$app_id" --resource "$resource_id"
```

Use the same snapshot, revision, manifest and audit flags with `catalog mcp`
and call `get_scope_evidence` with the exact client `appId` and `resourceId`.
Both interfaces return the same schema v2 lookup payload with an `Audit`
object. Null audit fields indicate that the app or pair is outside the audit.
An in-cohort pair with no supplied consent events has status `unknown`.

Use `catalog get-scope-many` to inspect up to 25 exact pairs with one
catalog and evidence load. Pass the same snapshot, revision, manifest and
audit options, and repeat `--pair APP_GUID/RESOURCE_GUID`. A public scope
export with a trusted version 2 manifest also works. The `Results` array
preserves input order and duplicates. Each result is the same payload
returned by `catalog get` for its pair, including empty evidence for a
lookup with no match in the supplied export.

In PowerShell, use `Find-TokenForgeApplicationEvidence -ScopePairs`
with an array of the same `APP_GUID/RESOURCE_GUID` strings. Supply
`-TrustedManifestPath` and either `-PublicScopeExportPath` or
`-PrivateScopeAuditPath`. The Python binding offers
`PublishedCatalog.get_scope_evidence_batch` and uses a sequence of
`(app_id, resource_id)` pairs.

### Add reviewed application configuration

Use `--reviewed-configuration` and `--reviewed-configuration-sha256` with
the audit command to add independently attributable, exact-AppId facts. The
review manifest must use `format: TokenForgeReviewedConfigurationEvidence`,
`schemaVersion: 1` and `catalogCommit` equal to the full audit commit. It has
two arrays.

- Each `sources` entry supplies `file`, `sha256` and `kind`. Put each UTF-8
  capture beside the manifest. For `publicDocumentation` and
  `publicDirectoryReadback` include the source `url`. For
  `approvedDirectoryReadback`, retain only approved, minimized evidence and
  omit the URL. Both readback kinds need an `evidenceDate` in `YYYY-MM-DD`
  form. Use the publication date when a public readback supplies no exact
  observation date and set `evidenceDateKind` to `publication`. Use
  `observation` for an actual observation date. Older untyped dates remain
  unclassified in the freshness comparison.
- Each `claims` entry supplies `appId`, `field`, `value`, `sourceSha256` and
  `locator`. The locator identifies the record, table row or section that the
  reviewer checked. Confirm the source supports the exact app and field value,
  and check its origin before counting it as independent evidence. The import
  checks the pins, input shape and exact AppId presence in the capture. The
  reviewer establishes whether the source actually supports the claim.

Use the configured `SignInAudience` enum from a registration or an explicit
directory readback. A successful personal-account sign-in can leave the exact
enum unknown. `IdentifierUris` describes the application registration. A login
hostname, tenant-local service principal name, or access token audience alone
does not establish that property. A reviewed explicit empty URI array is an
observed value. Omitted properties remain unknown if no other claim supplies
them. Keep source dates on all historical readbacks.

Pass the manifest and its reviewed digest alongside the baseline inputs in the
audit recipe above. Inspect `.coverage.configurationEnrichment` for the change
from that baseline, including new evidence, first known values, and conflicts.
Use the same v3 manifest recipe to bind the updated audit for CLI and MCP.

At `d897aae`, a second pass over 12 retained public captures added dated
`SignInAudience` evidence for 20 clients and first ownership evidence for 15.
The [2020 tenant reference](https://www.rickvanrousselt.com/blog/azure-default-service-principals-reference-table/)
and [2024 Azure CLI readback](https://github.com/Azure/azure-cli/issues/28628#issuecomment-2019213567)
provided the audience values. The first source's date is its publication date.
No new registration-level identifier URIs or approved tenant consent events
qualified. All 478 historical token observations and 276 pairs carried through.

### Compare audit revisions and rehearse a freshness check

Generate both audit files with the recipe above and record their SHA-256
digests. The comparison accepts different catalog commits and repeated
enrichment passes on the same catalog commit. The output pins both audits.
Keep the full comparison local because it can contain reviewed consent and
other private evidence.

```bash
python3 -B scripts/Compare-TokenForgeObservedClientAudits.py \
    --baseline "$baseline_audit" --baseline-sha256 "$baseline_sha256" \
    --current "$current_audit" --current-sha256 "$current_sha256" \
    > "$work/comparison.json" || exit 1
jq '.configurationCoverage.SignInAudience | del(.currentUnknownAppIds, .currentConflictingAppIds)' \
    "$work/comparison.json"
```

Read `configurationChanges` to see first documented values, changed values,
claims that lost all supporting evidence, and additional sources for values
already recorded. The comparison reports the latest evidence date in each
side and flags dates that advanced. A newer publication or readback is a
dated claim. Different values remain visible as a conflict when both are
retained. A new source identity is a lead for corroboration. Source
independence still depends on the evidence review.

The field-change counts cover shared clients. `cohort` lists clients and exact
pairs that entered or exited so they stay distinct from changes to an existing
entry. `pairEvidenceCoverage` counts pairs with evidence in each snapshot.
`pairEvidenceChanges` tracks published permission claims, consent events and
token observations independently for shared pairs. Repacking a token
observation into another export, reordering its scopes, or spelling its UTC
timestamp differently leaves the observation identity unchanged.

For a freshness pilot, start with the 20 clients with dated audience evidence.
Use approved, minimized records from normal use. Match the exact AppId and
retain the observation date and reported `signInAudience`. For identifier URI
review, use an exact application registration record and prioritize apps also
documented as resources. For consent, use a separately approved minimized v2
audit and match the exact client and resource. Record unsupported or absent
fields as unknown. In exact CLI and MCP lookup, the date is under
`Audit.Metadata.SignInAudience.claims[].source.evidenceDate`.

The Linux scope-evidence suite rehearses this intake, comparison and CLI/MCP
readback using synthetic configuration and consent records. A real tenant
pilot needs approved retained inputs for the selected clients and pairs.

For approved records already in minimized form, pass
`--approved-configuration-readback "$readback"` and
`--approved-configuration-readback-sha256 "$readback_sha256"` to the audit
command. This input can accompany the historical reviewed configuration so
the audit retains both dates. Its format is
`TokenForgeApprovedConfigurationReadback`, with integer `schemaVersion` 1,
the full `catalogCommit`, and a `records` array. Each record needs an exact
`appId`, `observedOn` in UTC `YYYY-MM-DD` form, and `recordKind` of
`applicationRegistration` or `applicationBackedServicePrincipal`. Either
kind may carry `signInAudience`. Only a registration record may carry
`identifierUris`. Omit unavailable values or use `null`. An empty
`identifierUris` array means the registration explicitly reported no URIs.
Keep the approved input and its digest local.

### Build the offline review queue

For a portable review round with recorded decisions and history, use the
[offline catalog review workflow](offline-catalog-review.md).

Use the comparison command with `--as-of YYYY-MM-DD` to compute evidence ages
at a reproducible UTC date. The default stale threshold is 365 days, adjustable
with `--stale-after-days`. Read `cohortCoverage` for counts and
`reviewQueue.items` for the exact fields to review. The order is conflicts,
stale observations, unknown fields, then known fields with no observation
date. A publication date never advances the observation date. Older untyped dates
are still visible in claims. Read `observationDateAdvanced` to measure freshness
and `currentLatestPublicationDate` to see the latest typed publication.

## Pinned ROADtools source parity

Use `Compare-TokenForgeRoadtoolsCatalog.py` to compare retained ROADtools bytes with source claims in a trusted local TokenForge catalog commit. The report reads the ROADtools URL, revision and SHA-256 from the commit's nonverified `Upstream` stamp and verifies the capture before parsing it. The capture can have any filename. The report reads local files and Git objects and requires no credentials, network access or upstream checkout.

```bash
python3 scripts/Compare-TokenForgeRoadtoolsCatalog.py \
  --catalog-repo /path/to/local/TokenForge \
  --catalog-commit d897aaee88f294969514a137b374a8b9f281eae4 \
  --roadtools-capture /path/to/retained/roadtools.json
```

- `sourceParity` covers both catalog partitions. It compares exact client/resource pairs, case-sensitive named scope tuples, the source-attributed `Name`, `PublicClient`, `Foci` and `RedirectUris` fields, and resource ID/identifier URI pairs from ROADtools `PublishedResource` claims. URI arrays are compared as case-sensitive sets. Distinct retained values remain visible as differences. An explicit empty scope list establishes pair presence even with zero named scope tuples. A missing scopes field is tracked separately. GUIDs are normalized to lowercase, duplicate normalized raw client or per-client resource keys are rejected, and the zero client placeholder is ignored.
- `verifiedObservationOverlap` restricts comparisons to pairs whose client and resource are both in the verified partition. It uses the committed public scope exports and counts distinct pairs and scope tuples separately from observation records. Signature validation is reported as marked in those exports. The overlap describes published observations in this catalog snapshot. Source parity measures agreement with a derived import and provides no independent corroboration. Observations are session- and tenant-dependent.
- Add `--app-id <client-guid>` for differences involving one exact client. Add `--resource-id <resource-guid>` to inspect one exact pair even when its sources agree. The detail includes pair presence, scope counts and sampled differences, plus metadata differences and identifier URI differences for the selected identifier. The report returns at most 25 pair rows and 25 entries per difference list, with totals for the full selection. Differences are reported in JSON with a successful exit. Input or pin failures return a nonzero exit.

For the catalog pin above, ROADtools revision `3b975e832aa543d6d1b2466a3a5be0bd9e01d304` matched all 12,637 pairs, 18,969 named scope tuples, 506 apps for each metadata field and 3,734 resource ID/identifier URI pairs. The verified-endpoint subset contained 12,600 raw pairs and 18,912 raw tuples. The public observations overlapped 2,214 of those tuples, with 16,698 raw-only and 585 observed-only. The inventory included 478 observation records with both endpoints verified, zero marked signature validated.

App detail includes a verified pair with source evidence and no observation even when both sides have zero named scopes. Named scope entries that are empty or whitespace-only cause input refusal. Explicit empty scope arrays remain valid.

Each side of an app metadata difference reports `total` distinct variants, a `truncated` flag, and up to 25 variants in `values`. Each `RedirectUris` variant is itself an object with `total` distinct URIs, a `truncated` flag, and the first 25 URIs in ordinal order in `values`. Comparison uses the full sets.
