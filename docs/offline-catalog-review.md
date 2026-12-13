# Run an offline catalog review

A review round takes a pinned catalog, a baseline audit and reviewed local
inputs. It produces one private directory containing the snapshot, audit,
comparison, prioritized cases and the trusted v3 manifest used by CLI and
MCP. Each round has its own digest, and the source catalog and previous
round stay available for repeat work.

For standalone use, [produce or verify a source kit](offline-review-kit.md).
Run the commands below from the extracted kit root or the TokenForge checkout.
Links marked **checkout** refer to guides in the full TokenForge checkout.

For a fictional practice run, follow the
[offline catalog review walkthrough](walkthroughs/offline-catalog-review.md).

## Prepare the first round

Use Python 3.10 or later and Git 2.31 or later on Linux. The full catalog
commit and its objects must be available in a local repository. Use a
baseline from the bundled `scripts/Measure-TokenForgeObservedClientAudit.py`
with `--catalog-repo` and `--catalog-commit`. See the
[observed client audit](discovery-coverage.md#audit-the-verified-clients-with-scope-observations)
(**checkout**) for audit options, or find a retained baseline via the
[evidence retention runbook](evidence-retention.md) (**checkout**).
Choose a private parent directory on
persistent storage for the output. Create the plan beside the input files.
A plan with no new inputs can still generate cases from retained evidence.

```json
{
  "format": "TokenForgeCatalogReviewPlan",
  "schemaVersion": 1,
  "catalogCommit": "d897aaee88f294969514a137b374a8b9f281eae4",
  "asOf": "2026-12-12",
  "staleAfterDays": 365,
  "inputs": {}
}
```

Each input entry has `file` and `sha256`. Use a relative filename beside the
plan, and pin the exact bytes reviewed. The supported entries are
`microsoftTable`, `reviewedConfiguration`, `approvedConfigurationReadback`
and `approvedGrantAudit`. For overlapping grant captures, use
`approvedGrantAudits`. Reviewed configuration captures must also be beside
the plan, as named in the configuration manifest. Use only approved
minimized tenant inputs. Sources, scopes and the evidence categories follow
the [audit contract](discovery-coverage.md) (**checkout**).

### Draft a plan from local pins

Use `draft-plan` to assemble the same v1 JSON from filenames and SHA-256 pins
you already hold. Pass the full local catalog commit and an explicit
`--as-of YYYY-MM-DD`. Both `--catalog-repo` and `--input-dir` default to the
current directory. The stale threshold defaults to 365 days. Override it
with `--stale-after-days` in the range 1 to 3650.

In a private input directory, choose a new plan filename beside the evidence.
This example supplies all evidence types. Omit any input flag for evidence
you aren't supplying.

```sh
plan="$input_dir/plan.json"
(
  umask 077
  set -C
  [ ! -e "$plan" ] && [ ! -L "$plan" ] || exit 1
  python3 -B scripts/Run-TokenForgeCatalogReview.py draft-plan \
    --catalog-repo "$catalog_repo" --catalog-commit "$catalog_commit" \
    --input-dir "$input_dir" --as-of 2026-12-12 \
    --microsoft-table learn.html "$table_sha256" \
    --reviewed-configuration reviewed.json "$manifest_sha256" \
    --approved-configuration-readback readback.json "$readback_sha256" \
    --approved-grant-audit older-grants.json "$older_grants_sha256" \
    --approved-grant-audit newer-grants.json "$newer_grants_sha256" \
    --same-tenant > "$plan"
)
```

Each evidence flag takes a bare relative filename and a lowercase SHA-256
pin. Supply the reviewed configuration manifest's pin on the command line.
Each entry in its `sources` list must carry its own `file` and `sha256` for
the exact capture bytes in the same directory. Repeat
`--approved-grant-audit` for up to 24 distinct captures. For multiple
captures, explicitly attest `--same-tenant`. The plan orders those captures
by digest. Use `--include-grant-only-pairs` to opt into those lookups.

The command checks that the commit object is available locally and verifies
all named file pins before emitting JSON. It shares the `prepare` intake
limits of 500 distinct filenames, 8 MiB per file and 64 MiB total. Evidence
files must be regular files. Symlink entries are rejected. Drafting reads
only the named inputs and manifest references. The approval flags record
your explicit choice of input, and the tenant flag records your attestation.
`prepare` rechecks the pins and validates the catalog, baseline, evidence
formats, cohort and approval rules. Run it with the same catalog repository
and the SHA-256 of the exact plan bytes after a successful draft. A failed
draft emits no JSON, though shell redirection may leave an empty plan file.

### Combine grant captures

Use `approvedGrantAudits` in place of `approvedGrantAudit` to replay up
to 24 minimized schema v2 captures from the same tenant. Supply an input
object with `sameTenant` set to `true` and a `captures` array containing
distinct `file` and `sha256` entries. The file names and hashes follow
the same rules as single captures.

Exact repeated minimized observations share one output row with all supporting
capture digests in `sources`. Events with different scope evidence retain
separate rows. The combined packet counts observations once and reports
each supporting capture in the source view. Grant identifiers remain in
the retained inputs. A capture leaving the supplied window changes
coverage and does not establish a removal.

Set the plan's top-level `includeGrantOnlyPairs` to `true` to make those
pairs available in private CLI and MCP scope lookups as well. Both endpoints
must be in the pinned verified partition, and the pair must have at least one
reviewed grant observation. The generated audit uses schema v2 and records the
grant-only count separately from token coverage. Its existing trusted v3
manifest pins the audit bytes. Without the opt-in, the audit remains schema v1.
The standalone audit command offers the same option as
`--include-grant-only-pairs`.

With the evidence summary enabled, a grant-only match reports
`TenantConsentStatus: observed` and `TokenScopeStatus: noMatchInSuppliedAudit`.
Grant events describe the recorded change at its observation time. The scope
fields distinguish unknown values from explicitly empty sets.

```sh
python3 -B scripts/Run-TokenForgeCatalogReview.py prepare \
  --catalog-repo "$catalog_repo" --plan "$plan" --plan-sha256 "$plan_sha256" \
  --baseline "$baseline" --baseline-sha256 "$baseline_sha256" \
  --output "$private_root/round-001"
```

Store the printed `bundleSha256` with the locator in the evidence index.
The directory appears as a complete set and refuses to overwrite a
previous round. Verify it against the independently retained pin.

```sh
python3 -B scripts/Run-TokenForgeCatalogReview.py verify \
  --bundle "$private_root/round-001" --bundle-sha256 "$round_sha256"
```

Use `comparison.json` for changes and `cases.json` for exact fields needing
review. The priority is conflicts, stale observations, unknown values, then
known values with unknown observation dates. Each case includes the actual
claims and a digest that binds its evidence and reason. A missing case can
clear from the active queue while its earlier review remains in history.

```sh
python3 -B scripts/Run-TokenForgeCatalogReview.py cases \
  --bundle "$private_root/round-001" --bundle-sha256 "$round_sha256" \
  --reason conflict --limit 20
```

Use `nextOffset` with the same filters to continue. `--case-id` retrieves
one exact case with claims and decision history. To list cleared cases,
select `--state cleared`. Add `--actionable` to list active sign-in audience
conflicts with a dated directory readback that supports a private candidate.
The latest observations must agree as of the round date. Open the exact case
to review its full evidence and use the returned `eligibleClaimSha256`
to bind your selection.

For several exact lookups in the same round, repeat `--case-id` to verify
the independently pinned bundle once.

```sh
python3 -B scripts/Run-TokenForgeCatalogReview.py cases \
  --bundle "$private_root/round-001" --bundle-sha256 "$round_sha256" \
  --case-id "$first_case_id" --case-id "$second_case_id"
```

One non-empty ID returns the existing `case` field. A lone empty
`--case-id` retains the paged browse behavior. With 2 to 25 non-empty
IDs, the JSON response has a `cases` array of full case records in request order.
Repeated IDs produce repeated entries, and missing IDs produce `null`
in their corresponding positions. The command returns the catalog commit
and bundle pin in either form. For a batch, supply only the bundle, pin
and exact IDs as lookup options. The command reads the sealed round and
prints the result after verification.

To inspect the same results through CLI or MCP, first verify the bundle, then
use its `snapshot/`, `trusted-v3.json` and `audit.json` with the trusted local
[exact-pair lookup](discovery-coverage.md#audit-the-verified-clients-with-scope-observations)
(**checkout**).
Use the catalog commit recorded by `BUNDLE.json` for the revision.

## Record decisions and advance

Inspect each case with `cases --case-id` as shown above, using the same
independently pinned bundle you intend to review. After examining its claims
and history, supply your decision date, state and rationale explicitly. The
states are `acknowledged`, `needsFollowup` and `open`. Acknowledging a conflict
leaves both claims visible. Keep credentials and raw records out of reasons.
Choose a fresh path for the draft file.

```sh
decisions="$private_root/round-001-decisions.json"
(
  umask 077
  set -C
  python3 -B scripts/Run-TokenForgeCatalogReview.py draft-decisions \
    --bundle "$private_root/round-001" --bundle-sha256 "$round_sha256" \
    --decided-on "$decided_on" \
    --decision "$first_case_id" acknowledged "$first_reason" \
    --decision "$second_case_id" needsFollowup "$second_reason" > "$decisions"
)
```

Repeat `--decision CASE_ID STATE REASON` for up to 25 distinct active cases.
The command verifies the selected bundle once, resolves the current evidence
pin for each exact case ID, and writes only the schema v1
`TokenForgeCatalogReviewDecisions` JSON to stdout in request order. Case
inspection is the separate step for viewing claims and history. Drafting is
read-only and leaves applying decisions to `review`.

After drafting succeeds, check the decision file and compute its SHA-256
independently. Use the resulting digest as `decisions_sha256` when applying
the decisions to a new round. You can also supply a manually authored schema
v1 file to `review`.

```sh
sha256sum -- "$decisions"

python3 -B scripts/Run-TokenForgeCatalogReview.py review \
  --bundle "$private_root/round-001" --bundle-sha256 "$round_sha256" \
  --decisions "$decisions" --decisions-sha256 "$decisions_sha256" \
  --output "$private_root/round-001-reviewed"
```

For the next `prepare`, replace the baseline options with `--previous` and
`--previous-sha256` pointing to the reviewed bundle. Use a new plan date and
new output directory. Previously admitted configuration observations carry
forward for clients still in scope. A case with the same evidence retains its
review state. A changed case reopens and keeps its decision history. A client
that leaves the cohort receives `outsideCurrentCohort`. Consent events reflect
the supplied review window, while earlier rounds preserve their own history.

Each step works with local inputs. The manifest verifies integrity and
internal evidence bindings. The provenance and meaning of a source still
require review. Follow the [retention runbook](evidence-retention.md) (**checkout**) to keep
the output pin, source revision and decision history findable.

## Stage and verify a private audience candidate

An acceptance records the latest supported configuration as of its
observation date. The prior claims and their dates stay visible alongside the
selected value. Review the exact AppId, value, readback source and date
before selecting it. If the latest observations disagree, leave the case open.
An existing signed public audience decision needs separate reconciliation.

Use `draft-acceptance` to write the private acceptance JSON from explicit
selections. Take the case ID and exact claim digest from the pinned round's
`cases --actionable` results. Pass the acceptance date and a short reason for
each selection. Repeat `--accept` in the order you want the decisions recorded.
Treat the reason as private in both the output and the command line, which may
be visible in shell history or process listings.

In a private directory, create a new restricted file, retain its SHA-256
separately, and use that pin with `stage`. Continue only if drafting succeeds,
since shell redirection can leave an empty file on failure.

```sh
(
  umask 077
  set -C
  python3 -B scripts/Stage-TokenForgeCatalogAudienceReview.py draft-acceptance \
    --catalog-repo "$catalog_repo" \
    --review-bundle "$private_root/round-001" --review-bundle-sha256 "$round_sha256" \
    --accepted-on "$accepted_on" --accept "$case_id" "$claim_sha256" "$reason" \
    > "$acceptance"
)
```

After a successful draft, run `sha256sum -- "$acceptance"` and retain the
digest as `acceptance_sha256` for staging. Drafting derives the case evidence
digest from the verified round, checks the proposed decisions against the
pinned catalog and any prior candidate, and writes the JSON to stdout. The
separate `stage` command creates the candidate.

You can also create a private acceptance JSON file manually with `format` set to
`TokenForgePrivateAudienceAcceptance`, integer `schemaVersion` 1, the
`reviewBundleSha256`, and an ISO date `acceptedOn` on or after the review
date. Every entry in `decisions` supplies the exact `caseId`, the
`caseEvidenceSha256` from the case's `evidenceSha256`, a selected
`claimSha256` and a short `reason`.

```sh
python3 -B scripts/Stage-TokenForgeCatalogAudienceReview.py stage \
  --catalog-repo "$catalog_repo" \
  --review-bundle "$private_root/round-001" --review-bundle-sha256 "$round_sha256" \
  --acceptance "$acceptance" --acceptance-sha256 "$acceptance_sha256" \
  --output "$private_root/audience-candidate"
```

The result includes the candidate Git commit, exact parent and
`candidateBundleSha256`. The directory contains a local Git bundle, a semantic
`candidate-diff.json` and a trusted v3 snapshot for CLI and MCP. The existing
source repository refs are untouched. Store the candidate and its digest
privately. Public release requires its own review.

```sh
python3 -B scripts/Stage-TokenForgeCatalogAudienceReview.py verify \
  --catalog-repo "$catalog_repo" \
  --review-bundle "$private_root/round-001" --review-bundle-sha256 "$round_sha256" \
  --candidate "$private_root/audience-candidate" --candidate-sha256 "$candidate_sha256"
```

Candidate imports give Git an exact copy verified against the manifest's
SHA-256 in private scratch space. If the default temporary location has
insufficient space for verification, set `TMPDIR` to a writable location with
room for the staged bundle and imported Git objects.

Run the exact-pair CLI and MCP lookups using the candidate's snapshot,
manifest, audit and revision. Read the selected value at
`Audit.Metadata.SignInAudience.reviewedValue` and check the prior claims
under `claims`. To roll back, use the original round's snapshot, manifest,
audit and revision together. Verify the original bundle and compare its
manifest and audit digests with `rollback.json` before switching.

## Continue a prior candidate

Prepare a follow-up round from the exact review bundle that backed the
previous candidate. Keep the same public catalog pin for the candidate
chain or use the rebase procedure below when it advances. Pass
`--previous-candidate` and `--previous-candidate-sha256` to
`cases --actionable`, `draft-acceptance`, `stage` and `verify`. The previous candidate stays
available as its own trusted snapshot and has an independently retained
digest.

A newer approved readback can confirm the same value or supersede it.
Confirmation advances the evidence date. Supersession changes the selected
value. Both preserve earlier decisions under
`Audit.Metadata.SignInAudience.reviewHistory`. A stale observation cannot
be staged again, and conflicting latest observations stay open. The Git
candidate is a child of the previous private candidate. Use the earlier
private candidate's snapshot, manifest, audit and revision for rollback
and check its exact pin and hashes against the new `rollback.json`.

### Carry decisions onto a newer public catalog

Prepare the next review round with the new public commit and use the
previous candidate's review round as `--previous`. The new commit must
descend from the earlier public pin. Use `--rebase` with the previous
candidate flags when drafting, staging or verifying. To carry decisions without
a new readback, pass `--rebase` with the previous candidate flags and an explicit
`--accepted-on`, omitting `--accept`. This drafts an acceptance with the new
round digest and an empty `decisions` array. Drafting a follow-up or rebase
imports the pinned previous bundle into temporary Git storage for verification.

The candidate starts from the new public tree and reapplies only the
previously reviewed private audience fields. If a reviewed AppId has left
the verified partition or its public audience evidence has changed, staging
stops with the exact AppId for reconciliation. It also stops if the app
has left the review cohort. A carried decision retains its original date
and appears as `carried` in the candidate diff.

The new public commit is the Git parent. The rollback receipt still points
to the earlier private candidate and its exact manifest and audit digests.
Use `--rebase` when including the rebased candidate in a refresh report.

Run preflight before creating an acceptance or staging the candidate:

```sh
python3 -B scripts/Stage-TokenForgeCatalogAudienceReview.py preflight \
  --catalog-repo "$catalog_repo" \
  --review-bundle "$private_root/round-002" --review-bundle-sha256 "$next_round_sha256" \
  --previous-candidate "$private_root/audience-candidate" \
  --previous-candidate-sha256 "$candidate_sha256"
```

The JSON result lists all previous decisions with their blockers and the
names of any changed public audience fields. It also shows the earliest
acceptance date and newer eligible claim digests for carryable apps.
Automated callers can gate staging on `canCarryAll`. A valid preflight
returns JSON even with blockers. Invalid inputs produce a nonzero exit.
Preflight imports the previous bundle into temporary Git storage for
verification. It leaves the source repository and candidate files untouched.

## Measure the refresh

Generate the private refresh packet for adjacent rounds. It includes the
current queue, changes to observed configuration, and the coverage gained
or lost per evidence source. To include a verified local candidate and its
exact diff, supply `--candidate` and `--candidate-sha256`. If continuing
a candidate chain, also supply the previous candidate options.

```sh
umask 077
python3 -B scripts/Report-TokenForgeCatalogRefresh.py \
  --catalog-repo "$catalog_repo" \
  --baseline "$private_root/round-001" --baseline-sha256 "$round_sha256" \
  --review-bundle "$private_root/round-002" --review-bundle-sha256 "$next_round_sha256" \
  > "$private_root/refresh-002.json"
```

The denominator includes every verified AppId at each pin. The report
identifies which apps use enriched review data and which use published
metadata alone. It counts exact verified app/resource pairs separately for
token observations, published permission claims, and supplied directory
grant events. Declaration-only and grant-only pairs count even when absent
from the existing token observation audit. Each scope list is a historical
union for its source. `null` means unknown, while `[]` means explicit
evidence with no named scopes. The report flags whether a grant audit was
supplied. A pair leaving that evidence window is a coverage change and
does not establish revocation. Archive the packet with its pinned inputs.

### Browse verified application metadata

Use one pinned review bundle and the local catalog repository to see metadata
coverage for every verified AppId, including apps outside the token audit.
The catalog repository defaults to the current directory.

```sh
python3 -B scripts/Report-TokenForgeCatalogRefresh.py \
  --catalog-repo "$catalog_repo" --metadata-coverage \
  --review-bundle "$private_root/round-002" --review-bundle-sha256 "$next_round_sha256" \
  --metadata-field SignInAudience --metadata-status unknown \
  --metadata-basis publishedCatalog --metadata-limit 50
```

The fields are `Name`, `Ownership`, `SignInAudience`, `PublicClient`,
`RedirectUris`, and `IdentifierUris`. Omit `--metadata-field` to include
all six. Use `--metadata-status` with a single selected field. The status
`unknown` means the supplied evidence has no value. `observed` means it
supports one distinct value, and `conflicting` means it contains multiple
distinct values. Observed `SignInAudience` describes the configured
audience. Ownership and consent require their own evidence.

The per-app basis is `reviewAudit` for audited clients and
`publishedCatalog` for apps using the published catalog fallback.
`statusCounts` covers the selected fields across all verified apps and
within each basis, including zero counts. The corresponding
`denominators` and counts ignore status and basis filters. Those filters
apply together to the `apps` list.

Results are sorted by AppId. The default page starts at offset zero and
returns up to 50 matches. Repeat the same pinned query with
`--metadata-offset` set to `page.nextOffset` to continue. A null next
offset marks the end. Use `--metadata-limit 0` for all remaining matches.
Keep the output with its pins for offline replay.

### Compare verified application metadata

Use two independently pinned, adjacent review bundles to compare metadata
across all verified AppIds, including apps outside the audit cohort. The
local catalog repository must contain both bundles' catalog commits and
defaults to the current directory.

```sh
python3 -B scripts/Report-TokenForgeCatalogRefresh.py \
  --catalog-repo "$catalog_repo" --metadata-changes \
  --baseline "$private_root/round-001" --baseline-sha256 "$first_round_sha256" \
  --review-bundle "$private_root/round-002" --review-bundle-sha256 "$next_round_sha256" \
  --metadata-field RedirectUris --metadata-limit 50
```

Each shared app uses its audit metadata when present and its published
catalog metadata otherwise. A field change reports both statuses and
distinguishes `newlyDocumented`, `becameUnknown`, `valuesChanged`, and
`claimSetOnly`. For example, one documented URI set can replace another
while the field stays `observed`. A claim-set-only change preserves the
distinct documented values while adding or removing claims. Claim counts
and the observation-date flag describe the supplied evidence. Changes in
documented values or claims alone cannot establish a live configuration
change or independent corroboration.

The `denominators`, `cohortChanges`, and `changeCounts` describe the full
comparison on every page. Entering and leaving AppIds appear in
`cohortChanges`. Field counts cover shared apps, with `statusChanged` and
`observedToObserved` counting subsets of the four change kinds.

The optional field filter selects field changes in `apps`. Per-app basis
changes still appear, including when the selected field is unchanged.
The view pages matching shared apps in AppId order, with the same offset
and limit controls as metadata coverage. The packet contains AppIds,
statuses, bases, pins and aggregate change metadata. Raw values, source
URLs and grant data are omitted.

### Read a smaller report

Add `--summary` to get only coverage totals, counts of changes and cases
ready for review. Use `--app-id` for an exact client lookup. Add
`--resource-id` to include only that pair's scope evidence and changes.
An absent app has a null `application`. A verified app can have an empty
pair list for a resource. Neither result establishes lack of access.

Use the same options on an independently pinned saved full packet to
skip rebuilding the rounds. A summary or lookup is suitable for inspection.
Keep the full packet in the archive for reproducible secondary lookups.

```sh
python3 -B scripts/Report-TokenForgeCatalogRefresh.py \
  --saved-report "$private_root/refresh-002.json" --saved-report-sha256 "$refresh_sha256" \
  --app-id "$app_id" --resource-id "$resource_id"
```

For several selections from the same saved packet, repeat
`--lookup APP_ID [RESOURCE_ID]` up to 25 times. The output is a JSON array
in request order, including duplicates and misses. Each entry matches the
corresponding single lookup, including app-level review details for exact
pairs. The tool verifies and decodes the saved packet once per batch.
Use `--lookup` by itself as the view selector with `--saved-report` and its
independent `--saved-report-sha256`.

```sh
python3 -B scripts/Report-TokenForgeCatalogRefresh.py \
  --saved-report "$private_root/refresh-002.json" --saved-report-sha256 "$refresh_sha256" \
  --lookup "$app_id" --lookup "$app_id" "$resource_id"
```

### See what each source contributes

Add `--sources` to the command that reads the original pinned rounds. This
view counts evidence per upstream publication, retained capture or token
export. It compares the union across sources within each evidence category.

- `addedToSource` counts new units attributed to that source.
- `newToEvidenceCategory` counts units absent from every source in the
  same baseline category.
- `onlyCurrentSource` counts units the current report would lose if it
  dropped that source.

Units are exact pairs, pairs with known scope sets, named scopes on exact
pairs, configuration fields and distinct field values. Unknown scopes do
not count as known, and explicit empty scope sets can count as known
without contributing a named scope. Token observations use the export
recorded by the audit, whose inventory rejects duplicate observations.
More than one source can contribute a
new unit. The category totals deduplicate it, and shared evidence does not
establish independent corroboration. The private view identifies approved
configuration captures by digest and omits raw grant IDs and field values.

### Read the dated history of one pair

Add `--timeline`, `--app-id` and `--resource-id` when reading two
adjacent pinned rounds. This returns dated token observations and
minimized grant audit events for the exact pair, including grant-only
pairs. Each entry shows which rounds contained it and the source digests.
Untimed published permission claims remain in the ordinary pair report.

Grant events preserve before and after scopes and the explicit additions
and removals derived from that event. The timeline groups exact minimized
facts and does not reconcile grant identity across rounds or tenants.
When a capture ages out of the supplied window, earlier observations
stay visible under the baseline round. A missing observation does not
establish removal or current access.

To follow a longer history, repeat `--via-round PATH SHA256` in order
between the baseline and current rounds. Each hop must link to its exact
predecessor. Include any intervening review decision bundle that the next
round references. Those bundles preserve the same dated evidence, so they
add source references to timeline entries without duplicating events.
The `intermediateRounds` array maps the timeline's intermediate labels to
their pinned rounds. Keep these bundles alongside the reports you archive.

### Compare scope evidence for one pair

Replace `--timeline` with `--scope-evidence` to see how the supplied
catalog declarations, dated token observations, and grant events line up
for that exact pair. The report includes the same dated events, plus
untimed declarations with their source locations and snapshot digests.
For each case-sensitive scope name, the `scopes` array gives zero-based
references into `declarations` and `events`. Token references show the
signature-validated subset separately. Grant references distinguish scopes
listed before or after the event from scopes explicitly added or removed.

An empty reference list means the supplied rounds provide no evidence for
that scope in that role. Read the underlying rows to distinguish an
explicitly empty scope set from an unknown set. The comparison describes
historical evidence and cannot establish current tenant access or consent.

For several pairs, use repeated `--pair APP_ID RESOURCE_ID` arguments in
place of `--app-id` and `--resource-id`. Both `--timeline` and
`--scope-evidence` accept up to 50 pairs. The tool verifies each round once
and returns the same per-pair reports inside a `results` array in request
order. Repeated pairs stay in the array. Intermediate rounds supplied with
`--via-round` apply to every pair.

### Find scope evidence gaps across the catalog

Run the report with both pinned rounds and `--scope-gaps` in place of the
exact pair options. It counts each exact verified client, resource, and
scope once, grouped by the evidence categories that supplied the name.
The baseline and current sections distinguish apps without pair evidence
from pairs with evidence but without named scopes. Each section also
indicates whether the operator supplied directory grant captures.

The queue sorts pairs by how many scopes appear in only one evidence
category, then by how many of those scopes changed to their current
single-category state since the baseline. It shows the top 50 pairs by
default. Use `--scope-gap-limit 0` for the full queue or
`--scope-gap-source tokenObservation` to rank pairs by token-observed
scopes with no other supplied evidence category. Filters and limits leave
the baseline and current coverage totals intact. Use the returned app and
resource IDs with `--scope-evidence` to inspect the dated records and
their sources. The support transitions describe changes between the two
supplied inventories, including observations that left the window.
They do not establish grants, revocations, or independent corroboration.

To follow up on a saved queue, use its recorded SHA-256 and the same two
pinned review rounds. For example, to inspect the first ten pairs:

```bash
python3 -B scripts/Report-TokenForgeCatalogRefresh.py \
    --baseline "$baseline" --baseline-sha256 "$baseline_sha256" \
    --review-bundle "$current" --review-bundle-sha256 "$current_sha256" \
    --scope-evidence --pair-queue "$queue" "$queue_sha256" --queue-limit 10
```

The report includes the queue digest and page information. Use
`queue.nextOffset` as the next `--queue-offset` while it has a value.
Paging covers only rows present in the saved file. Compare
`materializedPairs` with `matchingPairs` to see whether the original
report applied a limit.

### Review the age of token scope evidence

Use `--token-freshness` with the two pinned rounds to compare UTC token
observation dates for each exact verified app, resource, and scope.
Both rounds use the current plan's `asOf` date and stale threshold.
`--token-freshness-days 60` overrides the threshold for the report. An
observation exactly 60 days old counts as stale with that setting.

The queue shows future-dated evidence first, then stale evidence from
oldest to newest, then scopes whose observations left the supplied
window. Each row links to the source digest and separates the latest
observation, latest signature-validated observation, and latest future
observation. Future dates cannot make evidence look recent. The report
defaults to 50 items. Use `--token-freshness-limit 0` to see the entire
queue. A missing observation does not establish a revocation, and the
signature flag records what the supplied evidence says.

Add `--token-freshness-token-only` to queue stale scopes and scopes with
future-dated observations whose only support in the supplied current
evidence is token observations. The filter uses the scope-gap categories
for each exact app/resource pair and case-sensitive scope. A pinned
catalog declaration or a named scope in the before or after values of a
retained directory grant event excludes that tuple. Tuples without a
current token observation are omitted. These categories describe the
supplied evidence and establish neither consent nor access.
The filter applies before the review limit. Round totals and status
changes still cover all observations in the pinned rounds.

Save the freshness report and its SHA-256 to use it with `--pair-queue`.
The drill-down opens each app/resource pair once, in order of its first
appearance in the freshness queue. It reports the original scope-row
counts alongside the distinct pairs. When the saved report contains only
some of the matching scope rows, the total count of distinct pairs is
unknown. Use `--token-freshness-limit 0` when saving a complete queue.
Filtered reports and their drill-down queue metadata include
`"reviewFilter": "tokenOnly"`.

### Verify token observation provenance

Use `--token-provenance` with the two pinned rounds to reproduce their
token rows from the original public scope exports in local Git. The
report verifies the complete weekly and supplemental inventory, the
catalog's verified partition, each observation and source path, and
counts of excluded observations. Grant-only pairs have no token rows to
reproduce. The result includes both audit digests and each export's path
and SHA-256. The signature-validation count reflects flags in the
published exports.

Use `--grant-provenance` to verify both the token cohort and the minimized
grant rows against the captures retained in the pinned bundles. The
receipt shows exact capture hashes and counts for matched and excluded
observations, grant-only pairs, and events with scoped additions or
removals. Schema v1 attaches grant events only to pairs with token
observations. Schema v2 can also attach events to other verified pairs.
The command reports an empty capture list for a round without retained
grant inputs.

### Reproduce a sealed audit

Use the `replay` subcommand to rebuild the entire `audit.json` in memory
from a sealed bundle. It uses the pinned local catalog, the plan's
retained captures, and the bundle's baseline audit. The replay verifies
the bundle first, checks that the plan accounts for every retained input,
and issues a receipt only when the rebuilt audit has the same digest.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay \
    --catalog-repo "$catalog_repo" \
    --bundle "$round" --bundle-sha256 "$round_sha256"
```

The receipt binds the plan, baseline, and audit digests. It applies to
the supplied bundle and uses its baseline as input. Review decisions
remain in the sealed bundle.

Use `replay-chain` to verify the audit and the history of review decisions
across an entire chain. Repeat `--round PATH SHA256` in order, including
the first prepared round and each review-only bundle. The command checks
each predecessor link, rebuilds prepared audits and cases, and reapplies
saved decisions to verify the case history. The receipt records the first
round's seed audit hash and each round's audit, cases, and decision hashes.

Use `export-chain` to create a movable private directory from a sealed chain.
Supply the local catalog repository, every round and its independent pin,
and a new output directory whose parent already exists.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py export-chain \
    --catalog-repo "$catalog_repo" \
    --round "$prepared" "$prepared_sha256" \
    --round "$reviewed" "$reviewed_sha256" \
    --output "$bundle_tree"
```

You can also supply `--chain-manifest` and `--chain-manifest-sha256` in place
of the ordered `--round` arguments. The exporter runs full chain replay,
then streams and checks each exact sealed file against its pin. On Linux
it promotes the private directory atomically to a new path. A failed
verification or copy leaves the destination untouched. The destination
must be outside every source round. Source and destination directory paths
must use real directories, and directories and files in the export use
modes `0700` and `0600` under a standard umask.

By default, the export contains `chain.json` and numbered round directories,
each with its original `BUNDLE.json` and every file that receipt lists.
Replay uses a separately supplied catalog repository. The JSON
summary on stdout lists the relative manifest name, its SHA-256, ordered
round pins and catalog commits. Save the manifest SHA-256 separately as
an independent pin and keep the exported evidence private.

The manifest is canonical UTF-8 JSON with relative paths in replay order.
Here is the same format shown with whitespace for readability.

```json
{
  "format": "TokenForgeCatalogReviewChainManifest",
  "schemaVersion": 1,
  "rounds": [
    {"path": "round-0001", "sha256": "<prepared BUNDLE.json SHA-256>"},
    {"path": "round-0002", "sha256": "<reviewed BUNDLE.json SHA-256>"}
  ]
}
```

Replace the placeholders with exact lowercase SHA-256 digests. Round paths
use forward slashes and are relative to the manifest directory. Every path
component must be a real directory. Absolute paths, empty components,
`.`, `..`, and symlinks are rejected. The manifest requires a nonempty
rounds array and rejects unknown fields and duplicate JSON keys.

Record the SHA-256 of the exact manifest bytes in a separate trusted
record and supply that pin when replaying. Use the two manifest flags
together as an alternative to `--round`.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay-chain \
    --catalog-repo "$catalog_repo" \
    --chain-manifest "$bundle_tree/chain.json" \
    --chain-manifest-sha256 "$chain_sha256"
```

You can move or copy the whole tree without editing the manifest or
regenerating any sealed files. Both input forms produce identical receipt bytes
for the same chain. Invalid evidence exits with status 1, and invalid
flag combinations exit with status 2. Both emit a diagnostic on stderr
and leave stdout empty.

### Include the catalog for offline replay

Add `--include-catalog` to `export-chain` to write a private `catalog.pack`
alongside the same chain manifest and sealed rounds. Record the extra
`catalogPackSha256` from the export summary in a separate trusted record
along with `manifestSha256`.

The pack contains the exact pinned SHA-1 commits, the trees replay uses
to enumerate paths, the catalog partitions and verified evidence, and the
regular weekly and supplemental scope exports used by chain replay.
Git trees retain unrelated path names, modes and object IDs, and commit
objects retain metadata and parent IDs. The export omits unrelated blob
content and carries no refs, ancestor history beyond the pinned commits,
or working tree. It is intended for replay by exact commit ID.
The exporter limits the selection to 25,000 objects and 512 MiB of
uncompressed object data, and limits the pack file to 512 MiB.

Set `catalog_pack_sha256` and `chain_sha256` from the independent record
and `bundle_tree` to the exported directory. Keep the exported evidence private.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay-chain \
    --catalog-pack "$bundle_tree/catalog.pack" \
    --catalog-pack-sha256 "$catalog_pack_sha256" \
    --chain-manifest "$bundle_tree/chain.json" \
    --chain-manifest-sha256 "$chain_sha256"
```

You can also supply ordered `--round PATH SHA256` pairs in place of the
manifest flags. Both locator forms support `--case-progress`, `--case-history`,
`--metadata-app` (with optional `--metadata-field`), and `--review-metrics`.
Supply either the two
pack flags or `--catalog-repo`. With neither, replay uses the current
directory as the catalog repository. A pack next to the manifest is only
used when explicitly supplied with its independent pin.

Replay verifies the manifest first when supplied, then stages and verifies the
pack in private scratch space before Git reads it. Set `TMPDIR` to a writable,
disk-backed directory with room for the staged pack, the imported pack, and
the Git index. The temporary repository and staged copy are removed when
replay exits. The receipt is byte-identical to replay against the original
catalog repository.

For commands that require a repository path, such as preparing an explicit
plan, you can still verify the pack against its independent pin and import it
into an isolated bare SHA-1 repository with `git index-pack --stdin
--fsck-objects`. The pack deliberately omits objects that full repository
connectivity checks would require.

### Case progress

Add `--case-progress` to either input form for a private
`TokenForgeCatalogReviewChainCaseProgress` v1 JSON report. Replay verifies the
entire supplied chain before emitting the report and leaves input files
untouched. It uses the same ordered rounds and receipt pins and adds each
round's plan pin, plan `asOf`, and
`kind` (`prepared` or `decision`). A decision round also reports the sealed
`decidedOn`, which may be later than its source plan date. The bundle and
decision pins identify the exact inputs for inspecting individual decisions.
Both locator forms produce identical report bytes. Running without the flag
still emits the original v1 receipt bytes.

Prepared rounds report these evidence transitions against the preceding
verified round. The active queue includes `open`, `acknowledged`, and
`needsFollowup` cases.

| Counter | When it increments |
| --- | --- |
| `new` | A case ID enters the active queue for the first time in the supplied chain. |
| `unchanged` | A case stays active with the same evidence binding. |
| `changed` | A case stays active but its evidence binding changes. |
| `reentered` | A previously cleared or out-of-cohort case becomes active again. |
| `reopened` | A case reenters, or changed evidence resets an acknowledged or follow-up case to open. This overlaps the corresponding counters above. |
| `resolved` | A previously active case becomes `cleared` by the reproduced review queue. The app is in the cohort and the evidence for that field no longer meets the queue criteria. |
| `leftCohort` | A historical case enters `outsideCurrentCohort` from another state. |
| `returnedClear` | An out-of-cohort case returns to the cohort with no current queue item. |

The first prepared round establishes the starting queue from the pinned seed
and retained inputs. Case records carried as `cleared` or
`outsideCurrentCohort` do not add fresh observations. A missing app is
accounted for by the explicit outside-cohort state. Resolution describes the
reproduced queue at that round's plan date. Review activity comes only from
verified decisions. Decision rounds report sparse `reviewerStateTransitions`
grouped by prior state and destination, and `reaffirmed` counts saved
decisions that kept the same state.

The final `unresolved` section gives the total active queue size and up to
25 cases ranked by earliest `observedSince`, then most `preparedRounds`,
then ascending case ID. `observedSince` is the plan date at the start of the
current run of consecutive prepared rounds with the same case ID and
evidence binding in the active queue. A binding change, clearance, or cohort
exit ends that run. Same-date prepared rounds each count as an observation.
Decision rounds can change the displayed state and leave the evidence run
intact. `observedDays` is the calendar difference between `observedSince`
and the latest prepared plan date. These dates and counts describe retained
chain observations and leave gaps between prepared rounds unobserved.
Keep the ranked case IDs and evidence hashes in the private evidence archive.

### Exact case history

Use `--case-history CASE_ID` with `replay-chain`. Each ID uses the same
`AppId/Field` spelling as `cases --case-id`, with a lowercase, nonzero AppId
and an exact metadata field name. Supply ordered `--round PATH SHA256` pairs
or a pinned chain manifest, with a local catalog repository or pinned catalog
pack. All four combinations produce identical bytes.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay-chain \
  --catalog-repo "$catalog_repo" \
  --chain-manifest "$manifest" --chain-manifest-sha256 "$manifest_sha256" \
  --case-history "$case_id"
```

One occurrence returns the same private `TokenForgeCatalogReviewChainCaseHistory`
v1 JSON object as before. It contains the
requested ID, the seed audit pin, and one entry per verified round in replay
order. Each entry gives the catalog commit, bundle, audit, cases, plan and
decision pins, the plan's `asOf`, and the round kind. `present` indicates a
reproduced case record. On a miss, `state` and `evidenceSha256` are null. A
well-formed unknown ID succeeds with a miss in every round. Verification
still covers the full chain, and any failure leaves stdout empty.

Repeat the flag for 2 to 25 lookups in one verified replay. The response is
a JSON array of the same v1 objects in request order, including duplicate
selectors and well-formed misses.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay-chain \
  --catalog-pack "$catalog_pack" --catalog-pack-sha256 "$catalog_pack_sha256" \
  --chain-manifest "$manifest" --chain-manifest-sha256 "$manifest_sha256" \
  --case-history "$first_case_id" --case-history "$second_case_id" \
  --case-history "$first_case_id"
```

Prepared entries show evidence binding changes relative to the preceding
round when both bindings exist. `reopened` marks an active case returning
from `cleared` or `outsideCurrentCohort`, or changed evidence resetting a
reviewed state to `open`. Cleared and outside-cohort records retain their
last binding. Decision entries show the round's `decidedOn` separately from
`asOf`. `targeted` marks a decision for the requested case, and
`reaffirmed` marks a targeted decision that kept its previous state.
A present case with `targeted: false` was carried through that decision round.

Keep the case ID and its evidence bindings private. This standalone mode
is mutually exclusive with the other replay report modes and accepts no
metadata field filter.

### Aggregate review metrics

Run this report during the monthly offline review using a local catalog
repository or pinned catalog pack and the complete pinned chain. The manifest
and ordered `--round PATH SHA256` forms produce identical JSON. Use `--review-metrics`
on its own as a report mode. It is incompatible with `--case-progress`,
`--metadata-app`, and `--metadata-field`.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay-chain \
  --catalog-repo "$catalog_repo" \
  --chain-manifest "$manifest" --chain-manifest-sha256 "$manifest_sha256" \
  --review-metrics
```

`TokenForgeCatalogReviewChainMetrics` v1 emits a report only after the
entire chain verifies. Each prepared round includes its exact pins, plan
`asOf` and `staleAfterDays`, and the audited app denominator. Each field's
`statusCounts` partitions that denominator into observed (one distinct
value), unknown, and conflicting. The first comparison uses the seed audit.
Later comparisons use the preceding prepared audit, including when review
decisions intervene. For monthly comparisons, count prepared rounds with
the same `asOf` as one sample, even when evidence changes between them.

Use `comparisonCohort` to see shared apps and entries and exits. Only
shared apps contribute to field transitions. Newly documented and lost
evidence mark moves out of and into unknown, respectively. Changed values
mean the distinct value set changed while evidence was present on both
sides. Conflict entry and resolution can overlap with those transitions.
Resolution leaves one supported value. `conflictEvidenceLost` records
conflicts that became unknown.

Each age distribution counts every audited app once per field. The latest
explicitly typed observation and publication dates are evaluated
independently against `asOf`. Future dates form their own bucket and ages
at or above `staleAfterDays` are stale. Fields without dated observations
are counted as publication-only, dated without a classified date kind,
undated evidence, or no evidence. Publication age has its own
`noPublicationDate` bucket. A newer publication leaves the observation
age unchanged.

Decision rounds report reviewer action totals, state transitions and
reaffirmations. The sealed `decidedOn` may be later than the evidence
`asOf`. Decision rows carry the audit pin and omit evidence age and field
transitions. Keep the aggregate report in the private evidence archive.
Its counts describe the pinned offline evidence. Track wall-clock reviewer
effort externally.

### Private chain report bundle

Use `report-chain` to write the standard replay receipt, case progress,
and aggregate review metrics in one fully verified chain pass.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py report-chain \
  --catalog-repo "$catalog_repo" \
  --chain-manifest "$manifest" --chain-manifest-sha256 "$manifest_sha256" \
  --output "$report_directory"
```

You can supply ordered `--round PATH SHA256` arguments or the pinned chain
manifest. Use a local catalog repository (the current directory by default)
or supply `--catalog-pack PATH` with its independent
`--catalog-pack-sha256 SHA256` pin. The output directory must be new, with
an existing parent outside the source rounds.

`replay.json`, `case-progress.json`, and `review-metrics.json` match the
bytes of their standalone `replay-chain` reports. Add `--metadata-app APP_ID`
to include `metadata-history.json` for one exact app. The optional
`--metadata-field FIELD` limits that history to a single field. Keep the
whole directory private.

The compact `manifest.json` records each report filename and SHA-256 plus
the ordered source bundle pins and their catalog commits. It contains only
these bindings and schema identifiers. The command prints a JSON summary
with the manifest filename and SHA-256 after publishing the complete
directory. The same chain and report options produce the same bytes after
relocation. Verification or write failures leave the destination absent,
and an existing destination is preserved.

### Verify a standalone report bundle

Obtain the expected manifest SHA-256 through a trusted channel independent
of the report directory. Verify the original or relocated directory with
the catalog review script.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py verify-chain-report \
  --report-directory "$report_directory" --manifest-sha256 "$manifest_sha256"
```

This read-only command requires no Git, catalog, source rounds, or
authentication. It checks the exact manifest bytes and its v1 structure,
requires exactly the manifest-listed regular files, and hashes each file in
chunks bounded by its size at open. It verifies the manifest pin before
loading the bytes for parsing, then checks the pin again against those
bytes. It rejects sparse holes when the filesystem can report them.
Use a stable directory with no symlinks in its path or entries.
On success, stdout contains only the manifest filename and pin,
the report filenames and pins, and the ordered round pins and count.
Verification failures leave stdout empty.

The trusted manifest establishes the expected report bytes. Upstream
source replay remains the role of `replay-chain`. Verification gives no
assurance about access rights, and it treats report contents as opaque bytes.

### Exact verified app metadata history

Add `--metadata-app APP_ID` to either replay-chain locator form. Use a
canonical lowercase, nonzero AppId. The report includes all six metadata
fields by default. Add `--metadata-field FIELD` to select one. This mode is
mutually exclusive with `--case-progress`.

```bash
python3 -B scripts/Run-TokenForgeCatalogReview.py replay-chain \
  --catalog-repo "$catalog_repo" \
  --chain-manifest "$manifest" --chain-manifest-sha256 "$manifest_sha256" \
  --metadata-app "$app_id" --metadata-field SignInAudience
```

`TokenForgeCatalogReviewChainMetadataHistory` v1 keeps the ordered receipt
pins and adds each round's `kind`, plan pin, and `asOf`. The entire chain
must verify before the command emits JSON. Both locator forms produce the
same bytes.

Each row reports `cohort` as `verified` or `absent`. The metadata basis
matches metadata coverage. `reviewAudit` uses the reproduced audit's current
claims for a client. `publishedCatalog` uses the pinned published metadata
for a verified app outside the audit's client set. An absent app has a
null basis and empty field map. A valid AppId missing throughout the chain
still returns a row for every round. Each available field reports its
status and separate latest observation and publication dates. A null date
means the selected claims carry no date of that kind.

After the first prepared round, `evidenceTransitions` names the previous
prepared bundle and reports cohort movement and any change of basis between
two verified rows. For fields present on both sides, the sparse change map
uses `newlyDocumented`, `becameUnknown`, and `valuesChanged` for changes
in canonical distinct values, and `claimSetOnly` when the claim set changes
while those values stay the same. A field can retain its status while its
values change. Cohort entry and exit appear as cohort movements.

`reviewerStates` shows the reproduced case state by field when a matching
case exists, including historical cases. Decision rows carry forward the
same `evidenceBundleSha256`, basis, fields, and evidence dates. They show
the sealed `decidedOn` separately from `asOf` and have null evidence
transitions. The report excludes claim values, source URLs and paths, and
review reasons. The dates and transitions describe the supplied pinned
evidence at those rounds.
