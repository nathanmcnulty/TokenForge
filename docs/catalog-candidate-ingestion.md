# Report gaps in the published application catalog

## Run policy-based public ingestion

Run `Invoke-TokenForgePublicCatalogIngestion.py` from a trusted local Linux
checkout with the reviewed PowerShell 7.6.7 runtime on `PATH` and the complete
approved Linux catalog projector package. Give each run a fresh directory under
a private output root. The command reads the current `discovery-data` tip,
checks all three public source file histories, downloads changed files by exact
revision, and runs the same pinned-capture comparison used for review.

```bash
python3 -B scripts/Invoke-TokenForgePublicCatalogIngestion.py \
  --repo /path/to/trusted-checkout --native /path/to/approved-package/tokenforge \
  --output /private/ingestion/run-2026-12-15T060000Z
```

Policy v1 accepts up to 25 new exact AppIds per run. Each needs one projected
EntraDocs claim from the configured public source with a plain display name
and a resource-candidate flag. The entries are published as pending in the
non-verified partition and carry the source revision and capture hash. Changes
to existing records, removals, unsupported claims and over-limit batches go
into `deferred.json`. The verified partition and ownership evidence remain
outside the admission policy. Future runs can proceed when earlier cases are
deferred. Source stamps advance through the normal catalog reconciliation path,
so this additive workflow may compare the same input again. Already admitted
IDs are excluded from new additions on reruns.

The non-verified document indexes admitted MicrosoftApps claims by AppId in
`PublicAdditions`. Each entry binds the full baseline capture hash to the
admission revision, capture hash and claim digest. Keep this index across
ownership promotions. Full source reconciliation replaces the baseline and
should clear the corresponding entries. Readers ignore entries for a different
baseline hash. For older documents without the index, readers recover the
pins from the pending rows’ `Evidence`. Batch review still requires the exact
three baseline captures. It checks their counts and membership separately
from the indexed additions. Only IDs present in the captures count as
`publicMatches`.

Monitor both the process exit code and `result.json`. A complete comparison
with more than 25 eligible apps returns `BatchLimitExceeded` and exit 0.
Review the deferred batch for reconciliation. The policy stages none of it.
Online runs checkpoint `observations.json` after each source. A download
or projection gap produces `comparison.json` and an `Incomplete` result with
`coverageGaps`, exits 2 and stops before staging. Invocation and internal
failures exit 1.

The default prepares a local candidate. Both preparation and publication
require the [publication quality policy](catalog-quality-gates.md#publication-policy).
After enabling a local runner with
authorized Git access to the catalog data branch, add `--publish` to apply
the policy and publish one exact candidate without per-entry review. Use a
fresh output directory for retries. The publisher verifies the generated diff
digest, checks the expected remote parent, and confirms the resulting ref. The
command records the candidate and review digest before attempting publication.
If the push outcome is unclear, check the public ref against `candidate.json`
before retrying. Output directories retain the captures, comparison, policy
decisions, and publication result for audit. Schedule this command locally with
the runner's existing Git identity and preserve its exit status for monitoring.

To qualify the policy offline, supply `--baseline-commit`, `--observations`,
and `--captures` using retained evidence. Offline runs are limited to local
candidate creation.

## Publish a reviewed catalog update

The [scheduled Paseo publication policy](appid-batch-review.md#automatic-publication-to-tokenforge)
automatically admits narrow, unambiguous Microsoft-owner readbacks. The
procedure below is for manually reviewed catalog updates.

Publish the public application catalog to `discovery-data` in the existing
TokenForge repository. Prepare the reviewed update as one local Git commit
directly on the fetched data-branch tip. The publication helper accepts changes
to `applications.json`, `applications.non-verified.json` and
`applications.verified-evidence.json`. Scope exports, downloads and other
artifacts have their own workflows.

For a candidate based on signed exact-AppId evidence, use the
[review and staging command sequence](appid-batch-review.md#stage-a-public-catalog-candidate).

From the source checkout, point the helper at the Git repository containing
the local candidate commit. Use full commit IDs and keep the review file in a
private local directory until the diff has been reviewed.

```bash
python3 -B scripts/Publish-TokenForgePublicCatalog.py \
  --repo "$data_checkout" --expected-parent "$parent" --candidate "$candidate" \
  > "$review_file"
sha256sum "$review_file"
```

Independent review covers the exact changed values and commit metadata in
this report, the matching content hashes, and the provenance behind any
ownership change. Publish public app and publisher metadata and appropriate
anonymous findings. Keep raw logs, account- or collection-tenant-linked
observations, unredacted evidence, credentials, and private operational inputs
local. Review the actual values in the diff, including free-text fields.
Record the SHA-256 of the approved report in the operator's review record.
The digest binds the approval to the exact report. Independent review and
the operator's GitHub authority are established outside the helper.

The authorized operator passes that independently approved digest to publish.
The helper regenerates the report, checks the digest, confirms the current
remote parent, applies the [publication quality policy](catalog-quality-gates.md#publication-policy)
and pushes the exact candidate with an expected-parent lease.
Use a checkout whose Git configuration preserves the reviewed HTTPS URL.
The helper refuses URL rewrites and HTTP redirects. It checks the public ref
after the attempt. A matching commit ID confirms the
exact reviewed tree and its blob identities at the time of observation.

```bash
python3 -B scripts/Publish-TokenForgePublicCatalog.py \
  --repo "$data_checkout" --expected-parent "$parent" --candidate "$candidate" \
  --approved-review-sha256 "$approved_sha256"
```

Keep the candidate, report and approval. On an uncertain result, invoke the
same command with the same inputs. It reads the remote ref first, returns
`AlreadyPublished` at the exact commit or `PublishedThenAdvanced` at a
descendant, and refuses an unrelated parent. If the ref still points to the reviewed parent, this invocation can
retry the same commit. Publication and retry use retained Git objects and
review, without recollecting evidence.

When a catalog update is derived from a frozen assessment, keep a local
review record that links the plan ID, the retained selection file's SHA-256
and original evidence receipt to the candidate commit and the exact review
report's SHA-256. Verify that the selection matches its frozen plan and that
the saved evidence accounts for the catalog changes before approving the
report. Keep this record and the original selection in private custody. The
commit and report bind the public file bytes.

Before retrying, compare the retained selection file and regenerated review
report to the recorded digests. Check the returned commit against the same
review record. Use the same retained inputs throughout. A catalog update with
no provenance link to a frozen assessment cannot supply this check for #116.

## Report inputs

Both commands pin a full Git commit ID and require its relevant Git objects to be present locally. They fail if a partial clone is missing an object needed for the report. When they compare identifiers, they use `applications.json` and `applications.non-verified.json` from that commit. Novelty is measured against the union of those partitions. Keep any live sign-in report in private storage. These commands emit reports to standard output and leave Git and catalog verification state intact.

Use the [local exact-AppId reviewer](appid-batch-review.md) to process a saved issue batch and incoming reviewed evidence through a durable review queue.

## Compare retained public source observations

```bash
python3 -B scripts/Diff-TokenForgePublicCatalog.py \
  --baseline-repo /path/to/discovery-data-checkout \
  --baseline-commit FULL_DATA_COMMIT \
  --observations /path/to/observations.json
```

Supply a JSON object keyed by `roadtools`, `microsoftApps` and `resources`. Each entry has a reported file `revision`, UTC `checkedAt`, optional UTC `committedAt`, and optional `sha256` of the exact source bytes. Use `{"status":"Unavailable"}` when a source lookup fails. A missing source also yields an incomplete receipt. Use trusted retained source receipts. The tool compares the revision labels supplied by the caller and does not authenticate them against upstream Git. It records verified capture hashes separately.

Matching file revisions skip capture and projection unless the source has unreconciled additions. Supply the capture and its SHA-256 for every changed revision and for MicrosoftApps while additions are active, including a rollback to the original revision or bytes. Pass `--captures` with the matching local `<source>.json` files and `--native` with the reviewed package executable used by the public health tool. The projector checks each capture against its supplied digest. A stamp-only replay reads the non-verified document and can recover older per-row pins there. It loads the verified partition only when a capture needs comparison. The command makes no network requests.

The deterministic receipt lists previously unknown IDs in `newApplications` and per-source claim digests for known IDs in `sources.*.provenanceChanges`. Multiple sources for the same new ID are combined, and all additions are pending.

With complete coverage, `fieldChanges` lists added and removed values per exact AppId, field and source, with the previous and current revision labels and capture SHA-256 digests. The report compares retained source claims with claims projected from the checked captures. It includes competing values from the other stamped sources in both snapshots, along with any values the changed source continues to claim for that field. An unchanged source uses its retained claims. List fields are compared as sets. Grants are compared per resource and scope, and a grant with an empty scope list is represented by its resource ID alone. Reordering scopes produces no field change.

A validated capture with zero source records can establish absence in that capture. If source records produce an empty projection, projected AppIds fail to match the admitted inputs, or quarantined EntraDocs records could account for a missing retained claim, the source reports `IncompleteProjection`. In those cases the comparison withholds removal evidence and the review handoff.

Exit code 2 means at least one source was unavailable, conflicting or unvalidated. The receipt reports those source statuses in `coverageGaps` and sets `fieldChanges` to JSON `null`. The existing source diagnostics and pending additions can still reflect partial observations. Complete coverage describes the supplied observations.

## Hand public changes to candidate review

Use the previous published snapshot as the baseline and supply newer retained captures with their observation stamps. Add `--review` to produce a review handoff alongside the existing delta. This example uses the post-review snapshot pinned by [B1](discovery-coverage.md).

```bash
python3 -B scripts/Diff-TokenForgePublicCatalog.py \
  --baseline-repo /path/to/local/catalog-repo \
  --baseline-commit ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62 \
  --observations /path/to/observations.json --captures /path/to/captures \
  --native /path/to/reviewed-package/tokenforge --review > replay.json
```

The handoff emits at most one item per exact AppId, with all new evidence for that case. Each evidence entry supplies the source URL, previous and current revision and capture hashes, check time, and before and after claims. The reason identifies an AppId absent from both partitions, a source claim added or removed for a known AppId, or a change to existing claims. A verified catalog entry can receive a claim-review item.

Use the item in the [attended exact-AppId review](signin-review-provisioning-plan.md#combined-review). `Open` starts a case, `Update` adds evidence to a pending case, and `Reopen` adds evidence to an unresolved case. For B1's post-review pin, a first run without prior state seeds the 13 issue #151 cases without exact ownership receipts. Their issue number is retained so new evidence goes to the existing case. B1 could identify one managed identity only at aggregate level, so all 13 remain eligible for exact review.

Archive the replay receipt for provenance. Once the handoff is accepted, retain its `review.nextState` object in a separate JSON file and pass it with `--review-state` on subsequent runs, including when the catalog pin advances. Use one accepted state at a time. An operator can record a case as `Unresolved` and attach its issue number in that file. Carry forward its evidence IDs. Previously seen source claim transitions are deduplicated even if capture revisions or check times differ. Each emitted item has disposition `Pending`. Verified promotion requires the existing exact-AppId Microsoft ownership evidence and separate review.

A validated public handoff can open a case for an AppId missing from the issue snapshot. Its source is `public` with unknown audience and publisher hints. It stays in review across jobs. Only an actual issue observation can supply a sign-in or provisioning source. Public evidence alone cannot qualify an AppId for provisioning fallback or establish ownership.

A complete replay with no new evidence reports `reviewItemCount: 0`. A missing, invalid or timed-out capture yields exit code 2 with source statuses in `review.coverageGaps`. The review item count, items and next state are all JSON `null`; retain the previous state and retry once the gaps are filled. A handled SIGINT or SIGTERM during source comparison marks the comparison interrupted. If the process is killed outright or the receipt cannot be read as complete JSON, retain the previous state and rerun. The coverage receipt describes the supplied inputs. Upstream revision authenticity and global application coverage remain unknown.

### B2 local verification

Run from the TokenForge checkout on Linux x64 with the B1 capture directory and catalog Git objects available. The verification used the published `public-health-e2e-1d6617e` Linux package (archive SHA-256 `3e396f3486b9671ba5a71b6afd53a0e7a869fcb466e428beea30df596923446f`) and PowerShell 7.6.7.

```bash
export PATH="/tmp/tokenforge-b2-validation/powershell:$PATH"
export TOKENFORGE_TEST_NATIVE=/tmp/tokenforge-b2-validation/native/tokenforge
export TOKENFORGE_B1_CAPTURES=/tmp/tokenforge-b1-public-captures
python3 -B tests/CatalogCandidateImport.test.py -v
python3 -B tests/DiscoveryCoverage.test.py -v
git diff --check
```

Observed 18 candidate-import and six discovery-coverage passes, with zero skips or failures. The B1-pinned replay returned zero items for unchanged stamps. A synthetic newer resources capture derived from the retained B1 bytes produced three items across two new-to-catalog AppIds and one changed claim. One AppId reopened the existing issue #151 case. Replaying with accepted state produced zero items. A missing capture and a projector-triggered SIGTERM each exited 2 with coverage gaps and unknown review counts. The synthetic capture establishes replay behavior. Current upstream revisions, provider coverage and ownership for unresolved candidates still require separate evidence.

## Compare two published catalog revisions

Run the summary against two full commit IDs whose Git objects are available locally.

```sh
python3 scripts/Summarize-TokenForgeCatalogRevision.py \
  --catalog-repo "$data_checkout" \
  --baseline-commit "$previous_catalog_commit" \
  --current-commit "$current_catalog_commit"
```

A verified promotion moves an exact AppId from the baseline non-verified
partition into the current verified partition. The summary also lists verified
AppIds absent from both baseline partitions. Both lists retain the published
ownership evidence, including review evidence IDs and observation dates when
present. Published claim changes list added and removed `SourceClaims` across
both partitions. The unresolved list includes current published `Pending` and
`Unresolved` dispositions and issue #151 unresolved cases at its exact
post-review pin.

By default the summary reads all regular weekly and supplemental scope exports
at each pin. Repeat `--baseline-scope-chunk` or `--current-scope-chunk` to select
a subset on either side. Each inventory reports its available paths, selected
file hashes, and status. Only two complete inventories establish which
observations are newly published. With a missing or partial inventory the
list is JSON `null`. An empty list means the complete comparison found no new
observations. Observation identity uses the client, resource, UTC instant and
scope set. The output retains the current row's original date, evidence,
signature status and source path. Publication of an observation does not
establish when the underlying scopes first became available.


## Replay local Entra sign-in data

```powershell
./scripts/Find-TokenForgeSignInCatalogGaps.ps1 `
  -FixtureDirectory /path/to/local-pages `
  -CatalogRepository /path/to/discovery-data-checkout `
  -CatalogCommit <full-data-commit> `
  -Since <utc-start> -Until <utc-exclusive-end>
```

Use local page files named `window-1-page-1.json`, `window-1-page-2.json`, and so on, with Graph's collection shape. Windows run oldest first in one-day UTC slices. Continuation URLs are checked for the expected Graph endpoint and loops, then used only as signals to read the next local page filename. Replay discards exact upper-bound events locally to keep adjacent windows disjoint. Use `-SnapshotPath` instead of `-FixtureDirectory` for one bare JSON array. Snapshot rows are evaluated against the requested interval as a single local input.

The default expects the Graph v1.0 `isInteractive` field. `-PreviewAllEventTypes` expects the beta `signInEventTypes` array. A complete replay means the supplied local records passed replay checks. The source's retained-window coverage remains unknown for both formats. Missing files, malformed events, invalid continuations, and exhausted bounds yield an incomplete report and exit code 2.

The report distinguishes client `AppId` from Graph's GUID `resourceId`. Resource comparison is exact identifier equality, and the actual JWT audience remains unknown. Only scalar strings containing nonzero GUIDs missing from both catalogs become pending candidates. Reports contain aggregate counts, first and last observation times, and event type counts. Deduplication state stays in memory. Replay saves no raw events or continuation links.

For an attended, bounded sample, use the [operator-owned Graph SDK process](operator-signin-gap-sample.md). The replay command also accepts an in-memory array through `-SnapshotRows` and reports its source-window coverage as unknown.

## Assemble multiple local sign-in gap reports

Save only the aggregate JSON from each successful or partial replay or operator sample to approved private storage. Use disjoint half-open UTC intervals and the same tenant, catalog commit, Graph version, and collection scope for all inputs. The aggregate intentionally contains no tenant or event IDs, so the assembler cannot independently establish that separate inputs came from the same tenant or deduplicate the same event if supplied with changed timestamps.

```bash
python3 -B scripts/Merge-TokenForgeSignInCatalogGaps.py \
  --catalog-repo /path/to/discovery-data-checkout \
  --catalog-commit FULL_DATA_COMMIT \
  --since 2026-01-05T00:00:00Z --until 2026-01-07T00:00:00Z \
  day-1.json day-2.json
```

Use `--graph-version beta` for a set of beta replay reports. The assembler accepts up to 128 regular aggregate files, each at most 8 MiB and at most 64 MiB combined. Each report is limited to 31 days. Page replay uses one-day slices, with a shorter final slice allowed. The assembled interval may be longer. The assembler reads both catalog partitions from local Git objects and rejects incompatible report pins, event shapes, candidate IDs, or counts.

The receipt records the requested interval and a disjoint ledger of supplied coverage. Equivalent reports count once, regardless of candidate order or equivalent UTC timestamp spelling. The receipt identifies them by SHA-256 of normalized canonical JSON after strict aggregate schema validation. Inputs with extra fields or invalid JSON values are refused. Any conflicting overlap excludes each entire affected report from candidate totals because a summarized report cannot be split without event-level data. The ledger shows both the overlap and excluded tails. Counts from nonoverlapping partial reports are retained and labeled incomplete, and missing intervals are shown explicitly. Exit code 0 and `InputCoverageComplete: true` mean complete local inputs represent all requested intervals. Exit code 2 means there are gaps, overlaps, or partial inputs. Exit code 1 refuses invalid or unavailable inputs without an aggregate.

When replaying multiple local pages for one window, a continuation on the last supplied page leaves the window incomplete if the next file is missing. Once a complete replay is available, submit only its aggregate for that window. Supplying the earlier interrupted aggregate too creates an overlap and excludes both. The replay checks the local sequence signaled by the supplied pages. It cannot establish that a terminal page came from the provider or that the files match the provider’s continuation chain.

Even with every requested interval represented, provider coverage and tenant history remain unknown. Counts summarize the included inputs. Client AppIds and Graph resource IDs remain separate, non-verified candidates. The actual JWT audience remains unknown.

## Sentinel aggregate handoff

The [offline Sentinel importer](sentinel-signin-aggregate.md) accepts a separate Azure Monitor aggregate format. Provider-specific resource fields remain separate from Graph replay fields.

```bash
TOKENFORGE_TEST_NATIVE=/path/to/reviewed/package/tokenforge python3 -B tests/CatalogCandidateImport.test.py
```

## Entra portal CSV handoff

Use the [offline Entra sign-in CSV adapter](entra-signin-csv-export.md) for a standard CSV from the Entra admin center. Its per-category reports preserve portal export semantics and record tenant coverage as unknown.

## Prepare a private sign-in gap intake batch

Use the retained JSON reports from the Entra portal CSV and Sentinel aggregate
importers. Point intake at the same full catalog commit used by every report,
with both catalog partitions present locally. The UTC interval bounds all
supplied report windows. Store reports and output in private intake. Run this command from the source checkout.

```bash
(
  umask 077
  set -o noclobber
  python3 -B scripts/Import-TokenForgeSignInGapReports.py \
    --catalog-repo "$data_checkout" --catalog-commit "$catalog_commit" \
    --since "$since" --until "$until" \
    "$private_intake/entra.report.json" "$private_intake/sentinel.report.json" \
    > "$private_intake/pending-batch.json"
)
```

Pass up to 128 retained reports, with a limit of 32 MiB per report and 64 MiB
combined, including duplicate copies. For unavailable or incomplete
Entra exports without a file, optionally pass `--entra-no-file-receipts` with the
[CSV assembly receipt format](entra-signin-csv-export.md). The input ledger
records Entra row caps and incomplete reasons. Sentinel table states distinguish
`SuppliedEmpty`, `Unavailable`, `NotProvided`, and `Supplied`. An Entra report
with a header-only CSV is `SuppliedEmpty`.

Each pending case represents one client AppId absent from both catalog
partitions. Each observation links to the SHA-256 of the exact report bytes and
keeps its original field, table (for Sentinel), and count. Look up the digest
in `Inputs` for the interval, source and count unit. Resource observations stay
in `ObservedResources`, including when the same GUID appears as a client in
another observation. Only byte-identical reports are deduplicated within a
batch. Distinct reports may cover overlapping data, so the batch preserves
individual counts and provides no combined total.

Exit code 0 means the supplied batch validated. It includes capped and
unavailable receipts when supplied. Treat the counts as evidence from the
retained inputs with unknown tenant coverage. Invalid reports and mismatched
pins exit 1 before writing JSON. Shell redirection can still create an empty
file on failure. Accept the batch only after a successful exit. The command
reads local files and writes the proposed cases to stdout for private review.

## Replay private intake through local candidate staging

Run on Linux from the TokenForge source checkout with Python, Git and
`ssh-keygen` available. Use the retained report bytes, the full catalog commit
as both the intake pin and expected parent, and a checkout containing the
required catalog Git objects. Keep the reports, outputs and review database
in private local storage. This procedure uses local inputs and a trusted
OpenSSH allowed-signers file with public keys. The operator needs no private
key or live authentication.

1. Run [private intake](#prepare-a-private-sign-in-gap-intake-batch) and
   require exit 0. Select the exact client AppId from `Cases` and keep its
   observation links to the report digests in `Inputs`. Intake counts,
   resource identifiers and public claims can inform review. Promotion
   requires active, unconflicted Microsoft ownership evidence for that
   exact AppId.
2. Use a retained [review job and signed evidence](appid-batch-review.md#admit-reviewed-evidence)
   for the same catalog commit. The job must include the pinned issue snapshot,
   matching source captures, and the reviewed JSON and detached signature
   descriptors. Confirm the issue row and signed owner record each name the
   exact AppId. Keep the allowed-signers file under separate trusted custody.
   Submit the saved job with `--job` and record the returned `run` as a positive
   integer. A previously accepted job returns `unchanged` with its original
   run number. Use the same trusted state for replay.
3. Read `--report RUN`. Check its `catalogCommit`, the exact case in `cases`,
   and its `activeEvidenceIds` against the retained signed owner record and
   source receipt. Verify the active finding is `MicrosoftOwner`. Keep that
   run number for staging even if a newer review arrives. The reviewer checks
   the signed attestation. The issuer is responsible for the underlying
   exact-ID owner binding and its corroboration.

Set `data_checkout`, `catalog_commit`, `state`, `allowed_signers`, `job` and
`app_id` to the local inputs. Set `out` to an existing private directory with
fresh output filenames. Stop on a failed command and keep its diagnostic.

```bash
(
  set -eu
  umask 077
  set -o noclobber
  python3 -B scripts/Review-TokenForgeAppIdBatch.py \
    --repo "$data_checkout" --state "$state" --allowed-signers "$allowed_signers" \
    --job "$job" > "$out/accepted.json"
  run=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["run"])' < "$out/accepted.json")
  python3 -B scripts/Review-TokenForgeAppIdBatch.py \
    --state "$state" --report "$run" > "$out/numbered-review.json"
)
```

After checking the numbered report, set `run` to the recorded run number and
stage just the reviewed AppId. The publication helper invocation below
only renders the local review because it supplies no approval digest.

```bash
(
  set -eu
  umask 077
  set -o noclobber
  python3 -B scripts/Stage-TokenForgePublicCatalogUpdate.py \
    --repo "$data_checkout" --state "$state" --run "$run" \
    --expected-parent "$catalog_commit" --app-id "$app_id" \
    --output-review "$out/staging.json"
  candidate=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["candidate"])' < "$out/staging.json")
  python3 -B scripts/Publish-TokenForgePublicCatalog.py \
    --repo "$data_checkout" --expected-parent "$catalog_commit" \
    --candidate "$candidate" > "$out/candidate-review.json"
  digest=$(sha256sum < "$out/candidate-review.json")
  expected=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["reviewSha256"])' < "$out/staging.json")
  test "${digest%% *}" = "$expected"
  printf '%s\n' "$expected"
)
```

Record the run, expected parent, AppId, candidate ID and matching review
SHA-256 with the retained inputs. Inspect the exact changes in the review.
Rerun with fresh output paths and the same report bytes, interval, catalog
pin, job, run and AppId. Compare the intake bytes, numbered report bytes,
candidate ID and review digest. The candidate is an unreferenced local Git
object. Staging leaves Git refs, HEAD, index and working tree as they were.
Review admission writes local SQLite state.

Record the exit status and stderr when there is no stage. Intake can refuse an
invalid report or mismatched pin. Review admission can refuse invalid
signatures, pinned inputs or snapshot ordering. Staging rejects an unavailable
run, wrong expected parent, an AppId missing from that run, or an ineligible
case. Ineligibility can reflect unresolved or inconclusive evidence, a
non-Microsoft owner, managed identity, conflicting findings or conflicting
declared audiences. An already-matching eligible case can yield
`No semantic catalog changes`. With `--all-eligible`, a successful summary
lists per-AppId `skipped` reasons, while a run with no changes reports them on
stderr. Keep the candidate review digest when a review was generated and
verified. For a no-stage outcome, record that the candidate review digest
is unavailable. A failed command can leave an empty redirected file, so
check the exit status before using or hashing any output.

## Generate the private analyst backlog

Run the offline public replay with `--backlog-evidence` and save its JSON
receipt in private intake. Use the same full Git commit for the replay's
`--baseline-commit` and intake's `--catalog-commit`. Add
`--public-delta "$private_intake/public-delta.json"` to the intake command
above and direct stdout to a new private backlog file. Intake requires a
complete replay and accepts a receipt up to 256 MiB. Past review decisions do
not suppress claim transitions in this receipt.

The backlog orders cases by the first applicable reason below and breaks
ties by AppId. It keeps every applicable reason.

1. Conflicting explicit `IsResourceCandidate` values.
2. Distinct `OwnerTenantId` hints.
3. Other public claim changes, including additions, removals and provenance changes.
4. Sign-in observations of a client AppId absent from the pinned catalog.

For each changed AppId, the conflict checks use both fields across all
source claims before and after replay. Persistent conflicts count when only
the name changes. The backlog includes the supporting values and capture
provenance. Intake checks source headers against the pinned Upstream stamps,
checks the unique AppId and source pairs against the receipt inventory, and
verifies prior claims from both pinned catalog partitions. It checks current
claim digests against the replay inventory, including projected digests for
new applications. It then reconstructs field changes and conflicts using
unchanged contributors and claim removals, and rejects receipts with differing
evidence before emitting a backlog.

For an unreconciled addition, intake checks the previous revision and capture
hash against the AppId’s admission pin, including pins recovered from older
pending rows. A rollback to the baseline revision or bytes still requires a
full comparison while additions are active.

Regenerate older backlog receipts with the updated replay command so new
applications carry projected claim digests. These checks establish consistency
with the pinned catalog and within the receipt. Intake does not independently
verify the capture bytes, revision labels, or completeness of the declared
current claims.
Sign-in counts and receipt digests are retained for review and have no effect
on priority. Comparable resource IDs can provide context for an existing case.
Service principal object IDs stay in the separate resource evidence.
Keep the backlog and retained reports in private intake.
