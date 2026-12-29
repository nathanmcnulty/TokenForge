# Review public catalog evidence quality offline

Use Python 3.11+ and Git on Linux. Supply one or more full commit IDs in a
trusted local public catalog repository. Each commit needs the three split
catalog files, including the three `Upstream` stamps in the non-verified
document. The reader uses local Git objects with transport disabled.

```sh
python3 -B scripts/Report-TokenForgeCatalogEvidenceQuality.py \
  --catalog-repo "$catalog_repo" \
  --catalog-commit "$older_pin" --catalog-commit "$newer_pin" \
  --as-of 2026-12-27T12:00:00Z --max-age-days 30
```

The command writes one JSON document to stdout. Exit 0 includes findings and
coverage gaps. Invalid inputs or unavailable objects fail before report output.
Repeated pins count once. Snapshots are keyed by their full commit and sorted
by ID. Only the supplied snapshots and their embedded history are covered.
The report neither walks intervening commits nor verifies upstream captures.

## Read the counts

Each partition's `applications` count is the denominator for each freshness
distribution and each current field count. `withSourceClaims` counts records
with a nonempty claim list. `withEvidence` counts nonempty evidence objects.
`withExplicitField` counts each application once per field, even with multiple
contributors or a disagreement. Zero coverage in an empty partition has no
percentage interpretation.

The required `--as-of` accepts a UTC instant or an inclusive UTC calendar
date. The default limit is 30 UTC calendar days, inclusive. A later instant
is `Future`, even on the same day. Missing dates are `Unknown`. Day-only
evidence retains day precision. The report labels future observations and
keeps them in history. It does not reconstruct a past catalog from a later pin.

| Measure | Date used |
| --- | --- |
| Discovery version | `Discovery///.LastSeenAt` or the previous version's own `LastSeenAt` |
| Primary evidence | Verified evidence or non-verified `Evidence.ObservedAtUtc` |
| Audience | `SignInAudienceReview.ObservedOn` when bound to the current value, or the corresponding history review date |
| Source check | The source stamp's optional `checkedAt` |

Promotion can advance the discovery date. That date alone establishes no new
source check. Compare `retainedBaselineIds` with `publishedBaselineIds` for
each source. An absent published count yields `countsMatch: null`. Matching
counts leave source membership and upstream completeness unverified.

Batch staging records the latest signed observation day for the same audience
in `SignInAudienceReview.ObservedOn`. The review carries the exact `AppId`,
`Value` and sorted `EvidenceIds`. A mismatch invalidates the report. The
quality report checks these links. Signature verification happens during
receipt intake. Older rows with receipt IDs but no such binding still have
`Unknown` freshness, even when an older review remains on the row. Replacing
a bound review preserves its value and date in `SignInAudienceReviewHistory`.

## Follow a disagreement

`history.differingFacts` groups explicit claims for Name, OwnerTenantId,
PublicClient and IsResourceCandidate, plus OwnerOutsideTargetTenant and
SignInAudience from evidence. It reads discovery `PreviousVersions` and
`SignInAudienceReviewHistory` alongside current observations. Missing values,
blank text, zero owner IDs and AppId name placeholders contribute no fact.
Explicit false is a fact. Selected attributes, stored conflict summaries,
partition changes and disposition labels do not supply additional claims.

Each event groups one AppId and field at the same recorded UTC instant
(seven fractional digits) or the same date for day-only observations.
Day-level disagreement cannot establish precise simultaneity. Undated
observations appear first and compare only within their own payload.
A differing value at a newer time is a separate event. A later agreement
preserves earlier conflicts. `conflictCount` counts conflicting events once
across repeated dated observations. For each event, compare opaque variant
numbers within that AppId and field and follow the commit and version in
`origins`. Previous version and audience history indexes are zero-based.

Use only already-public catalog data. The report emits public AppIds, source
labels, pins, file hashes, dates, counts and variant references. It omits
claim values, owner IDs, names, URLs, free text and raw evidence. The report
does not establish ownership or change eligibility or native query results.

## Trace a public addition

`publicAdditions.active` lists the MicrosoftApps baseline hash, admission
revision, capture hash and claim digest. The policy admits a pending
non-verified row. Read `currentPartition` separately after promotion. Active
pins are validated against claims across both partitions and excluded from
baseline counts. A different baseline hash increments `superseded` and
disables the pin. Only a missing index permits recovery from legacy evidence.
An empty index is authoritative. See [public ingestion](catalog-candidate-ingestion.md).

## Replay synthetic history

```sh
scratch=$(mktemp -d)
python3 -B scripts/New-TokenForgeSyntheticCatalogHistory.py --output "$scratch/catalog"
python3 -B scripts/Report-TokenForgeCatalogEvidenceQuality.py \
  --catalog-repo "$scratch/catalog" --as-of 2026-01-05 --max-age-days 1 \
  --catalog-commit "$(git -C "$scratch/catalog" rev-parse HEAD~2)" \
  --catalog-commit "$(git -C "$scratch/catalog" rev-parse HEAD~1)" \
  --catalog-commit "$(git -C "$scratch/catalog" rev-parse HEAD)"
TOKENFORGE_TEST_NATIVE=/path/to/trusted/tokenforge python3 -B tests/CatalogEvidenceQuality.test.py -v
```

The generator requires a new directory. It uses synthetic identities, fixed
dates and placeholder source hashes. It prints the legacy, promoted and
stale-baseline pins. Expect one recovered pin, the same indexed pin after
promotion and one superseded pin after reconciliation. The three conflicts
cover a historical name, a historical resource flag and a same-day tenancy
flag. The newer audience review is a change. The optional native test runs
`catalog check` and `catalog get` on the generated snapshots.

## Claims with revision URLs

A canonical raw GitHub URL for a configured repository and file can carry
a full lowercase 40-digit nonzero commit ID in place of the branch. The
report records that source and revision even in previous discovery versions.
The disagreement report uses `revisionScope` of `ClaimUrl` for these claims.
An explicit URL identifies the claimed revision. It does not prove that
anyone retrieved the file or verified the claim against its contents.

For current claims, `claimUrlIdsByRevision` counts distinct applications
per source revision when present. One application can cite several revisions.
These counts stay separate from rolling baseline and admission totals.
The quality gate tracks source coverage and binds each explicit revision
independently. An unrecognized path gets no configured-source credit.
