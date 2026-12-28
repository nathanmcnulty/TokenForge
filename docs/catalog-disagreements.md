# Review public catalog disagreements offline

Use Python 3.11+ and Git on Linux with a trusted local public catalog. The
report reads exact local Git objects with transport disabled. It prints one
JSON document on success, including when review is needed. Invalid catalog
inputs fail before report output. No checkout, native tool or credentials
are needed.

## Replay the three public snapshots

Run from a full clone with the `discovery-data` history. The reference
digest below lets you replay the comparison without the original host.

```sh
set -eu
umask 077
catalog_repo=${catalog_repo:-.}
out=$(mktemp -d)
set -- --catalog-repo "$catalog_repo" --as-of 2026-12-27T09:00:00Z --max-age-days 30 \
  --catalog-commit ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62 \
  --catalog-commit d897aaee88f294969514a137b374a8b9f281eae4 \
  --catalog-commit afa726d53db76b551ceb9a2ad87e7e4b0b19c9d4
python3 -B scripts/Report-TokenForgeCatalogEvidenceQuality.py "$@" > "$out/quality.json"
echo "0cc9a971c44926907785b12a4127b5ab8cfc99970be1bdba7a127cb727e1788a  $out/quality.json" | sha256sum -c -
python3 -B scripts/Report-TokenForgeCatalogDisagreements.py "$@" > "$out/report.json"
python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["summary"], indent=2))' "$out/report.json"
echo "$out"
```

The archive's quality SHA-256 is
`0cc9a971c44926907785b12a4127b5ab8cfc99970be1bdba7a127cb727e1788a`.
The report itself takes only the local repository, one or more full pins,
an as-of UTC date or instant and an optional inclusive calendar age limit
(default 30 days). The archive is solely a comparison reference.
Run synthetic checks with `python3 -B tests/CatalogDisagreements.test.py -v`.

## Review order for this replay

There are 1,323 disagreement events across 1,130 applications, with 1,120
resource flags and 203 names. All have recorded UTC instants and are stale
at this cutoff. Five appear only in previous discovery versions.

| Priority | Events | First review |
| ---| ---:| --- |
| P1 | 191 | Check distinct current labels against naming history and attribution. |
| P2 | 87 | Trace 77 single-source resource signals and compare 4 case or whitespace and 6 separator differences. |
| P3 | 1,045 | Check both resource projections for 1,040 current events. Trace the original evidence for 3 historical resource flags and 2 historical distinct labels. |

These priorities are a review heuristic. No row grants a waiver, chooses a
winner, establishes ownership or changes the catalog. For other inputs,
unexplained flags, low confidence and variants split across payloads take
P1 even in history. Other fields start at P1. Remaining history-only
events take P3. Rows sort by priority, public AppId, field and event index.

### December 27 review of all 191 P1 names

Each event concerns a different AppId. For each ID, the three published
snapshots reproduce the same split between the MicrosoftApps label and
one alternative label. The alternative appears in resources alone for
135 IDs, ROADtools alone for 12, and both for 44. In all 44 cases the two
other sources agree exactly. The three preserved MicrosoftApps captures
also agree with one another on all 191 names.

These are persistent differences between sources. None is explained by a
change across the retained MicrosoftApps revisions or by the spelling
rules below. Agreement cannot establish independence or select a canonical
name. Keep both labels with their attribution until dated first-party
evidence distinguishes an alias, a rename or a misattribution. No record
or quality exception changes as a result of this review.

To reproduce the comparison from a full clone, run
`python3 -IB tests/CatalogAudienceRecovery.test.py`. It checks the
capture pins, the source claims at each commit and the signed correction
against the published Git object. See [local validation](local-validation.md)
for the wider regression suite.

### Resource roles

[Discovery.ps1](../src/TokenForge/Public/Discovery.ps1#L30-L67) projects
different flags by role. The report checks **every contributing claim**
against the configured source location, source name, evidence type and
stored flag. It recognizes the following patterns.

| Source | Source name | Evidence | Projection |
| --- | --- | --- | --- |
| roadtools | ROADtoolsScopes | PublishedMetadata | Client default |
| microsoftApps | Source URL | PublishedGraph, PublishedLearn, PublishedGitHub or PublishedEntraDocs | Application default |
| roadtools or resources | Source URL | PublishedResource | Resource signal |

All 1,120 events fit `RoleDefaultAndResource`. Defaults come from application
roles alone in 688, client roles alone in 294 and both in 138. In 432 events
ROADtools contributes both client and resource evidence. Resource signals
come from both channels in 1,043 events, resources alone in 57 and ROADtools
alone in 20. P3 for current flags requires both channels in **each** payload.
Repeated commits add no votes. Independence of the sources is unknown.

A client or application default supplies no explicit denial of resource
status. A flag contrary to the role or an unrecognized claim produces
`UnexplainedFlag`. Check the original evidence for an explicit negative
before drawing conclusions. Even a complete pattern match only shows
consistency with the projection rules. The producer and upstream intent
for an individual historical claim may be unknown.

### Names and confidence

The 203 name disagreements include 193 `DistinctLabels`. The script compares
all variants after Unicode case folding and whitespace collapse (4 matches),
then removal of spaces, periods, underscores and hyphens (6 additional
nonempty matches). The remaining labels differ under both tests. These
categories describe spelling. They cannot establish an alias, rename or
identity mismatch. No claim text or value digest is generated for comparison.

`classificationConfidence` concerns the observed pattern only. High (1,318)
requires recognized roles, revision context, instant precision and all
variants present together in every payload. Missing revision context,
day precision or partial co-occurrence lowers confidence to Medium (5).
No shared payload, unknown roles, unexplained flags, undated or future
events give Low. Staleness is flagged separately because it limits current
applicability even when a stored pattern is clear.

## Trace a row and compare across time

The script uses [the quality producer](catalog-evidence-quality.md) for
snapshot validation, explicit facts, freshness, event grouping and opaque
variants. Repeated pins count once. Each conflict in `history.differingFacts`
appears once in `disagreements`. The eight nonconflicting events in those
timelines appear in `otherEvents`. Variants and zero-based `eventIndex` are
local to one AppId and field. Only differing facts enter these timelines.

Follow each origin's `version` to the full catalog commit and payload.
Use `partition` and the zero-based claim index within that version's
`Attributes.SourceClaims`. Unknown evidence labels become `Other`.
Join the commit to `snapshots` for file hashes, source revisions, checks
and active addition pins. `SnapshotBaseline` describes the published
source stamp, which cannot date or authenticate an individual claim.
`Addition` uses the validated per-app pin. Previous versions, unrecognized
sources and evidence without a source pin use `Unavailable`. They never
inherit a later revision.

Discovery uses the payload's LastSeenAt. Ownership uses ObservedAtUtc and
audience uses a bound review date. An equal recorded instant (seven fractional
digits) or calendar date cannot establish simultaneous upstream truth.
Undated observations compete only within one payload. Neither commit order
nor source check time establishes a change.

`longitudinalChanges` links adjacent ordered observations by `fromEvent`
and `toEvent` within each AppId and field. Undated events and day-only
events overlapping an instant in that timeline retain `orderExcluded` and
stay outside the comparison. There are **12 changes** in this replay.

* Nine change the set of variants. Seven expand it, one contracts it and
  one partially replaces it. Four concern resource flags and five concern
  names. Disjoint sets would count as `Replaced`.
* Three resource events change only the source, evidence type or role
  associated with a variant (`AttributionOnly`). Identical sets and
  attribution would appear in `unchangedComparisons`.

These are differences in retained evidence. A source appearing or dropping
out can change the set. A later agreement leaves earlier disagreements
intact. The report covers supplied commits and embedded histories only.
