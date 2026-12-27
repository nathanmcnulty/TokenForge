# Check public catalog quality before publication

Run on Linux with Python 3.11+ and Git. Supply the exact expected parent and
proposed commit in a trusted local repository that already contains both
objects. Choose one review instant and age limit before examining the results.

```sh
python3 -B scripts/Test-TokenForgeCatalogQuality.py \
  --catalog-repo "$catalog_repo" \
  --baseline "$expected_parent" --candidate "$candidate" \
  --as-of 2026-12-27T09:00:00Z --max-age-days 30
```

Both pins must be full lowercase 40-digit hexadecimal commit IDs. The checker
reads the three public split files from each commit with Git transport, lazy
fetching and object replacement disabled. It ignores worktree edits. It can
also compare nonadjacent pins or replay a pin against itself. Keep the existing
publication review for parentage, scope, eligibility and authorization. This
command does not publish, check remotes or verify upstream captures.

## Publication policy

The split catalog publisher applies **RegressionOnlyV1** to new publication
attempts. It regenerates the independent review, checks the approved digest
and observes the remote tip first. An exact or descendant readback can
confirm an earlier publication even when the candidate would fail today.
An unexpected parent still stops publication. At the expected parent the
publisher checks the exact reviewed pair before dispatch under the existing
lease. Generating a manual draft or reading an old review remains possible.
The review bytes, digest and reconciliation procedure are unchanged.

Both snapshots use the inclusive UTC calendar day of the candidate's Git
committer timestamp and a 30-day limit. This date is bound by the approved
commit object. Verify the timestamp during review. This measures regression
at candidate time, so use the standalone command with a later date to
assess present freshness.

The publication decision requires a valid v1 report, matching pins, policy
and reviewed candidate file hashes, consistent findings and counters, and
zero blockers. It supplies no exception file. The decision reports counts
by code under `blocking` and `unresolvedInherited`. Every inherited finding
remains open. Manual publication prints the decision on stderr. Automatic
ingestion and lab preparation include it under `quality` in their receipts.
Use the standalone command with the same pins and day for individual issues.

The unattended paths also check local preparation without a push. Invalid
inputs (including an empty ledger, missing upstream stamps or missing
discovery kind) and new blockers stop the entire candidate with exit 1.
Ingestion stops before emitting a prepared candidate or review. Lab
publication stops before signing, creating a journal entry or recording
intent. No-change and no-work results require no candidate comparison.

A pending discovery with usable claims can retain them through promotion.
`promote(previous=None)` starts with an empty claim list and causes
`MissingProvenance`. Staging now records a [bound audience observation](catalog-evidence-quality.md)
from the active receipts. An owner date or receipt IDs alone still cannot
date the audience. See the [offline recovery example](https://github.com/nathanmcnulty/TokenForge/tree/main/evidence/catalog/afa726d)
for the three historical records.

## Strict standalone contract

| Exit | Stdout | Meaning |
| --- | --- | --- |
| 0 | One JSON object, `passed: true` | All checks passed with any listed reviews applied |
| 1 | One JSON object, `passed: false` | Findings remain |
| 2 | Empty | Invalid input, invalid review or unavailable local data. See stderr |

For strict acceptance, fail closed on any nonzero exit, missing report or unexpected contract. Require
`format` equal to `TokenForgeCatalogQuality`, integer `schemaVersion` 1,
`passed` true, empty `findings` and the intended `baseline`, `candidate`,
`asOf`, `maxAgeDays` and `exceptionsSha256` (null without a file). Compare
`snapshots[1].sha256` to the published-file digests in the independent review.
Retain the report and any reviewed file by digest with the decision.

For regression reporting, read the separate JSON boolean `noNewBlockers`.
It is true exactly when `blocking` is empty. A valid exit 1 report can have
`noNewBlockers: true` and `passed: false` together. In that case all remaining
findings are inherited and unreviewed. An integration can show those findings
without creating exceptions. The standalone check still fails. Never infer a
clean comparison from an absent boolean, an invalid report or exit 2.

`snapshots` gives baseline then candidate, with file digests, application
counts, current coverage, freshness, issue counts before review and upstream
counts. Missing counter keys mean zero. `blocking` counts new or changed
issues and hard policy failures such as future observations and count
mismatches. `needsReview` counts findings with `inherited: true`.
Both are grouped by finding code. `findings` identifies each affected
public AppId or source and field. `reviewed` identifies applied exceptions
and their expiry. No raw claims, URLs, evidence IDs or review prose are
printed.

## Policy v1

The checker uses the [evidence report](catalog-evidence-quality.md) for
observation times, explicit facts and event grouping. Both pins are measured
from scratch at the supplied UTC instant or inclusive UTC calendar date.
The age limit defaults to 30 UTC calendar days, inclusive and nonnegative.

- **Freshness** covers each discovery, present evidence object, explicit
  audience and upstream check. The dates are respectively `LastSeenAt`,
  `ObservedAtUtc`, bound review `ObservedOn` and `checkedAt`. Audience
  receipt IDs cannot date the current value even if an older review remains.
  `Future`, `Older` (even in one age bucket), `NewStale` and `MissingDate`
  block. Unchanged or improving stale dates do not regress. The same clock
  ages both snapshots. A future baseline date gives no freshness credit.
- **Coverage** follows each AppId across partitions. `Removed` and
  `CoverageLost` catch deletion, demotion, loss of claims, evidence,
  SourceUrl or receipt lists, and loss of any explicit Name, OwnerTenantId,
  PublicClient, IsResourceCandidate, OwnerOutsideTargetTenant or SignInAudience.
  The first four are also compared per configured upstream. False counts.
  Each current bound `SignInAudienceReview` hash has its own coverage key.
  Losing even one produces `CoverageLost` for that key, such as
  `SignInAudienceReview.SourceSha256`, even if another attribution remains.
  Prior reviews in history and reviews displaced by audience receipt IDs
  provide no current hash coverage.
  Blank names, AppId placeholders and zero owner IDs do not. No aggregate
  increase offsets another row's loss. New rows need usable claims and
  evidence, with no quota for individual optional fields.
- **Contradictions** use the actual values in the six fields. A current value
  competing with another in the same observation event is a `Contradiction`.
  Day-only observations group by date, instants by normalized UTC timestamp,
  and undated facts only within one payload. `SameTimeChange` catches a new
  value for an existing dated event across pins, including rewritten history.
  A newer observation can resolve a prior disagreement. Historical conflict
  alone and stored metadata summaries do not establish a current conflict.
- **Provenance** requires discovery claims with a source name, HTTPS location,
  evidence label and at least one explicit fact across the claims. Primary
  evidence needs an evidence source. Explicit HTTPS ports on claim locations
  and evidence `SourceUrl` must be numeric and in 1–65535. Malformed ports
  cause exit 2. Audience attribution requires audience receipts, a valid
  `SourceUrl` or a bound review with all four hashes (`SourceSha256`,
  `ClaimSha256`, `CaseEvidenceSha256` and `AcceptanceSha256`). A date alone
  measures freshness. Missing attribution or a missing upstream ID count
  yields `MissingProvenance`. An unchanged date-only review without another
  source is an inherited gap. Compare each configured source's retained
  membership against its published count excluding active additions.
  `CountMismatch`, changed bytes at the same revision (`CaptureChanged`) and
  changed or lost active MicrosoftApps pins under the same capture
  (`AdmissionChanged`) block. Legacy admission recovery and superseded indexes
  follow the evidence report. Matching counts cannot prove completeness.

## Review an inherited issue

Run without exceptions first. For `Contradiction`, `MissingDate` and
`MissingProvenance`, the checker compares the facts relevant to that issue
on the same subject and field. A conflict must retain its observation time
and every competing value with its attribution and effective source pins.
Swapping values between sources blocks even if the set of names stays the
same. Advancing only the primary evidence date leaves an unchanged discovery
Name conflict in `needsReview`.

Approval additionally requires the entire subject to match across both pins.
An unrelated edit to the subject leaves an inherited issue visible without
an `issueSha256`, so no exception can waive it for that pair. Only findings
with an `issueSha256` can receive an explicit exception. Inspect the
underlying public facts at both pins. For each individually accepted issue
copy its digest, record the reason and set an inclusive UTC expiry date.
Use the normalized `asOf` from the output. This template has placeholders.

```json
{
  "format": "TokenForgeCatalogQualityExceptions",
  "schemaVersion": 1,
  "baseline": "<baseline commit>",
  "candidate": "<candidate commit>",
  "asOf": "2026-12-27T09:00:00.0000000Z",
  "maxAgeDays": 30,
  "exceptions": [
    {
      "issueSha256": "<exact issue digest from findings>",
      "expiresOn": "2026-12-31",
      "justification": "Both original names remain attributed while the source owners reconcile them."
    }
  ]
}
```

Repeat the same invocation with `--exceptions "$review_file"`. Reviews are
trusted local inputs. Keep them under independent review control. The checker
does not authenticate reviewers. Each issue binds the exact pin pair, policy,
subject, code, field and underlying facts. Application binding covers partition,
full catalog record and evidence including history, plus effective upstream
revision and capture hashes. Source binding covers the normalized source
stamp. Changed facts invalidate a review even when variant counts, stored
hashes and AppId are identical. Re-review after changing either pin or policy.
Duplicate keys, unknown fields, duplicate or unused approvals, blank reasons
and expiry before the supplied as-of day invalidate the entire file.

## Offline replay

Run `python3 -B tests/CatalogQualityGates.test.py -v` for synthetic Git
fixtures including successful review and rejection paths. For the public
example above use the following local pins.

```sh
expected_parent=d897aaee88f294969514a137b374a8b9f281eae4
candidate=afa726d53db76b551ceb9a2ad87e7e4b0b19c9d4
```

At the example instant without exceptions, expect exit 1. Applications grow
from 5,501 to 5,504. Each added AppId lacks discovery claims and a bound
audience date despite having receipt IDs. The six new findings block.
Another 1,348 unchanged findings need review, comprising 1,318 current
contradictions, 27 absent claim lists and three undated audiences. Expect
`noNewBlockers: false`. Repeat with both pins set to the candidate to see
zero blockers, 1,354 inherited findings and `noNewBlockers: true`. Both
comparisons return `passed: false` and exit 1. No exceptions are bundled
or implied by this replay.
