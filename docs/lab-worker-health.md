# Check lab worker health offline

Run the standalone reporter on Linux with Python 3.10 or newer. Use a trusted
local worker tree or a copy with the same layout. This example allows two hours
between completed jobs, up to 1 GiB of retained data and at least 2 GiB free.

```sh
python3 -I -B -S scripts/Get-TokenForgeLabWorkerHealth.py \
  --root /private/lab --max-age-seconds 7200 \
  --max-bytes 1073741824 --min-free-bytes 2147483648 \
  --preflight-json /private/reports/saved-preflight.json
```

Omit `--preflight-json` unless you have a saved JSON report from the
[catalog publisher's preflight](appid-batch-review.md#automatic-publication-to-tokenforge).
Supply only that report. The health command never runs preflight, the worker,
Git or any network operation. It takes no locks and makes no changes. A scan
can overlap a write. Repeat an unexpected observation on a stable snapshot.

The command prints one JSON object. Exit **0** means `Healthy` for the checks
performed. Exit **2** means `Attention`. Inspect `issues` and the corresponding
sections. Unreadable, malformed or missing required data raises an issue and
can leave a section null. Invalid command arguments exit **1** with a generic
diagnostic. Keep reports private even though they omit paths, receipt IDs,
commit hashes, free text, operator notes and raw errors.

## Interpreting the report

| Section | Source and interpretation |
| --- | --- |
| `lastJob` | `logs/last-status.json` supplies `status`, `exitCode`, `finishedAt` and `lookedUp`. Only `Failed` and `Error` jobs may omit `lookedUp`. Partial or failed jobs, nonzero exits and blocked registration raise issues. |
| `catalogPublication` | The same file's nested publication summary. Blocked candidates raise an issue even when other promotions succeeded. Unknown reason names are grouped under `Other`. |
| `preflight` | A separately captured observation. `NotProvided` leaves preflight unknown. `Blocked` raises an issue even if no promotions were withheld. Valid bound partial runs are informational. |
| `registrationPending` | Presence of `state/registration-pending.json`. The marker contents are never read. |
| `journal` | Counts for local `publication/review-*` transactions. Each review contributes to one state. A saved clear preflight cannot clear pending local work. |
| `disk` | Allocated bytes in `logs/`, `state/` and `publication/`, their sum and the smallest available space across their filesystems. |

If job validation fails, `lastJob` is null and `InvalidLastStatus` replaces
all job observations. Publication and preflight checks remain independent.

For example, a successful `NoWork` job can report zero lookups and zero
blocked candidates. A legacy partial receipt with zero completed rows can
still yield `preflight.status = Blocked` and `preflight.runReasons.UnboundPartial = 1`.
The overall result is `Attention`. Preflight has no capture timestamp in its
schema. Check its provenance and freshness separately.

The default maximum job age is 7,200 seconds. Any future completion raises
`FutureRun`. For replay, set `--now 2026-12-27T09:17:14Z`. Times must be UTC
with `Z` or `+00:00`. Disk limits are optional. Equality passes each threshold.
The disk scan counts allocated blocks per regular file and directory entry,
so hard links can count more than once. It skips symlinks and `.auth-*`
trees. It reads metadata only outside the specified JSON inputs. JSON inputs
must be single-link regular UTF-8 files up to 8 MiB each, with no duplicate
keys, floating-point values or symlink path components.

## Investigating pending reviews

`journal.pending` includes explicit `ReconciliationRequired` results and
`AttemptWithoutResult` (including legacy authorizations with unknown dispatch).
`ResolutionPending` means an audit exists but the result still matches the
prior unresolved record. A completed resolution requires the replacement
result to match the bound audit. `PreparedWithoutResult` flags an incomplete
preparation with no recorded attempt. Missing, corrupt or mismatched records
count as `UnverifiableJournal`. A completed dry run (`Ready`), `Confirmed`,
`ResolvedConfirmed` and `ResolvedAbandoned` are terminal for this scan.

Only authorization, attempt, result and resolution JSON are read in each review.
The reporter checks local bindings without verifying Git history, revalidating
evidence or confirming remote acceptance. Preserve the journal and follow the
[publication recovery instructions](appid-batch-review.md#resolve-an-uncertain-publication)
for investigation.

Run the synthetic CLI tests with `python3 -I -B -S tests/LabWorkerHealth.test.py`.
