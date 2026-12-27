# Monitor lab worker health

## Schedule a read-only check

The manager can install this example in the worker owner's Linux crontab after
verifying paths and the job cadence. Use Python 3.10+, a trusted checkout and
Git installation, a private worker root with the layout below and an existing,
dedicated, owner-only directory (0700) for the monitor. Keep it outside both
the worker and checkout. Use stable paths without links or mount aliases.
Choose a fresh output name. Subsequent checks replace only a single-link
regular file owned by the caller with the monitor format marker.

```cron
PATH=/usr/bin:/bin
7,22,37,52 * * * * /usr/bin/python3 -I -B -S /opt/TokenForge/scripts/Invoke-TokenForgeLabHealthMonitor.py --root /private/lab --repo /opt/TokenForge --config /private/lab/config.json --output /private/monitor/health.json --timeout-seconds 90 --max-age-seconds 7200 --max-bytes 1073741824 --min-free-bytes 2147483648 --min-system-free-bytes 5368709120 >/dev/null 2>&1
```

The optional `--min-system-free-bytes` checks the Linux root filesystem
independently of the worker directory. The example reports
`LowSystemFreeSpace` below 5 GiB. The monitor includes `systemAvailableBytes`
on a successful measurement and reports `SystemDiskUnavailable` if the
measurement fails. Both issues trigger attention. Omitting the option
keeps the original output shape.

**Connect a separate watchdog before discarding cron output.** The example
polls every 15 minutes, allows two hours since the last job, alerts above
1 GiB allocated or below 2 GiB free, and limits each child to 90 seconds.
Set age above the normal job interval plus its longest expected runtime.
The wrapper passes only PATH and a fixed locale to children, removing
inherited Git overrides. The publisher reads the private config and checks
the **remote** public Git tip. Use a checkout configured for anonymous reads.
This check requires connectivity in service. It runs only publisher
`--preflight` and the offline reporter. It never starts a job, signs in,
changes worker state, fetches objects or publishes.

The monitor locks its own directory against overlapping checks. It atomically
replaces the status with `Attention` / `MonitorIncomplete` before starting,
then replaces that with the completed observation. Each version is a private
0600 JSON file. No raw preflight file or child stderr is retained. A valid
preflight requires both valid JSON and the matching exit (`Clear` 0,
`Blocked` 2). Only that invocation's validated bytes go to the reporter via
`--preflight-stdin`. On failure the reporter still checks local health.
The monitor emits compact `TokenForgeLabHealthMonitorV1` JSON with UTC
`checkedAt`, `status`, `issues` and available job, disk, journal and preflight
summaries. A missing observation is unknown.

* Exit 0 requires a clear preflight and a healthy local report. Exit 2 means
  attention, including a timeout, malformed response, exit mismatch, failed
  job or failed reporter. Exit 1 means setup or status update failed.
  On any execution error disregard any previous success on disk.
* Have the independent watchdog check every five minutes. Alert the on-call
  operator on a missing, malformed, future or over-35-minute-old status,
  unexpected format, nonzero exit when available, or any attention result.
  Allow up to four minutes for an in-progress `MonitorIncomplete` to settle.
  Deduplicate repeated issues and clear only after a fresh healthy check.
  Send only issue codes and timestamps. Keep paths and full reports private.
* For preflight or reporter errors, check the installed scripts, permissions,
  clock and remote availability. For blocked registration, invalid reviews or
  pending journals, preserve the evidence and use the applicable recovery
  procedure. Acknowledge no runs from a monitor alert alone. For disk alerts,
  verify backups and escalate capacity before considering manual retention.
* To roll back, remove only the monitor cron line, mark the watchdog under
  maintenance, preserve the last status for investigation and resume manual
  checks. Restore the prior trusted scripts and validate a fresh observation
  before re-enabling alerts. See [retention and restore drills](evidence-retention.md#retention-and-restore-drills).

## Check a worker snapshot offline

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

For [legacy empty reviews](legacy-empty-review.md), `preflight.acknowledgedRuns`
counts distinct validated run and UTC review timestamp pairs. Identifiers
and timestamps of those reviews stay private. An invalid review can block as
`InvalidLegacyEmptyReview` even without a run identifier. Preflight's
`registrationPending` is separate from the local marker observation. A true
value contradicts `Clear`. Older reports default to zero acknowledgements
and an unknown (null) registration flag.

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

Run the synthetic offline tests with `python3 -I -B -S tests/LabWorkerHealth.test.py`
and `python3 -I -B -S tests/LabHealthMonitor.test.py`. The latter routes Git
ref queries to a disposable local repository.
