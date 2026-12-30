# Next release notes and operator guide

**Unreleased · Linux x64 offline release candidate.** These notes cover #397 through #457
in first-parent order. Windows x64 and macOS arm64 checks apply to earlier revisions. Use the
[release verification guide](native-releases.md) for published assets. Check
any signature or provenance against the exact asset and source. A local
checksum alone cannot authenticate a build.

## What changes for operators

| Merges | What to watch for |
| --- | --- |
| #397–#401 | Sign-in gap replay checks timestamps, continuations and coverage receipts more strictly. Interrupted lab lookups can retain a verified ordered prefix. Public-only AppIds and additive capture provenance survive review. Discovery protects unresolved requests and checks public exports. Keep the original inputs, selection, draft and checkpoints together. |
| #402–#405 | CLI routing, evidence writes, MCP request IDs and binding result checks are stricter. Reviewed audiences and unknown grant values survive lookup. Use the [interface matrix](a1-catalog-search.md#catalog-capabilities-by-interface) for catalog checks, paging and scope batches. |
| #406–#407 | Discovery resume and collector status stream SQLite history validation. The lab publisher caches validated complete runs, retains contradictions and records reconciliation decisions. Preflight bypasses the cache. |
| #408–#411 | Help lists catalog checks and flow validation handles a missing executable. Vault writes detect competing updates and viewer exports publish complete files. Admin readiness reconciles independent evidence timelines, so newer empty coverage can invalidate reuse. Refresh checks per-row costs, deadlines and filesystem paths. |
| #412–#414 | Builds check source bytes and separate source tests from package fixtures. Public health distinguishes complete counts from the latest exchange and supports explicit catalog replay. Profile publication failures, expiry and cancellation are handled more consistently. Check persisted state before retrying. |
| #415–#420 | Unix backup tests set permissions explicitly. Pipeline validation separates the reviewed health runtime from the current CLI. Scope schema checks run offline and preserve unknown grant differences as null. Private Pester selection and pinned historical build inputs improve reproducibility. MCP bounds cached IDs across filters. |
| #423, #425, #421, #422, #428 | Offline worker health and public evidence reports expose pending work and provenance gaps. Filtered MCP pages reuse matching IDs. Bindings check returned identity and align errors. PowerShell decodes catalog JSON once. |
| #424, #426, #427 | Rehearse pinned installs and rollback, validate private audit rows incrementally and exercise the [offline walkthrough](getting-started.md) and generated matrix. |
| #429–#432 | Empty legacy lookup reviews bind to exact receipts. Disagreement triage separates history from current conflicts. Strict quality checks compare two pins. Malformed UTF-8 anywhere in a private audit now fails validation, even in unused values. |
| #433–#434 | Worker monitoring adds a watchdog procedure. Evidence backups support restore drills. New split catalog publication attempts enforce a regression check. |
| #435 | Offline validation expands catalog coverage and adds synthetic regression checks. Linux qualification reports preset exit codes and retains available test counts on failure. |
| #436 | The operator guide brings installation, rollback and recovery instructions together. |
| #437–#438 | A full clone can reproduce the signed audience dates and check the public source captures. The correction changes three dates only. |
| #439 | The lab monitor can check root filesystem free space independently of worker storage. |
| #440 | The offline regression preset replays the published date correction and all 191 priority naming disagreements from a full clone. |
| #441 | The walkthrough covers multiple labels for one application. MCP descriptions explain filters and evidence summaries. |
| #442 | The native builder restores locked dependencies before selecting a runtime for publication. |
| #443 | Windows SQLite directories receive private permissions at creation. Weekly recipe hashes preserve UTC results near date limits. |
| #444 | The operator guide records the original platform checks and their limits. |
| #445 | Packaging rebuilds the credential library so a prior Release build cannot leave a local debug path in the shipped DLL. |
| #446–#448 | Package receipts and reproducible discovery examples distinguish historical names from current public evidence. |
| #449–#452 | PowerShell projects published JSON through the compiled converter. Private audits reject malformed surrogate escapes. Keep the complete Python review kit together when moving it to another machine. Historical guides and receipts moved under `docs/archive/`. |
| #453–#454 | Catalog reports attribute source revisions. Package selection and local validation now use shared lists. Malformed offline test settings fail before collection. |
| #455 | For a failed catalog check, inspect `.reason` in Python or `$_.Exception.Data['Reason']` in PowerShell. [Missing and invalid input recovery](a1-catalog-search.md) retains the general `OperationFailed` code. |
| #456 | The Linux rehearsal indexes pristine source exports before the package staging tests run. |
| #457 | Browse with `catalog search --table` and one-based `--page`. JSON remains the default. See the [two-page example](getting-started.md#find-the-right-id-and-inspect-its-evidence). |

## Linux x64 candidate after #457

Use the [installed qualification receipt](linux-installed-catalog-qualification.md)
for the four artifacts built from `8e888bf` and the rollback baseline at
`c3945bf`. Both report 0.48.0. The older checks below apply only to
their listed files.

## Local package checks on 2026-12-29

Use the source commit and archive checksum together. These unsigned builds
share version 0.48.0 with the December 28 builds. The December 29 source
was `1a70b0bf195a26f50ab180e45feca7e51dab4d4c`, which includes #445.

| Archive | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0-linux-x64.tar.gz` | `aa2bd4b0a7871c16a61079f3400ec00c55a5412c36e9ae2166cb7c1aab9c4608` |
| `TokenForge-0.48.0-win-x64.zip` | `abfd36e042ed625c57fefa165b3aa3b5f28a59dcf7daf1db8ebefc743d8174d4` |
| `TokenForge-0.48.0-osx-arm64.tar.gz` | `96de151d88abb11d4b72d2e11a009518821ba75c8081981072fae8dffa6d518c` |

The release validator accepted all three archive and manifest pairs together.
Each archive contained a native executable and 184 supporting files. All
184 matched byte for byte across platforms, including the credential DLL.
Each host passed the extracted package's seven credential bootstrap tests,
profile creation and lookup, module import, synthetic catalog CLI and stdio
MCP checks. The unchanged core tests used the December 28 results.

Linux x64 passed 15 focused tests and 33 operator checks. All 12 steps of
the offline installation rehearsal passed using `8104a4f` as the baseline.
OfflineCatalog passed 51 tests and ReleaseReadiness passed 102 with no skips.
Rollback restored the baseline executable digest. The build used a Linux-only
projection of the locked dependencies and reused the unchanged Python wheel.

On macOS arm64 the external restore stalled. The locked restore succeeded
from the local cache. External vulnerability metadata was unavailable.

**Windows checkout tip.** The packaging script compares file bytes with Git
blobs. Automatic line-ending conversion can cause a mismatch even when
`git status` is clean. From a clone containing the pinned commit, create
a fresh worktree with the following command. The settings apply only to
this checkout command.

```powershell
git -c core.autocrlf=false -c core.eol=lf worktree add --detach ../tf-445 1a70b0bf195a26f50ab180e45feca7e51dab4d4c
```

## Local platform qualification on 2026-12-28

The three unsigned 0.48.0 archives below came from commit
`8104a4f5c43ca72c92cd3ec75629858764d90069`. Merge `a5b3cca` has the same
Git tree, `0a728a5dc4f23bf33a0a7eba725f0207df34b34e`. Each host ran native
checks on its own architecture. These hashes identify the tested archives
only. The release workflow targets Linux x64.

| Archive | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0-linux-x64.tar.gz` | `774372a8cff15b8e5d76eb63e5e872314db7f46056457ea7b97fb33d2c8a5322` |
| `TokenForge-0.48.0-win-x64.zip` | `3d7e68b6a11d9299279e46653dff3cb26461935cdb5a6b7fbc1c1914db31d1c7` |
| `TokenForge-0.48.0-osx-arm64.tar.gz` | `202de3b38a4d031311be6e2384841e298bec8cf938d7ef6a929b04a5bb41d8fc` |

- **Linux x64** passed 1,348 core checks, 15 focused tests and 33 operator checks.
  The 12-step rehearsal used the previous `f87198c` packages as the baseline.
  OfflineCatalog passed 51 tests and ReleaseReadiness passed 102 with no skips.
  Rollback restored the original executable digest.
- **Windows x64** passed 1,180 core checks. The first Pester run at `4a7c569`
  had 326 passes, 24 failures and 23 skips. Targeted retries at `fbae110` and
  `8104a4f` resolved all 24 failures. The final build passed the two remaining
  cases, including protected SQLite permissions on a Dev Drive. The full
  selection was not rerun on the final build.
- **macOS arm64** passed 1,198 core checks. A parallel publish failed with
  CS0006. A serial build succeeded. The 21-file Pester run had 362 passes,
  one failure and 12 skips. The failing test expected the bundled PowerShell
  module beside the executable. The run used the bare publish directory.
  All seven bootstrap tests passed against the extracted package.

For package tests, point `TOKENFORGE_TEST_NATIVE` at the **extracted**
executable and keep `src/TokenForge/TokenForge.psd1` under the same package root.
Each platform passed synthetic CLI and stdio MCP checks. The runs did not
cover live accounts, signing, notarization, hosted CI, Linux arm64,
Windows arm64 or Intel macOS.

### Try the candidate

Use a matching native package and its bundled practice manifest. The
[offline walkthrough](getting-started.md) now shows two labels for one
fictional AppId. An exact lookup returns both sources. Compact searches
show only the labels that matched. Clients can inspect MCP tool descriptions
to tell which lookups include evidence summaries. The result schemas and
default partition selection are unchanged.

### Performance and compatibility

[Stdio MCP](a2-catalog-mcp.md) trades memory for faster repeat pages. A session
keeps up to 64 filters and 1,048,576 IDs total (16 MiB for IDs alone).
Eviction or oversized searches can mean recomputation. The
[private audit reader](a1-catalog-search.md) still hashes and validates the
whole input, up to 64 MiB. Row offsets cost up to 512 KiB per array through
65,536 rows. Larger arrays require another scan. MCP retains validated pairs.
Streaming can reduce document allocations while startup time or peak memory
can still increase. Compare cold load, warm pages, result digests and peak
RSS on comparable hosts with the [synthetic benchmark](catalog-regression.md).
A functional pass sets no speed or memory guarantee.

## Qualify two local packages offline

Use a reviewed **source checkout** for the scripts. The module ZIP includes
these notes, while the native package has its own README and selected guides.
Ordinary CLI use is self-contained. Keep the full extraction, including the
module, credential DLL and scripts. Adapters need PowerShell 7.6+.

For the [installed rehearsal](linux-release-qualification.md), use Linux x64,
Bash, GNU coreutils, Git with both commits local, Python 3.12+ with venv and
ensurepip, PowerShell 7.6+, trusted Pester **6.2.0**, and the exact .NET SDKs
in both revisions (`10.0.401` for the example). Use a trusted absolute PATH,
readable `/proc`, executable temporary storage and util-linux `unshare` with
user, PID, mount and network namespaces enabled. The host must permit
`unshare --mount-proc` to mount procfs for the child PID namespace so the
catalog benchmark can read peak memory (`VmHWM`) from `/proc/<pid>/status`
using the child's PID. Review both revisions before running their code.
Network isolation still permits local file access.

**Pin both sets even when both say 0.48.0.** For example, the
[historical installed receipts](linux-installed-catalog-qualification.md)
identify these distinct copies of `TokenForge-0.48.0.zip`.

| Source | Module ZIP SHA-256 |
| --- | --- |
| `ce096c9` | `63b8d8f6e3f22626081667dd5f84ea29f59f04d10655c5949dbb8aa63a87519f` |
| `0c43859` | `13d9842eea0d97a860f4f986c68c7d615f6eec28a58353574de687ac1c05d2dd` |

For a historical replay, copy the checkout's `docs/examples/linux-release-pins.json`
to `../inputs/pins.json` and stage those exact sets in `../inputs/baseline`
and `../inputs/candidate`. The driver runs `OfflineCatalog` and
`ReleaseReadiness` from the historical candidate at `0c43859`. Its
`OfflineCatalog` predates the expanded checks in #435, so this replay
does not establish coverage of those checks.
For a new comparison, replace the pins and packages together. Each role needs
a full lowercase source commit, literal NuGet version and independently
reviewed filenames and SHA-256 values for the Linux tarball, module ZIP,
wheel and NuGet package. Require distinct revisions and at least one changed
digest. Never apply the example hashes to a newer build.

Run from the checkout root with Pester in its default user location.
Choose a fresh report name. The driver installs into temporary directories
and builds only the local-feed consumer. It cannot download missing inputs.

```bash
(
  set -eu
  umask 077
  inputs="$(cd ../inputs && pwd -P)"
  sha256sum scripts/Invoke-TokenForgeLinuxQualification.py tests/LinuxReleaseInstall.py
  python3 -IB scripts/Invoke-TokenForgeLinuxQualification.py \
    --pins "$inputs/pins.json" \
    --baseline "$inputs/baseline" --candidate "$inputs/candidate" \
    --pester-manifest "$HOME/.local/share/powershell/Modules/Pester/6.2.0/Pester.psd1" \
    --report "$inputs/linux-x64-readiness.json"
)
```

1. Require exit 0, `schemaVersion` 1, scope `linux-x64-offline`, outcome `passed`
   and every check `passed`. Compare `toolSha256` with both reviewed script
   hashes and check `baselinePins`, `candidatePins`, Git trees and all eight
   digests against the independent record. Keep the report and pins together.
2. Check both installs for caller-labelled, trusted and tamper-refusal modes
   across CLI, stdio MCP, module ZIP, installed wheel and local NuGet consumer.
   A caller-supplied revision alone proves no snapshot integrity.
3. Compare `manifestSha256` across `activate`, `upgrade` and `rollback` and
   `nativeSha256` before and after rollback. Packaging changes can leave
   the executable identical. Check `originals` for tool or package changes.
4. The driver runs `OfflineCatalog` and `ReleaseReadiness` in fresh processes
   from the candidate export. Require positive pass counts, zero skips,
   failures and failed containers. Compare each preset's `exitCode` with its
   counts. A skipped test blocks qualification even with exit 0. Missing
   counts are unknown. Inspect the first failure, rollback and
   original-file checks separately. A missing report, `notRun` or a failed
   check blocks acceptance even if rollback worked.

This rehearses a temporary side-by-side switch on synthetic data. It cannot
establish build provenance, in-place migration, deployed recovery, live
authentication, other platforms, hosted CI, signing or publication.

### Focused offline validation

- `Regression` runs synthetic worker health, monitoring, backup and restore,
  qualification and disagreement fixtures. It also verifies public evidence
  recovery in a full clone with `discovery-data` history and OpenSSH `ssh-keygen`.
  Run this separately from installed rehearsal, which uses exported source.
- `OfflineCatalog` checks the CLI, bindings, schemas, PowerShell JSON, walkthrough,
  interface matrix, MCP cache recovery, audit validation and synthetic benchmark
  results. It runs `CatalogEvidence` with the selected native executable.
- `ReleaseReadiness` checks release guards, recovery planning, workflow policy
  and SQLite snapshots.

For a focused run outside the driver, use a matching full clone with discovery-data history,
Python 3.11+ and the complete verified native extraction in
`../inputs/extracted`. Verify its executable SHA-256 against the independent
payload receipt. The example checks the bundled fictional snapshot first.
The installed rehearsal already runs both PowerShell presets for its candidate.

```bash
(
  set -eu
  package="$(cd ../inputs/extracted && pwd -P)"
  TF="$package/tokenforge"
  "$TF" --version
  "$TF" catalog check --snapshot "$package/examples/catalog" \
    --revision 0123456789abcdef0123456789abcdef01234567 \
    --trusted-manifest "$package/examples/catalog-trusted.json"
  python3 -IB scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Regression
  for preset in OfflineCatalog ReleaseReadiness; do
    pwsh -NoProfile -NonInteractive -File scripts/Invoke-TokenForgeLocalValidation.ps1 \
      -Preset "$preset" -NativeExecutable "$TF"
  done
)
```

Expect `ManifestValidated` and `Succeeded` true and three verified applications.
Check the process exits and summary counts. Each Python invocation under
`OfflineCatalog` counts as one check. Use the file and line in `failedTests`
to locate a failure. To isolate the evidence check, set `TF` to the same
absolute executable path in your shell and run
`python3 -IB scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset CatalogEvidence --native "$TF"`.
See [local validation](local-validation.md) for separate pipeline
checks using `-NativeExecutable` and `-HealthNativeExecutable`.

## Upgrade and roll back

1. **Freeze and back up.** Stop writers. Record the active package, hashes
   and saved status. Follow the [state runbook](goal6-operator-runbook.md)
   for SQLite-aware snapshots to new private destinations. Copying a main
   file can lose committed WAL data. Preserve frozen inputs, journals,
   pending intents, budgets and receipts at the same cut. Each store is a
   separate snapshot. Keep [encrypted maintenance backups](private-maintenance.md),
   profiles and keys under separate custody.
2. **Stage and verify.** Check the archive before extracting into a fresh
   directory keyed by revision or digest. Verify membership and payloads.
   Keep the old installation intact. In fresh processes check `--version`,
   import the module by resolved path and run the packaged
   `Test-TokenForgeOfflinePackage.ps1` with `-NativeExecutable` and a new
   private `-Workspace`. Check the [fictional catalog](getting-started.md)
   with its trusted manifest before switching callers to the complete set.
3. **Observe or revert.** Restart long-lived clients and compare status and
   saved exports. Stop on unexpected drift, failed validation or uncertain
   writes. Preserve the failed state. Reselect the entire prior package and
   restore its compatible pre-upgrade cut into a new private directory.
   Validate restored stores and repeat the probes before resuming. Never
   downgrade a newer store in place or reset uncertainty or spent budgets.
   If the recovery cut is incomplete, keep writers stopped.
4. **Reconcile interruptions.** For [discovery](discovery.md), distinguish
   `-ResumePaused` with a renewed same-account session from `-RecoverUnknown`,
   which requires a reviewed decision and finite budget. Preserve unresolved
   intents and stop for inspection if recovery fails.
   For [public health](public-metadata-health.md#private-state-and-recovery),
   retry the identical pending exchange first. Restore private history before
   using `-ReplayCatalog`. Public replay cannot reconstruct private origins.

## Monitor and respond

- **Offline inspection.** On a stable authorized copy, use the
  [worker health reporter](lab-worker-health.md) with saved preflight if
  available. Missing preflight is unknown. Exit 0 covers only the checks
  performed. Investigate exit 2 and correct invalid arguments on exit 1.
  Check job age, failed or partial
  work, blocked promotions, pending registration, journal and disk even after
  `NoWork`. Repeat inconsistent observations on a stable copy.
- **Connected service only.** The monitor's preflight reads the remote Git
  tip. Keep it outside offline qualification. The documented example polls
  every 15 minutes, flags jobs older than two hours and alerts above 1 GiB
  allocated, below 2 GiB free on worker storage or below 5 GiB free on root.
  Have an independent watchdog
  check every five minutes. Alert on missing, malformed, future or over
  35-minute-old status, any attention result, exit 1 (monitor failure)
  or 2 (attention). Allow
  four minutes for `MonitorIncomplete`. Send codes and times only. Clear
  after a fresh healthy check. To revert monitoring, pause its schedule,
  preserve status and resume manual checks.
- **Blocked work.** Pause dispatch and preserve registration markers,
  evidence and journals. Follow [publication reconciliation](appid-batch-review.md#resolve-an-uncertain-publication)
  before retrying. Confirm an exact or descendant readback. Abandon only
  after proving absence and no pending push. A [legacy empty review](legacy-empty-review.md)
  requires the exact readback, issue and draft hashes for a failed zero-row
  lookup. It acknowledges that run for preflight only and grants no promotion.
- **Storage alerts.** Follow [evidence retention](evidence-retention.md).
  Back up each changed sealed inventory against an independent snapshot pin.
  Require exit 0, `destination_verified: true` and matching totals. Verify
  storage independence separately. Check coverage nightly and restore all
  rows monthly and after tooling or storage changes. Reverify independently
  and replay a report. Quarantine incomplete copies and suspend retirement
  on mismatch.

## Interpret catalog quality before publication

Use the [evidence report](catalog-evidence-quality.md) for freshness and
coverage and [disagreements](catalog-disagreements.md) for review order.
Neither selects a winner. The [quality policy](catalog-quality-gates.md)
makes two different decisions.

- **Strict standalone check.** Require exit 0, a valid report for the exact
  pins and policy, `passed: true` and empty `findings`. Exit 1 means findings
  remain. Exit 2 or missing output gives no decision. Review without exceptions
  first. Only eligible inherited issues can receive explicit digest-bound,
  justified, expiring reviews.
- **New publication attempts.** `RegressionOnlyV1` compares the reviewed pair
  at the candidate committer's UTC day with a 30-day limit. It requires a
  valid matching report and zero blockers. It supplies no exceptions.
  Inherited findings stay open even with `noNewBlockers: true`. Existing
  approval, parent, lease and reconciliation checks still apply. Assess
  present freshness separately.

At the documented 2026-12-27 09:00 UTC replay, `d897aae` to `afa726d` adds
three missing discovery claims and three missing audience dates, with
1,348 inherited findings including 1,318 current contradictions. Comparing
`afa726d` to itself leaves all 1,354
unresolved with zero blockers. Both strict checks return 1. Receipt IDs
alone cannot date the audience. There are no automatic waivers.

The [signed correction](https://github.com/nathanmcnulty/TokenForge/tree/009339cac60f32350f36d30a7176f31a7072df8f/evidence/catalog/afa726d)
at `1bd8e76` eliminates the three missing dates. Compared with `d897aae`,
three missing discovery claims remain alongside the 1,348 inherited findings.
