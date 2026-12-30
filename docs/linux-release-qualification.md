# Offline Linux x64 release qualification

Use this rehearsal before considering a release. It runs against existing
packages, with a separate temporary installation for each revision. The only
persistent output is a new JSON report. It does not update a deployment.

## Inputs

- Use a Linux x64 Git checkout containing both full commits locally. Review
  the commits, test code, packages and manifest before running them. The runner
  executes code from both commits. Network isolation does not sandbox local
  filesystem access.
- Put Python 3.12+ with venv and ensurepip, PowerShell 7.6+, Git, util-linux
  `unshare` with user, PID, mount and network namespaces enabled, and the SDKs
  pinned by the commits' `global.json` files on PATH. The example needs SDK 10.0.401.
  The host must allow `unshare --mount-proc` to mount procfs for the child
  PID namespace. The catalog benchmark reads peak memory (`VmHWM`) from
  `/proc/<pid>/status` using the child's PID.
  Use a trusted Pester 6.2.0 installation under
  `~/.local/share/powershell/Modules/Pester/6.2.0/` or pass
  `--pester-manifest /path/to/Modules/Pester/6.2.0/Pester.psd1`. Use a
  trusted absolute PATH and an executable scratch filesystem for TMPDIR.
- Place each set's four regular files in its own directory. The
  [example pins](examples/linux-release-pins.json) use the
  [installed catalog receipts](linux-installed-catalog-qualification.md)
  for baseline `ce096c9` and candidate `0c43859`. For other builds, supply
  a separate JSON file with the same keys, full lowercase Git revisions,
  literal NuGet versions, basenames and independently trusted SHA-256 values.
  The two revisions and at least one artifact digest must differ. Each
  revision must support the installed harness contract. The candidate also
  needs the two local validation presets.

## Run from the checkout

```bash
python3 -I -B scripts/Invoke-TokenForgeLinuxQualification.py \
  --pins docs/examples/linux-release-pins.json \
  --baseline /packages/ce096c9 \
  --candidate /packages/0c43859 \
  --report ./linux-x64-readiness.json
```

Choose a fresh output name for each run. The parent directory must exist.
An unavailable namespace, missing input or failed check stops qualification.
The runner creates no remote resources and has no download or build fallback.
Only the temporary NuGet consumer is built, with a local-only feed. The
wheel is installed into a fresh venv with indexes and dependencies disabled.

## What the report establishes

Require exit status 0, a complete schema version 1 report, scope
`linux-x64-offline`, outcome `passed` and every check marked `passed`.
A missing, partial or failed report gives no clearance. A successful rollback
after an error still leaves the run failed. Check `checks` for the first
failure and any subsequent rollback failure. Unreached checks say `notRun`.
For each attempted preset, compare the process `exitCode` with the test
counts. Even a zero exit fails qualification if any test was skipped.
The driver retains nonnegative integer counts from the preset report,
including those from failed or incomplete runs. A missing count is unknown.
Child output, exception messages and absolute input paths are excluded.

| Preset reason | What to check |
| --- | --- |
| `IncompletePreset` | Check for zero passes, skips, failures, failed containers or reported failure locations despite a success code. |
| `TestsFailed`, `NoTestsExecuted` | Inspect counts and `failedTests`. At most 32 locations are considered, restricted to that preset's test basenames and positive line numbers. |
| `SetupFailed`, `ReportWriteFailed` | Check the runner prerequisites and output location. A recognized `setupReason` identifies the setup stage. |
| `MissingPresetReport`, `InvalidPresetReport` | Check for empty stdout, malformed JSON, duplicate keys or missing or invalid fields. When available, `invalidFields` lists field names only. |
| `PresetIdentityMismatch` | Check the selected preset and Linux platform. Counts from another run are discarded. |
| `PresetProcessFailed` | A passing summary accompanied a nonzero exit. Inspect the local runner and its exit status. |

Compare `toolSha256.driver` and `toolSha256.helper` against the reviewed
qualification checkout, independently of the two artifact revisions. In
order, the matching file hashes come from

```bash
sha256sum scripts/Invoke-TokenForgeLinuxQualification.py tests/LinuxReleaseInstall.py
```

The driver records these hashes before parsing the pins, runs a verified
scratch copy of the helper and rechecks both original scripts in `originals`.
These identifiers let a reviewer distinguish runs made with different tools
even when both runs use identical packages.

1. Compare `pins` with the recorded Git trees and observed SHA-256 values in
   `baselinePins` and `candidatePins`. The runner checks private copies before
   installation, compares packaged module sources and the Python module with
   Git exports and checks the two bundled runtime DLLs agree. Before restore,
   the NuGet package must declare exactly one metadata ID of
   `TokenForge.Catalog` and one version matching that role's `nugetVersion`.
   Comparisons preserve case and whitespace. A repository commit, when
   present, must match `sourceRevision`. The manifest remains the trust anchor for
   the compiled bytes. These checks cannot prove build provenance.
2. Both installs use the pinned `tests/InstalledCatalog.test.py` harness.
   Caller-labelled, trusted and tamper-refusal modes must complete through
   the CLI, stdio MCP, ZIP module, wheel and NuGet consumer.
3. `activate`, `upgrade` and `rollback` atomically switch a scratch symlink,
   check selected installed payloads against the archives and probe the CLI,
   PowerShell, Python and .NET against one shared synthetic trusted snapshot.
   Compare `manifestSha256` across all three and `nativeSha256` before and
   after rollback. A packaging-only change can reuse the same native binary.
   Both example builds report 0.48.0. PowerShell receives
   resolved paths because its runtime loader refuses linked directories.
4. Each scratch source export has its own local Git index. The driver
   indexes the exported files before running any tests so the packaging
   checks see tracked inputs and exclude files generated during testing.
   No remote or commit history is attached to that index.
   While the candidate is selected, fresh PowerShell processes run
   `OfflineCatalog` and `ReleaseReadiness`. The former passes the resolved
   native executable to the source walkthrough and matrix check in the
   candidate Git export. It needs Bash, GNU coreutils and Linux `/proc`.
   Wheel installation belongs to the installed harness. The latter preset
   includes the release guard tests. Skips, zero passes, failed containers
   and missing harness results fail qualification.
5. Once both package sets are staged, `originals` checks both scripts and
   all eight packages even if installation, a probe, a preset or rollback
   fails. It runs after any rollback attempt. Missing, unreadable or changed
   files appear by logical name in `checks.originals.mismatches`. The report
   keeps the first error and records rollback and integrity results separately.

The report's `unavailableGates` and `limitations` still apply after a pass.
This rehearsal covers side-by-side activation with synthetic data. It leaves
in-place migrations, live accounts, other platforms, hosted checks, signing
and publication unverified.

## Record the candidate evidence

From the candidate checkout with the public Git objects at
`ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62`, run the full search test
against the extracted Linux executable. The rehearsal uses synthetic data
and its temporary Git index has no public catalog history.

```bash
python3 -IB tests/PublishedCatalogSearch.test.py "$extracted/tokenforge"
```

Keep the output for pages 1, 2, 83 and 84 (25, 25, 16 and 0 verified rows)
with the rehearsal report. The test compares table IDs with the unpaged
results and numbered compact JSON with offset JSON byte for byte.
Record the actual SDK, PowerShell, Pester and Python versions, both sets
of artifact pins, the tool revision and hashes, and any supplemental retries.
Follow [evidence retention](evidence-retention.md) to record the bundle
name and the SHA-256 digests of the report and `SHA256SUMS`.

## Test the driver

Run `python3 -I -B tests/LinuxReleaseQualification.test.py` without package
inputs. The export test verifies an independent Git root and index with
ignored archive members included and later generated files excluded.
Small generated archives exercise installed digest mappings and
runtime, source, NuGet commit and architecture mismatches. The tests also
check tool identifiers on failed receipts, refusal of a changed helper copy
and acceptance of packaging-only changes. Synthetic preset reports cover
zero-exit skips, missing or invalid output, redaction and independent
rollback and original-file checks after failure.
