# Local validation

GitHub Actions remain disabled. Run the smallest relevant local preset in a fresh PowerShell process; use an existing trusted Linux package rather than rebuilding unchanged code. The runner needs PowerShell 7.6+ and Pester 6.2.0 already installed. It does not install dependencies, build packages, authenticate, or dispatch workflows. Both test entry points and the manual workflow setup use the exact Pester 6.2.0 pin. Historical validation receipts retain the versions actually used for those runs.

```powershell
pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset PipelineContracts
pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset ReleaseGuards
pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset Weekly -NativeExecutable /path/to/linux-x64/tokenforge
pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset Collector -NativeExecutable /path/to/linux-x64/tokenforge
pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset Discovery -NativeExecutable /path/to/linux-x64/tokenforge
pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset Native -NativeExecutable /path/to/linux-x64/tokenforge
```

## Selecting suites

`tests/presets.json` records the ordered suite files and their fixture and
execution requirements. Each suite filename is relative to `tests/`.
The local runner and manual Native workflow share the `pester.Native.files`
selection. The source runner recursively selects Pester files in sorted
order, excluding the package-dependent files in `sourceOnly.packageSuites`.

The Pester entries specify whether a native package is required, optional,
or unused, and which additional fixture and execution mode apply.
`PipelineContracts` also lists its isolated Pester suite and the Python
suites, including which Python suites use the catalog executable when
available. Offline Python entries record their ordered files, prerequisites,
and skip policy. Run `python3 -IB tests/PipelineContracts.test.py` to check the
registry, inspect the SourceOnly and Native selections, and exercise the
source-only PipelineContracts preset.

`PipelineContracts` exercises discovery, ingestion, sign-in collection, review, and publication with Python 3.11+ and Pester. Run it from a checkout with the pinned discovery-data history available locally. The JSON summary includes runtime versions, per-suite counts and exit status. Source-only runs report package-dependent tests as skipped. For package checks, use the public-health runtime below. PublicHealthSync runs in its own PowerShell process to isolate credential assemblies. Without a package the child discovers and counts those tests only.

### Using a private Pester installation

If the runner reports `PesterSetupFailed`, check which Pester 6.2.0 is
installed. A damaged `Pester.ScriptScope.ps1` can leave discovery working
while every test fails before executing. Both validation scripts check that
helper against the Gallery build before importing Pester. The helper check
alone cannot establish trust in the rest of the module.

To leave a shared installation untouched, extract a trusted copy of the
[Pester 6.2.0 package](https://www.powershellgallery.com/api/v2/package/Pester/6.2.0)
into a new private directory. Verify the archive first. The Linux qualification
used SHA-256 `e6ac7418d4f12500269aaca58ae56cf1caafbbf1afa2cec334e289d1cf50a239`.
Pass the path to the extracted manifest directly, even when a different
copy comes first on the module search path.

```bash
pester=.cache/validation-modules/Pester/6.2.0/Pester.psd1
pwsh -NoProfile -File scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset ReleaseGuards -PesterManifest "$pester"
pwsh -NoProfile -File scripts/Test-TokenForge.ps1 -SourceOnly -PesterManifest "$pester"
```

Without `-PesterManifest`, normal module discovery selects the first matching
version. The pipeline health child receives the parent's resolved manifest.

### Package inputs for pipeline validation

`PipelineContracts -NativeExecutable` needs a reviewed public-health executable
and its matching credential DLL for ingestion, plus a current CLI for catalog
checks. A normal CLI build with the same version
number can still be incompatible. The runner checks the supplied pair in a
fresh process before running tests. A `SetupFailed` result with
`HealthRuntimeUnavailable` means the health runtime could not initialize.
Check the PowerShell version, architecture, and complete package first.

This Linux x64 pair was verified with Pester 6.2.0. Verify both SHA-256
digests before extracting the archives into **separate, empty directories**.
Keep the executable and its entire package directory together.

| Archive | SHA-256 |
| --- | --- |
| [PowerShell 7.6.7](https://github.com/nathanmcnulty/TokenForge/releases/download/public-health-offline-20261024/PowerShell-7.6.7-reviewed-linux-x64.tar.gz) | `3da36d92808db25aa2466422b1b765da792adc159d890512fbae852e2b495d3b` |
| [TokenForge public health from 1d6617e](https://github.com/nathanmcnulty/TokenForge/releases/download/public-health-e2e-1d6617e/TokenForge-public-health-linux-x64.tar.gz) | `3e396f3486b9671ba5a71b6afd53a0e7a869fcb466e428beea30df596923446f` |

From the repository root, use the extracted PowerShell executable to run
the preset. Its child processes use the same PowerShell installation.
Pass the current Linux package as `-NativeExecutable` for catalog publication
and staging. Supply the reviewed package as `-HealthNativeExecutable` for
health and ingestion. Omitting the latter uses one package for both roles.
The historical health build alone predates the catalog commands.
Set `TOKENFORGE_B1_CAPTURES` to the pinned public capture directory to
include both discovery replays.

```bash
/path/to/shell/pwsh -NoProfile -File scripts/Invoke-TokenForgeLocalValidation.ps1 \
  -Preset PipelineContracts -NativeExecutable /path/to/current/tokenforge \
  -HealthNativeExecutable /path/to/health/tokenforge
```

Run the separate `PublicHealth` preset with the reviewed package.

```bash
/path/to/shell/pwsh -NoProfile -File scripts/Invoke-TokenForgeLocalValidation.ps1 \
  -Preset PublicHealth -NativeExecutable /path/to/health/tokenforge
```

The preset always checks the historical input comparison using the exact
`global.json` from commit `0a1704d057417e58b92fd5eac8c546541d3f7ec2`.
It also tests receipt substitution and stale build inputs. Two additional
checks replay original receipts and are reported as skipped when absent.

- Pass `-BasePackage` to run the [Goal 6 refusal test](archive/goals/goal6-offline-readiness.md#exact-checkpoints).
  Its directory must contain the original `local-package-manifest.json`
  with SHA-256 `8295f2508bc95d67c1ce61904cd3a4bba5a7ccac0f8d30af8ef34066eff383c9`.
  An explicit missing or incorrect input fails validation.
- Set `TOKENFORGE_TEST_ACCEPTED_PACKAGE` to the directory containing the
  [offline-v1 package manifest](offline-v1-convergence.md) to replay the
  later accepted-package refusal.

The checked-in build input cannot authorize a package. The packager still
requires the pinned manifest for each historical path.

When interpreting discovery results, `InventoryHash` hashes application metadata. Changes to `TenantGrants` are tracked separately and can occur without any application metadata drift.

Collector includes the frozen-cycle package/session/stop/receipt regressions and checks Goal 1 session/status, finite request budgets, native uncertainty recovery, saved-evidence export and actual process-kill boundaries using synthetic transports. Weekly checks reports, frozen recipes, native offline execution, and credential bootstrap. Discovery checks standalone orchestration, snapshot recovery, cached inventory equivalence, bounded observation reads, account boundaries, and resumable SQLite cohorts with synthetic data. The broader Native preset retains the SQLite backend regression suites and supplies the manual Native workflow's Pester selection. ReleaseGuards checks source and asset validators with local fixtures. None of these presets refreshes the public catalog. A full Native run took about 17 minutes locally for version 0.47. Use Weekly for routine report checks.

The final JSON summary records the preset, source version, actual PowerShell/.NET/Pester versions, counts, and a bounded status code. Exit zero means the selected checks passed and at least one test ran. Optional `-ReportPath` writes a new summary file into an existing directory and refuses overwrites. Raw exception text, credentials, and test output are excluded from the summary. Individual tests may still print progress or fixture messages.

Reuse passing results when the relevant source, test selection, package, and fixtures have not changed. A saved summary alone is not a cache-validity check. Use Maximum reasoning for Luna. Give Luna deterministic execution or read-only assessment tasks with explicit files, commands, and expected behavior. Keep production coding with the primary agent or Sol, and ask Sol to review security-sensitive changes or investigate unclear failures.

The [Pester 6.2 migration receipt](pester-6-validation.md) records the full Linux suite, native selection parity and entry-point validation for the current pin.

The `Changes` preset runs the synthetic typed change-report fixtures and native/PowerShell saved-evidence parity checks against a matching existing Linux package. It uses Pester 6.2.0, performs no live collection, and covers the Goal 2 report contract. See [Goal 2 change reports](goal2-change-reports.md).

The `Admin` preset runs the Goal 3 strict-policy, synthetic acquisition, evidence conversion, named-tool health, private packet, and native consumer parity checks. It needs a matching Linux package and Pester 6.2.0. Run `pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset Admin -NativeExecutable /path/to/linux-x64/tokenforge`. All fixtures are offline; see [administrator workflows](goal3-admin-workflows.md).

### Offline catalog package checks

Use a matching, trusted Linux x64 package with its module and credential
DLL intact. Run from the source tree with Python 3.11+, Git, Bash, GNU
coreutils, Linux `/proc` and an executable temporary directory.

```bash
pwsh -NoProfile -NonInteractive -File scripts/Invoke-TokenForgeLocalValidation.ps1 \
  -Preset OfflineCatalog -NativeExecutable /path/to/linux-x64/tokenforge
```

`OfflineCatalog` runs the PowerShell JSON projection and response envelope
tests alongside the CLI, MCP, schema and binding checks. It also runs

- `CatalogGuide.test.py` with the executable and source bindings, plus
  `Generate-CatalogCapabilities.py --check` against the committed matrix.
  Neither step needs a wheel or rewrites the guide.
- `PublishedCatalogMcpIdSearch.test.py` for filtered cache recovery and
  `PublishedCatalogScopeEvidence.test.py` for streaming audit validation,
  malformed UTF-8 and scope evidence.
- `CatalogRegression.test.py` for synthetic samples, result parity and
  comparison logic. No measured speed or memory target gates the run.
- The Python `CatalogEvidence` preset for `CatalogEvidenceQuality.test.py`,
  including native consumption of generated Git histories. To diagnose
  that check alone, run
  `python3 -IB scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset CatalogEvidence --native /path/to/linux-x64/tokenforge`.

The summary counts Pester tests. Each Python invocation above counts as
one check. A missing or empty container, skipped test or failed script
fails the preset. To locate a failing invocation, use the source filename
and line in `failedTests`. Child shells use the runner's PowerShell.

### Offline review, handoff and regression source fixtures

Use Linux with Python 3.10 or later, local Git, and GNU coreutils (`sha256sum`). The runner uses the Python standard library and local fixtures. It requires no installed TokenForge package, native TokenForge executable, PowerShell, network access, dependency installation, or build. The commands below assume the checkout root. From another working directory, pass the script's absolute path.

```bash
python3 scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Review
python3 scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Handoff
python3 -IB scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Regression
```

- `Review` runs `tests/OfflineCatalogReview.test.py` and `tests/CatalogMetadataCoverage.test.py`.
- `Handoff` runs `tests/OfflineReviewKit.test.py` and `tests/EvidenceArchiveVerification.test.py`.
- `Regression` requires Python 3.11+ and runs `LabWorkerHealth.test.py`,
  `LabHealthMonitor.test.py`, `EvidenceBackup.test.py`,
  `LinuxReleaseQualification.test.py` and `CatalogDisagreements.test.py`
  with synthetic fixtures. It also runs `CatalogAudienceRecovery.test.py`
  against the signed public receipts and preserved labels. Use a full clone
  with `discovery-data` history and OpenSSH `ssh-keygen`. A source ZIP or
  shallow clone lacks the historical objects. No private key is needed.
  It never launches the installed qualification rehearsal. Both
  `Regression` and `CatalogEvidence` fail on any unittest skip.

The runner clears caller Git overrides, disables Git system and global config, templates, transports, and terminal prompts, and leaves fixtures free to set their own Git environment for deliberate probes. It also clears `TOKENFORGE_REVIEW_TEST_BINARY` and `TOKENFORGE_REVIEW_TEST_MODULE`. For the optional installed integration checks, invoke `tests/OfflineCatalogReview.test.py` directly with the applicable installed paths. The PowerShell `OfflineCatalog` preset validates an installed native package.

After a selected preset finishes, stdout contains one JSON summary with the preset, selected files, status, and unittest counts. Skips are counted separately. Setup and collection errors, test failures and errors, unexpected successes, and runs with no completed tests exit nonzero. Unittest diagnostics and fixture output go to stderr.

### Offline release readiness

`-Preset ReleaseReadiness -NativeExecutable /absolute/matching/linux-x64/tokenforge` checks release-source mocks, exact archive receipts, offline publication recovery planning, manual-only workflow/quarantined-writer policy and native SQLite snapshot boundaries. It requires Pester 6.2.0 and an existing matching package; it does not build, install, authenticate or run Actions. `scripts/Test-TokenForgeOfflinePackage.ps1` is the separate Pester-free extracted-package synthetic operator walkthrough; run it in a fresh PowerShell process with a new private workspace. Neither proves live or hosted readiness.

### Canonical original-ZIP review

The `Sealer` preset requires Linux PowerShell 7.6 (tested 7.6.7), Pester 6.2.0 and existing PyYAML 6.0.2. It includes the canonical-container safety regressions and never enables operational output or hosted execution. `scripts/New-TokenForgeSealerReviewKit.py` creates an immutable-source review/test kit using the exact previously accepted Linux CLI/DLL; it refuses module-source drift, installs/builds nothing, and is not a release-package builder. See [the profile and package evidence](archive/goals/goal6-canonical-zip.md).

See [the supported runtime baseline](runtime-baseline.md) for .NET 10 package paths, SDK selection and explicitly frozen historical/deferred tool contracts.

### Source and package test inputs

Run `pwsh -NoProfile -File scripts/Test-TokenForge.ps1 -SourceOnly` in a fresh
process with no package fixture variables. This selects the source suite used
by manual PowerShell validation. The sealer caller tests require PyYAML 6.0.2.
To use an isolated test environment, point `TOKENFORGE_TEST_SEALER_PYTHON`
to its absolute Python executable. Operational policy planning continues to
use `/usr/bin/python3 -I`.

Run the separate `PublicHealth`, `OfflineCatalog`, and `Lab` presets for
the package-dependent test files listed in the registry. Supply
the reviewed native executable for each preset. A passing source run
covers only the selected tests.

The native and module builders check the Git index and working file bytes
against HEAD by default. Run release builds from a clean checkout. Use
`-DevelopmentBuild` for local iteration with edits. Keep those outputs
separate from release artifacts.
