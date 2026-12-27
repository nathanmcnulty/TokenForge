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

`PipelineContracts` exercises discovery, ingestion, sign-in collection, review, and publication with Python 3.11+ and Pester. Run it from a checkout with the pinned discovery-data history available locally. The JSON summary includes runtime versions, per-suite counts and exit status. Source-only runs report package-dependent tests as skipped. Supply `-NativeExecutable /path/to/linux-x64/tokenforge` to include package checks. PublicHealthSync runs in its own PowerShell process to isolate credential assemblies. Without a package the child discovers and counts those tests only.

When interpreting discovery results, `InventoryHash` hashes application metadata. Changes to `TenantGrants` are tracked separately and can occur without any application metadata drift.

Collector includes the frozen-cycle package/session/stop/receipt regressions and checks Goal 1 session/status, finite request budgets, native uncertainty recovery, saved-evidence export and actual process-kill boundaries using synthetic transports. Weekly checks reports, frozen recipes, native offline execution, and credential bootstrap. Discovery checks standalone orchestration, snapshot recovery, cached inventory equivalence, bounded observation reads, account boundaries, and resumable SQLite cohorts with synthetic data. The broader Native preset retains the SQLite backend regression suites. Native uses the fixed test selection in `native.yml` and is appropriate for broader package changes. ReleaseGuards checks source and asset validators with local fixtures. None of these presets refreshes the public catalog. A full Native run took about 17 minutes locally for version 0.47; routine report checks should use Weekly instead.

The final JSON summary records the preset, source version, actual PowerShell/.NET/Pester versions, counts, and a bounded status code. Exit zero means the selected checks passed and at least one test ran. Optional `-ReportPath` writes a new summary file into an existing directory and refuses overwrites. Raw exception text, credentials, and test output are excluded from the summary. Individual tests may still print progress or fixture messages.

Reuse passing results when the relevant source, test selection, package, and fixtures have not changed. A saved summary alone is not a cache-validity check. Use Maximum reasoning for Luna. Give Luna deterministic execution or read-only assessment tasks with explicit files, commands, and expected behavior. Keep production coding with the primary agent or Sol, and ask Sol to review security-sensitive changes or investigate unclear failures.

The [Pester 6.2 migration receipt](pester-6-validation.md) records the full Linux suite, native selection parity and entry-point validation for the current pin.

The `Changes` preset runs the synthetic typed change-report fixtures and native/PowerShell saved-evidence parity checks against a matching existing Linux package. It uses Pester 6.2.0, performs no live collection, and covers the Goal 2 report contract. See [Goal 2 change reports](goal2-change-reports.md).

The `Admin` preset runs the Goal 3 strict-policy, synthetic acquisition, evidence conversion, named-tool health, private packet, and native consumer parity checks. It needs a matching Linux package and Pester 6.2.0. Run `pwsh -NoProfile -File ./scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset Admin -NativeExecutable /path/to/linux-x64/tokenforge`. All fixtures are offline; see [administrator workflows](goal3-admin-workflows.md).

### Offline review and handoff source fixtures

Use Linux with Python 3.10 or later, local Git, and GNU coreutils (`sha256sum`). The runner uses the Python standard library and local fixtures. It requires no installed TokenForge package, native TokenForge executable, PowerShell, network access, dependency installation, or build. The commands below assume the checkout root. From another working directory, pass the script's absolute path.

```bash
python3 scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Review
python3 scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Handoff
```

- `Review` runs `tests/OfflineCatalogReview.test.py` and `tests/CatalogMetadataCoverage.test.py`.
- `Handoff` runs `tests/OfflineReviewKit.test.py` and `tests/EvidenceArchiveVerification.test.py`.

The runner clears caller Git overrides, disables Git system and global config, templates, transports, and terminal prompts, and leaves fixtures free to set their own Git environment for deliberate probes. It also clears `TOKENFORGE_REVIEW_TEST_BINARY` and `TOKENFORGE_REVIEW_TEST_MODULE`. For the optional installed integration checks, invoke `tests/OfflineCatalogReview.test.py` directly with the applicable installed paths. The PowerShell `OfflineCatalog` preset validates an installed native package.

After a selected preset finishes, stdout contains one JSON summary with the preset, selected files, status, and unittest counts. Skips are counted separately. Setup and collection errors, test failures and errors, unexpected successes, and runs with no completed tests exit nonzero. Unittest diagnostics and fixture output go to stderr.

### Offline release readiness

`-Preset ReleaseReadiness -NativeExecutable /absolute/matching/linux-x64/tokenforge` checks release-source mocks, exact archive receipts, offline publication recovery planning, manual-only workflow/quarantined-writer policy and native SQLite snapshot boundaries. It requires Pester 6.2.0 and an existing matching package; it does not build, install, authenticate or run Actions. `scripts/Test-TokenForgeOfflinePackage.ps1` is the separate Pester-free extracted-package synthetic operator walkthrough; run it in a fresh PowerShell process with a new private workspace. Neither proves live or hosted readiness.

### Canonical original-ZIP review

The `Sealer` preset requires Linux PowerShell 7.6 (tested 7.6.7), Pester 6.2.0 and existing PyYAML 6.0.2. It includes the canonical-container safety regressions and never enables operational output or hosted execution. `scripts/New-TokenForgeSealerReviewKit.py` creates an immutable-source review/test kit using the exact previously accepted Linux CLI/DLL; it refuses module-source drift, installs/builds nothing, and is not a release-package builder. See [the profile and package evidence](goal6-canonical-zip.md).

See [the supported runtime baseline](runtime-baseline.md) for .NET 10 package paths, SDK selection and explicitly frozen historical/deferred tool contracts.

### Source and package test inputs

Run `pwsh -NoProfile -File scripts/Test-TokenForge.ps1 -SourceOnly` in a fresh
process with no package fixture variables. This selects the source suite used
by manual PowerShell validation. The sealer caller tests require PyYAML 6.0.2.
To use an isolated test environment, point `TOKENFORGE_TEST_SEALER_PYTHON`
to its absolute Python executable. Operational policy planning continues to
use `/usr/bin/python3 -I`.

Run the separate `PublicHealth`, `OfflineCatalog`, and `Lab` presets for
the nine package-dependent test files listed by the source runner. Supply
the reviewed native executable and the historical base package required by
PublicHealth. A passing source run covers only the selected tests.

The native and module builders check the Git index and working file bytes
against HEAD by default. Run release builds from a clean checkout. Use
`-DevelopmentBuild` for local iteration with edits. Keep those outputs
separate from release artifacts.
