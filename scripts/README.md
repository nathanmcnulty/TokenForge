# Choosing a TokenForge tool

Start with the [offline catalog walkthrough](../docs/getting-started.md) for
a lookup. It uses the native package and bundled examples. A checkout is
only needed for development, review and maintenance tasks.

## Shipped commands

Use `tokenforge catalog --help` for the published catalog and
`Find-TokenForgeApplicationEvidence` for PowerShell. The
[architecture guide](../docs/architecture.md) explains which code owns the
query and which code checks its result.

The [package manifest](Copy-TokenForgePackageSource.ps1) selects the operator
scripts and receipts for the native archive and module ZIP. Keep the whole
extracted package together. The Python binding has its own
[wheel and install instructions](../python/README.md).

## Source checkout

| Task | Start here |
| --- | --- |
| Select local tests | [Validation guide](../docs/local-validation.md) and [preset registry](../tests/presets.json) |
| Check the interface comparison | [Generate-CatalogCapabilities.py](Generate-CatalogCapabilities.py) with `--check` and a trusted Linux executable |
| Review an exact catalog revision | [Offline review](../docs/offline-catalog-review.md) and [review kit](../docs/offline-review-kit.md) |
| Compare coverage and disagreements | [Discovery coverage](../docs/discovery-coverage.md) and [source disagreements](../docs/catalog-disagreements.md) |
| Maintain the public catalog | [Refresh procedure](../docs/routine-public-catalog-refresh.md) and [quality gates](../docs/catalog-quality-gates.md) |
| Reproduce a synthetic health benchmark | [Test-TokenForgePublicHealthPerformance.ps1](Test-TokenForgePublicHealthPerformance.ps1) with its reviewed runtime and fresh work directory |

Keep shared Python code in `tokenforge_lib/`. Review kit manifests also
select individual modules by path. For example, `tokenforge_entra_csv.py`
and `tokenforge_public_membership.py` are imported by name. Check imports
and kit contents before moving a file that has no direct command references.

## Historical and deferred tools

The [Linux operator runbook](../docs/goal6-operator-runbook.md) remains
current. The [older deployment workflow](../docs/runtime-baseline.md#historical-and-deferred-evidence)
is parked. Keep its canary controller, bootstrap, `offline/` and `transport/`
JavaScript modules, Sealer helpers and review kit at their reviewed paths.
Their recorded source hashes and runtime versions belong to that workflow.
Offline Sealer tests exercise fixtures without activating deployment.

[Callback experiments](../docs/archive/goals/goal5-experiment-result.md)
and [historical package comparisons](Test-TokenForgeHistoricalPackageInputs.ps1)
reproduce earlier decisions. A new package requires its own build and review.
Do not refresh historical pins to make a new checkout pass.
