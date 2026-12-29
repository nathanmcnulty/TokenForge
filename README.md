# TokenForge

TokenForge researches Microsoft Entra applications and the permissions available through them. It collects application metadata, tests supported token flows using an authorized account, and records the results for later comparison.

The project provides a PowerShell module and a native CLI. The [supported baseline](docs/runtime-baseline.md) is PowerShell 7.6+, .NET 10 and Pester 6.2 for tests; the native CLI supplies SQLite storage and offline reporting.

## Get started

[Find Example Notes offline](docs/getting-started.md) in the Linux x64 package. Check the fictional catalog, page through matches and inspect one application with the CLI, stdio MCP, Python or PowerShell. The [interface comparison](docs/a1-catalog-search.md#catalog-capabilities-by-interface) lists operations and limits.

### Start from a Linux x64 checkout

Already have a verified package with `examples/catalog`? Open
`getting-started.md` in its root. For a clean Git checkout, use Bash,
PowerShell 7.6+ and the .NET SDK pinned in `global.json`. Restore needs
NuGet access or a populated local feed. From the repository root, run

```bash
out=$(mktemp -d) &&
dotnet restore native/TokenForge.Cli --locked-mode &&
pwsh -NoProfile -File scripts/Build-TokenForgeNative.ps1 -Runtime linux-x64 -NoRestore -OutputPath "$out" &&
cd "$out/linux-x64" &&
./tokenforge catalog search --snapshot examples/catalog \
  --revision 0123456789abcdef0123456789abcdef01234567 \
  --trusted-manifest examples/catalog-trusted.json --name Journal --projection compact
```

Expect one match, **Field Journal**. The [walkthrough](docs/getting-started.md)
shows why this ID also appears as **Example Notes**. After building, the
practice queries work offline without a login. Use a fresh output directory
on each build because the builder replaces its runtime directory.

For your own saved catalog, see the [CLI guide](docs/a1-catalog-search.md) and [local MCP client setup](docs/a2-catalog-mcp.md). The [scope matrix](docs/roadmap.md#current-scope-and-acceptance) records the current acceptance gates.

To practice reviewing cases and replaying a sealed chain with Python and Git, follow the [fictional offline catalog review walkthrough](docs/walkthroughs/offline-catalog-review.md).

For received review artifacts and the trust pins each requires, see [Offline catalog review and handoff](docs/HANDOFF.md#offline-catalog-review-and-handoff).

The [Python catalog bindings](docs/getting-started.md#use-python) query the same saved catalog from an offline wheel install. The source checkout includes the full reference in `python/README.md`.

### Query a saved ledger with PowerShell

From the repository or module root, use your existing `applications.json`.
If you need a copy, this optional online step downloads the public ledger
and refuses to replace an existing file.

```powershell
if (Test-Path -LiteralPath ./applications.json) { throw 'Choose a new destination or use the existing file.' }
Invoke-WebRequest 'https://raw.githubusercontent.com/nathanmcnulty/TokenForge/discovery-data/applications.json' `
    -OutFile ./applications.json
```

Run the local query from the same directory.

```powershell
Import-Module ./src/TokenForge/TokenForge.psd1
Find-TokenForgeApplicationEvidence -Path ./applications.json -Name 'Azure'
Find-TokenForgeApplicationEvidence -Path ./applications.json `
    -ResourceId '00000003-0000-0000-c000-000000000000' `
    -Scope 'User.Read'
```

This read-only lookup reports published metadata with provenance, observation date, freshness, and evidence type. Add `-ObservationPath ./public-scopes.json` (or multiple paths) to search downloaded anonymous [scope exports](https://github.com/nathanmcnulty/TokenForge/tree/discovery-data/scopes) alongside published hints. It needs no profile, private history, or login. Filter by `-AppId`, `-Name`, `-ResourceId`, and/or `-Scope`; all scopes must match one evidence row. No match means unknown, not unsupported. See [lookup details](docs/application-metadata.md#public-evidence-lookup).

Use `Find-TokenForgeApplicationEvidence` with `-SnapshotPath`, `-CatalogRevision`, and `-NativeExecutablePath` to query a local published snapshot. Add `-Lookup -AppId <guid>` for exact lookup. Both modes return the native catalog result with its revision, count, and applications. See the [PowerShell examples](docs/a1-catalog-search.md#powershell-module).

The older `Update-TokenForgeCatalog` / `Find-TokenForgeApplication` commands remain available for ROADtools published grants only.

To collect and test application metadata, follow the [discovery guide](docs/discovery.md). Runs use private SQLite databases for checkpoints and can resume after interruption. They run on your machine without Codex or GitHub Actions.

To acquire a token for a specific task, follow the [scope-to-token guide](docs/scope-token-workflow.md). For the authentication walkthrough and credential handling, see [login to token](docs/authentication-flow.md) and [security](SECURITY.md).

## Public health and private workstation work

Use [public metadata health and workstation sync](docs/public-metadata-health.md) for the credential-free collection → validated exchange → private SQLite loop. `pwsh scripts/tokenforge.ps1 health collect`, `health sync` and `health status` provide the command path; start with the checked-in synthetic fixtures. Status reports collection/import separately, freshness, conflicts and retention gaps. Account-bound discovery and exact-plan deep resume remain workstation operations under their existing authorization boundaries.

Reviewed updates to the public catalog use the [manual publisher](docs/catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update). GitHub Actions are disabled. The [current handoff](docs/HANDOFF.md) records supported capabilities and outstanding evidence.

## Application database

The [public application catalog](https://github.com/nathanmcnulty/TokenForge/blob/discovery-data/applications.json) tracks candidate IDs, published metadata, sources, and observation dates. [Observed scopes](https://github.com/nathanmcnulty/TokenForge/tree/discovery-data/scopes) are published separately.

Documentation sources can also contain permission IDs and other GUIDs; catalog inclusion does not establish application identity. The [offline identifier comparison](docs/public-permissions.md#compare-identifiers-with-the-application-catalog) helps distinguish permission-ID overlaps.

Published permissions and observed token scopes are evidence, not a guarantee of consent or API access. Results depend on the account, tenant, application, resource, and authentication flow. Missing metadata means unknown; it does not mean an application has no permissions.

## Guides

- [Next release notes and Linux x64 upgrade, rollback and monitoring guide](docs/next-release.md)
- [Roadmap](docs/roadmap.md) and [operator handoff](docs/HANDOFF.md)
- [Native CLI](docs/native-cli.md): installation, commands, and supported workflows.
- [Inventory](docs/inventory.md): public sources, tenant inventory, and explicit registration.
- [Research cohorts](docs/research-cohorts.md): frozen membership and resumable requests.
- [Application metadata](docs/application-metadata.md): provenance and history.
- [Public permissions](docs/public-permissions.md): API definitions and offline queries.
- [Private maintenance](docs/private-maintenance.md): encrypted backups and recovery.
- [Local validation](docs/local-validation.md) and [historical validation receipts](docs/history/validation-receipts.md)

## Development

The [architecture guide](docs/architecture.md) describes where catalog queries run.
In a source checkout, `scripts/README.md` distinguishes package entry points,
maintenance tools and historical fixtures.

Use local Linux validation. GitHub Actions are disabled; hosted runs require explicit approval. Declared release-candidate support is Linux x64 offline. The roadmap records the pinned Windows x64 qualification.

Keep credentials and private tenant evidence outside Git. Public exports omit credentials and account namespaces. Tests use synthetic credentials and mocked identity responses; live validation is a separate step.
