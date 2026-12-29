# TokenForge architecture

For the supported Linux x64 offline workflow, start with the [practice catalog](getting-started.md).
The [roadmap](roadmap.md) tracks qualification and deferred work.

## Where a published lookup runs

`TokenForge.Catalog` loads the snapshot, verifies the optional manifest, joins
observations to applications and applies filters and pagination. A direct .NET
caller can use this library without launching the CLI. The native CLI and
stdio MCP server use the same engine. Start with `catalog check` to validate
inputs before issuing queries.

Python’s `PublishedCatalog` and PowerShell’s `Find-TokenForgeApplicationEvidence`
snapshot parameter sets launch the trusted executable. Both adapters validate
arguments, bound subprocess output and check the response against the request.
Keep those checks at the process boundary. Put new matching rules in the
engine so the interfaces agree on which applications match. PowerShell’s
`-Path` parameter set reads a separate evidence ledger.

The [interface comparison](a1-catalog-search.md#catalog-capabilities-by-interface)
records intentional differences such as batch limits. After changing an
operation, run the [OfflineCatalog preset](local-validation.md#offline-catalog-package-checks)
to exercise the adapters and check the generated table.

## Evidence boundaries

| Layer | Functions | Evidence boundary |
| --- | --- | --- |
| Public metadata | Catalog update/read, discovery update/aggregate, application matching | Source claims; not tenant consent |
| Tenant state | Tenant inventory, registration, registration synchronization | Microsoft owner verified through Graph; configured grants distinct from preauthorization |
| Planning | Explicit catalog/tenant requests, discovery requests, probe matrix | One client/resource; definitions do not establish client permission |
| Acquisition | ESTS cookie PKCE, refresh redemption, discovery-only implicit flows | State checked, fixed identity authority; external callbacks are not contacted; browser PKCE accepts a bounded loopback callback |
| Observations | Claims inspection, resumable probes, database, diff, coverage, export | Diagnostic scp; no signature or API authorization claim |
| Session vault / teaching view | Opt-in encrypted sessions and tokens; metadata-only offline HTML | Named account isolation, explicit unlock, no background broker or implicit cache hits |
| Authentication/API checks | Optional XDRInternals passkey adapter, read-only Graph/ARM status check | Credentials memory-only by default; optional encrypted vault; response bodies not retained |

Private identity and Graph transports disable automatic redirects. Graph pagination validates every next link. Public source providers receive no session credentials. Graph credentials and cookies are separate explicit inputs. Registering service principals is an administrative operation, while token probing uses existing authorization and stops at policy or consent pages.

Versioned JSON discovery/inventory/database documents preserve provenance and evidence labels. The runner serializes state-directory writers; observations checkpoint individually. No token or identity response is serialized into these evidence files. The separate opt-in vault encrypts credentials and context together. Scope history is partitioned by tenant/principal fingerprints; public exports omit those namespaces.

An explicit assessment request cannot silently switch to broad implicit discovery. Discovery tries published callbacks and supported flows but cannot satisfy secret, broker or device-binding requirements. Scope selection minimizes observed extra permissions, with no guarantee Entra will issue only requested scopes. Customer role and policy requirements remain independent.

See the [inventory workflow](inventory.md) for collection stages,
[native architecture](native-architecture.md) for the shared runtime and storage
adapters, and [release packaging](native-releases.md) for distribution.

## Python command boundaries

Keep the existing hyphenated filenames as command entry points. Put reusable
parsers, comparisons and report builders in importable modules under
`scripts/tokenforge_lib/`. A command can call those functions directly.
Importing another command ties callers to its startup behavior and makes
shared state depend on how the command was loaded.

Use a subprocess when the process boundary matters. For example, the lab
monitor limits the reporter's runtime and accepts only a validated summary.
The [offline review kit](offline-review-kit.md) has an explicit file inventory.
When a packaged command gains a dependency, include it in that inventory and
run the Handoff preset from [local validation](local-validation.md) to check
the extracted kit away from the checkout.
