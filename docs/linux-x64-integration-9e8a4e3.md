# Focused Linux x64 qualification at 9e8a4e3

This receipt covers source `9e8a4e3a4b8ec54d501f3f0ba717f3f1dd9fe520`
and tree `d22b3869231573a2d0a9c5218fe7b6b9b67c2f70`. It supplements the
[full installed receipt at ce096c9](linux-installed-catalog-qualification.md)
with focused checks after #251–271.

## Artifact inputs and reuse

| Surface | Changes since ce096c9 |
| --- | --- |
| Native executable and shared module DLL | Evidence cleanup, cohort and checkpoint handling, inventory origin retention, typed SQLite snapshot validation, refresh journal reads, browser callback outcome retention, and Catalog record loading and MCP pagination changed compiled inputs. The module DLL includes shared refresh and browser code. |
| Native archive and module ZIP | PowerShell profile policy and case-sensitive Linux context keys, refresh paths, evidence filters and catalog result validation changed. Inventory and discovery scripts and selected docs changed. The ZIP builder added four collector and offline helpers already shipped in the native archive. |
| Catalog NuGet | Record shape and search projection changed the standalone Catalog compilation. #270 changed the casing fixture only. |
| Python wheel | The Python tree stayed at `20ab983b90acb150af37168f54103c21638170c3`. The retained wheel matched its recorded archive hash and its Python payload matched the exact Git blob. |

The SDK pin and tracked locks matched ce096c9. The Catalog and CLI source
paths matched the retained #268 source `53e91ecad66541851dce6af31c651c33dde8a3b0`.
Shared browser code and package inputs changed since #268, which supplied
prior source-level MCP results. The #270 installed casing probe used the
ce096c9 NuGet package. This run built the changed native archive, ZIP and
NuGet inputs and used the retained ce096c9 wheel evidence.

Workflow contracts, local validation diagnostics, the historical runtime
repacker and operator-side AppId review scripts also changed. The
repacker is outside the build path for these candidates.

## Provenance

The detached checkout used Linux x64, retained SDK 10.0.401 and a local-only
feed from the ce096c9 qualification. All ten feed archives matched the
retained SHA-256 manifest. The builders used locked restore with temporary
`net10.0` and `net10.0/linux-x64` lock projections. Builds and checks ran
serially with network isolation via `unshare -Urn`, with PowerShell 7.6.6
and Pester 5.7.1. The commands, logs, artifacts and extracted payloads are
retained in `linux-9e8a4e3.8RhQEfi3` under
`/srv/paseo-data/tokenforge-qualification` on the qualification host.

| Artifact or payload | SHA-256 |
| --- | --- |
| `TokenForge-linux-x64.tar.gz` | `935d5122e45b66e50c4a54769925def24f1faa39f4b6cfc2095eeba16159f3ef` |
| `tokenforge` | `10f5b83f3b57a81cca846ea30d3f299c859d508547ab542752a3c454f11e533d` |
| `TokenForge-0.48.0.zip` | `1e805cf7fcd6c1331c9066b42b0852de5c08a76a56ef0fc7a34d4ad90b456855` |
| Shared `TokenForge.Credentials.dll` | `62a96c5422081dd0fa1da6233c2d5350ffbf1543c38bdbbade9b8785c741426c` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `33d4d77cf2e8950e1de7cf9bd8e1541d0e776b050a662ce3db152f2641f75d97` |
| `TokenForge.Catalog.dll` | `17f258389ef043908bc07b9dda79a88d99461d9d8220e4d4aaa82822ef1b5088` |
| Retained `tokenforge_catalog-0.1.0-py3-none-any.whl` | `f5a7066929b006723cf1ea94e1e6cdf670a55f79478eefbcb762868e3bdb6b59` |

## Verification

- The archive executable retained its execute bit. The ZIP matched 208
  tracked blobs. The four collector helper scripts matched the source and
  native archive byte for byte. The credentials assemblies matched each
  other. The NuGet DLL matched the standalone build and all entries had the
  expected fixed ZIP timestamp.
- `PublishedCatalogRecordShape.test.py` passed against the extracted native
  executable for both catalog partitions. The original
  `PublishedCatalogMcpPagination.test.py` failed at the revision assertion
  because it passed a zero revision and the shared fixture expected the
  new hexadecimal revision. The corrected test passed against the same
  executable with uppercase input, exercising page continuation, CLI/MCP
  evidence parity and page projection bounds.
- `PublishedCatalogPowerShell.test.py` passed against the extracted ZIP and
  executable. A focused Pester run against the ZIP and executable passed
  29 cases covering refresh journals, profile policy and case isolation,
  existing-database checkpoints, zero GUID evidence filters and strict
  PowerShell result envelopes.
- The ZIP's `Test-TokenForgeOfflinePackage.ps1` passed 33 synthetic checks
  with the extracted native archive. It exercised collector status,
  candidate validation and SQLite snapshot recovery. The ZIP candidate
  helper loaded and its discovery runner parsed successfully.
- A clean local-feed consumer restored the exact NuGet archive, passed
  11 synthetic search and lookup cases with an uppercase input revision,
  and rejected a missing Records property.
- The separate native diagnostic executable passed 39 evidence, 54
  collector, 39 catalog-claim and 135 snapshot assertions. Four focused
  `RuntimePackages.test.py` promotion and recovery cases passed.

The receipt applies only to the listed artifact hashes. Adding the receipt
changes a Markdown input to the ZIP. The run used synthetic local state and
included no live authentication, tenant operations, private evidence,
release activity or hosted checks. It did not repeat the full installed
matrix, the browser callback harness or an end-to-end discovery run.
