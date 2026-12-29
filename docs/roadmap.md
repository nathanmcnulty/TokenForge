# TokenForge roadmap

The CLI and local MCP server can search published application evidence offline. Discovery runs in parallel and brings new evidence into exact-AppId review. The [operator handoff](HANDOFF.md) links the supported baseline and remaining acceptance work.

## Current scope and acceptance

| Area | Supported path | Acceptance evidence |
| --- | --- | --- |
| Catalog distribution | Linux x64 offline CLI and local MCP, with PowerShell, Python and .NET bindings for published lookups | [Installed package receipts](linux-installed-catalog-qualification.md) pin what was built and tested. |
| Evidence trust | Independent snapshot manifests, opt-in exact-lookup summaries and private audits | The [offline walkthrough](a2-catalog-mcp.md) covers check, lookup, a missing match and mismatch recovery. |
| Analyst review | [Pinned audit comparisons and review rounds](offline-catalog-review.md) with history for gaps, conflicts and stale observations | [Audit and comparison](discovery-coverage.md), [#322](https://github.com/nathanmcnulty/TokenForge/pull/322). |
| Retention | Private checksummed bundles and indexed restore receipts | [#323](https://github.com/nathanmcnulty/TokenForge/pull/323). The baseline NFS restore verified 44 files and reproduced the audit. |
| Live evidence | Separately scoped validation | The ShareMyLabs pilot confirmed 18 historical audience claims and identified two conflicts. Three registrations were unavailable. The seven-day consent query returned zero matching events. |
| Hosted compute | Local Linux verification. Hosted Actions require separate authorization. | Workflow declarations and earlier hosted receipts are historical or conditional. |

For each release candidate, qualify one exact installed Linux x64 artifact
set across the five supported interfaces. The gate covers manifest refusal, pagination, private-audit evidence
and operator recovery. Publication and other platforms have their own gates.

Review new retained evidence monthly when available. After three reviews,
use [aggregate review metrics](offline-catalog-review.md#aggregate-review-metrics)
to compare resolved fields, conflicts, and evidence age. Track actual time
spent separately before deciding whether a recurring live refresh is justified.

## December 2026 follow-up

The [operator guide](next-release.md) covers the Linux changes through #455.
The [priority review](catalog-disagreements.md#december-27-review-of-all-191-p1-names)
traces all 191 P1 names to the preserved source labels. The signed date
correction leaves three applications without discovery claims. Keep those
gaps open until an attributable public source supplies the missing evidence.
Use the [handoff](HANDOFF.md) for the recovery check and private restore limits.

## Shipped on main

| Milestone | Capability and evidence | Merged PR |
| --- | --- | --- |
| A1 | [Native catalog search and exact lookup](a1-catalog-search.md), with verified entries by default, explicit inclusion of non-verified entries, and provenance for each match. | [#167](https://github.com/nathanmcnulty/TokenForge/pull/167) |
| A2 | [Local stdio MCP](a2-catalog-mcp.md) exposes the same search and lookup with offline CLI/MCP parity. | [#170](https://github.com/nathanmcnulty/TokenForge/pull/170) |
| B1 | [Deterministic discovery coverage](discovery-coverage.md) accounts for pinned sources, overlap, review dispositions and evidence gaps. | [#166](https://github.com/nathanmcnulty/TokenForge/pull/166) |
| B2 | [Offline discovery replay](catalog-candidate-ingestion.md#hand-public-changes-to-candidate-review) emits additions, changed claims, and reopened cases with provenance. | [#169](https://github.com/nathanmcnulty/TokenForge/pull/169) |
| B3 | [Public discovery replay](b3-public-discovery-replay.md) checked three upstream source revisions on 2026-11-28. All matched the pin, yielding zero additions, changed claims or reopened cases. | [#172](https://github.com/nathanmcnulty/TokenForge/pull/172) |
| M3 | [Configured-client handoff](m3-cli-handoff.md) produces a credential-free MCP plan. The operator runs it in the local CLI, which handles credentials and validates the issued result. The receipt covers mocked identity responses. | [#173](https://github.com/nathanmcnulty/TokenForge/pull/173) |

At the milestone catalog pin `ec3d72d`, the published partitions held 5,500 distinct IDs, including 2,066 verified IDs with matching evidence. Ownership, observation outside the owner's tenant, and configured sign-in audience are distinct fields. The verified application records at that pin lacked configured audience. The total population of Microsoft-owned multi-tenant applications is unknown. [Original milestone plan](https://github.com/nathanmcnulty/TokenForge/blob/dd35fa3540eb53686f7679b646af9fb34b522992/docs/roadmap.md)

## M4 distribution qualifications

The [declared release-candidate support](native-releases.md) is **Linux x64 offline only**. The M4 receipts cover clean installation, offline catalog CLI, MCP stdio and parity, and the M3 handoff with mocked identity responses on these exact local candidates. Live authorization remains unqualified.

| Candidate | Qualification |
| --- | --- |
| Linux x64 at `5a682d3` | [Local package receipt](m4-linux-x64-qualification.md) and [independent byte-for-byte reproduction](m4-linux-x64-reproduction.md). [#175](https://github.com/nathanmcnulty/TokenForge/pull/175) and [#177](https://github.com/nathanmcnulty/TokenForge/pull/177) merged. |
| Windows x64 at `fe39376` | [Local qualification receipt](m4-windows-x64-qualification.md) for the tested Windows build. [#180](https://github.com/nathanmcnulty/TokenForge/pull/180) and the subsequent Python ZIP verification change [#181](https://github.com/nathanmcnulty/TokenForge/pull/181) merged. |

## Merged stabilization

- [#189](https://github.com/nathanmcnulty/TokenForge/pull/189) made the PowerShell CLI prefer SQLite for scope state ([#187](https://github.com/nathanmcnulty/TokenForge/issues/187)).
- [#190](https://github.com/nathanmcnulty/TokenForge/pull/190) made SQLite initialization atomic and added snapshot schema validation ([#185](https://github.com/nathanmcnulty/TokenForge/issues/185), [#186](https://github.com/nathanmcnulty/TokenForge/issues/186)).
- [#191](https://github.com/nathanmcnulty/TokenForge/pull/191) made weekly batch publication retryable ([#188](https://github.com/nathanmcnulty/TokenForge/issues/188)).

## Offline CLI and MCP reliability

[#203](https://github.com/nathanmcnulty/TokenForge/pull/203) distinguishes missing catalog inputs from malformed ones at MCP startup. [#204](https://github.com/nathanmcnulty/TokenForge/pull/204) aligns storage help entry points, and [#205](https://github.com/nathanmcnulty/TokenForge/pull/205) adds redacted snapshot recovery diagnostics. [#206](https://github.com/nathanmcnulty/TokenForge/pull/206) adds synthetic smoke for an extracted Linux package, and [#207](https://github.com/nathanmcnulty/TokenForge/pull/207) exposes it through the `OfflineCatalog` local validation preset.

## Completed offline catalog and discovery work

| Issue | Capability | Merged PR |
| --- | --- | --- |
| [#209](https://github.com/nathanmcnulty/TokenForge/issues/209) | v1 offline catalog contract and shared synthetic conformance cases | [#221](https://github.com/nathanmcnulty/TokenForge/pull/221) |
| [#210](https://github.com/nathanmcnulty/TokenForge/issues/210) | Field-level change explanations in public discovery replay | [#219](https://github.com/nathanmcnulty/TokenForge/pull/219) |
| [#211](https://github.com/nathanmcnulty/TokenForge/issues/211) | Private candidate intake from retained Entra and Sentinel gap reports | [#220](https://github.com/nathanmcnulty/TokenForge/pull/220) |
| [#212](https://github.com/nathanmcnulty/TokenForge/issues/212) | Read-only .NET catalog package for in-process queries | [#223](https://github.com/nathanmcnulty/TokenForge/pull/223) |
| [#213](https://github.com/nathanmcnulty/TokenForge/issues/213) | PowerShell published-catalog search and lookup | [#224](https://github.com/nathanmcnulty/TokenForge/pull/224) |
| [#214](https://github.com/nathanmcnulty/TokenForge/issues/214) | Python catalog bindings packaged as a wheel and source distribution | [#225](https://github.com/nathanmcnulty/TokenForge/pull/225) |
| [#215](https://github.com/nathanmcnulty/TokenForge/issues/215) | Deterministic private analyst backlog | [#222](https://github.com/nathanmcnulty/TokenForge/pull/222) |
| [#216](https://github.com/nathanmcnulty/TokenForge/issues/216) | Optional trusted manifest verification for the revision and all three snapshot files | [#226](https://github.com/nathanmcnulty/TokenForge/pull/226) |
| [#217](https://github.com/nathanmcnulty/TokenForge/issues/217) | Installed Linux x64 catalog qualification | [#227](https://github.com/nathanmcnulty/TokenForge/pull/227) |

PowerShell and Python use a separately supplied native executable and reload the snapshot for each call. The [December 12 installed Linux x64 receipt](linux-installed-catalog-qualification.md#2026-12-12-qualification-at-0da2a80ca4c93ff834f840150d579622f981bd6d) pins the native archive, PowerShell ZIP, Python wheel and NuGet package to `0da2a80ca4c93ff834f840150d579622f981bd6d`. Retained checks cover caller-labelled and trusted queries, tamper refusal, CLI/MCP pagination and scope batches, and installed NuGet v3 private-audit lookups and scope batches.

Tenant-derived reports and analyst backlog artifacts stay in private intake. Preserve the distinction between ownership, observed tenancy, and configured audience. Require a separate publication decision for public registries and a matching-host receipt for any additional platform.

## Historical scheduled directory-audit coverage

The nine completed scheduled runs from [December 2](https://github.com/nathanmcnulty/TokenForge/actions/runs/46928484272) through [December 10](https://github.com/nathanmcnulty/TokenForge/actions/runs/48596200756) reached terminal pages across all five sources against catalog pin `d897aae`. Their requested 48-hour windows covered November 30 16:46:23 UTC through December 10 16:43:15 UTC without gaps. Adjacent windows overlapped by at least 23 hours, 56 minutes, and 35 seconds. Directory provisioning returned rows in the December 2–4 runs and none in the December 5–10 runs. Provider retention remains unknown. Use the [scheduled rollout procedure](signin-review-provisioning-plan.md#scheduled-rollout) to check for gaps in future receipts.

## Open work

- **Qualify delegated grant and consent audit inputs.** The [offline replay](signin-directory-provisioning.md#replay-delegated-grant-and-consent-audits) accepts minimized, reviewed evidence and has synthetic coverage. Raw Graph and Sentinel export qualification remains pending approved retained provider samples that establish the exact client AppId, resource AppId and granted scopes.
- **Review a ROADtools proposal locally.** The [local proposal tool](roadtools-local-proposal.md) supports pinned preflight and diff review. A real proposal remains pending independent public evidence directly corroborating one exact app, resource and scope together, checked against a pinned ROADtools commit and catalog blob digest. Observed token scopes and claims derived from ROADtools are insufficient. Opening an upstream PR requires explicit authorization.
- [#151](https://github.com/nathanmcnulty/TokenForge/issues/151) is the standing exact-AppID review queue. The [next batch](appid-batch-review.md#select-the-issue-151-public-fallback-batch) remains pending the private numbered run locator and its matching catalog pin. Verified promotion requires direct lab service-principal readback identifying a Microsoft-owned application at that exact AppID. [The first tenant-first batch](issue-151-first-batch.md) produced zero verified promotions. A reviewed catalog update still follows the [publication procedure](catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update).
- [#116](https://github.com/nathanmcnulty/TokenForge/issues/116) closed on weekly CI scope after [#195](https://github.com/nathanmcnulty/TokenForge/pull/195) added frozen-selection artifact transport. [Live Graph and ARM assessment acceptance](goals/01-trustworthy-bounded-collector.md#incremental-assessment-acceptance-under-116) still needs the compatible private history and pinned current inputs, an approved supported session and explicit authorization. Outstanding evidence covers live stale and relevant-change selection, exact frozen resume after time or evidence changes, and a local digest check linking the retained selection to the reviewed export.

Use the smallest relevant local Linux checks and record the source revision, command, outcome and evidence gaps. Hosted runs, live tenant activity and additional platform runs require separate authorization.
