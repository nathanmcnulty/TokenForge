# TokenForge roadmap

The CLI and local MCP server can search published application evidence offline. Discovery runs in parallel and brings new evidence into exact-AppId review. This status reflects reviewed main `dd35fa3`. The [operator handoff](HANDOFF.md) links the supported baseline and remaining acceptance work.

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

## Open work

- [#151](https://github.com/nathanmcnulty/TokenForge/issues/151) remains open for candidate review. The [local exact-AppId queue](appid-batch-review.md) shipped in [#182](https://github.com/nathanmcnulty/TokenForge/pull/182). Verified promotion requires evidence of Microsoft ownership for the exact AppId.
- [#116](https://github.com/nathanmcnulty/TokenForge/issues/116) remains open for live stale and relevant-change receipts across Graph and ARM, exact frozen resume after time or evidence changes, and verification that the reviewed local export matches the retained selection. [#184](https://github.com/nathanmcnulty/TokenForge/pull/184) added the pre-export integrity check. See the [acceptance breakdown](goals/01-trustworthy-bounded-collector.md#incremental-assessment-acceptance-under-116).
- The public stabilization PRs have been reviewed and remain unmerged. SQLite snapshot constraints and atomic initialization are tracked in [#185](https://github.com/nathanmcnulty/TokenForge/issues/185) and [#186](https://github.com/nathanmcnulty/TokenForge/issues/186), with draft [#190](https://github.com/nathanmcnulty/TokenForge/pull/190). SQLite-first PowerShell scope state is tracked in [#187](https://github.com/nathanmcnulty/TokenForge/issues/187), with draft [#189](https://github.com/nathanmcnulty/TokenForge/pull/189). Weekly publication recovery is tracked in [#188](https://github.com/nathanmcnulty/TokenForge/issues/188), with draft [#191](https://github.com/nathanmcnulty/TokenForge/pull/191).

Use the smallest relevant local Linux checks and record the source revision, command, outcome and evidence gaps. Hosted runs, live tenant activity and additional platform runs require separate authorization.
