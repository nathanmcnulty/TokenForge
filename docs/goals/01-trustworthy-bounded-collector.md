# Supported state after the bounded-collector handoff

The Goal1-only assignment in draft #121 is superseded by the merged Goal1–6 work. Do not restart that assignment. Use [offline-v1 convergence](../offline-v1-convergence.md) for exact backlog disposition and final acceptance, and the current contracts below for operation/review.

Supported qualification is **Linux x64 offline-v1, PowerShell 7.6+, .NET 10**, with Pester 6.2.0 for reproducible tests. Historical cross-platform implementations, live receipts and packages retain their original limits and versions. #106/#122 are merged and #98 is closed; they are retained baseline evidence, not a new task.

| Goal | Actual retained implementation | Acceptance and remaining gate |
| --- | --- | --- |
| 1 | [Bounded collector](../goal1-collector.md), durable intent/recovery, locks, offline status, [seven-file saved candidate](../goal1-export.md) | Offline tests, a dated [canary](../goal1-live-canary-completion.md) and the [VM cycle closeout](#vm-cycle-closed-under-115) cover the scoped operator workflow. |
| 2 | [Typed saved-evidence change reports](../goal2-change-reports.md) | [Offline receipt](../goal2-validation.md); no root-cause, authorization or API assurance inferred. |
| 3 | [Strict profiles and administrator workflows](../goal3-admin-workflows.md) plus public application-evidence lookup | [Offline administrator walkthrough](../walkthroughs/offline-admin.md) and dated canaries; fresh operator/live assurance remains separate. |
| 4 | [Bounded refresh](../goal4-bounded-refresh.md), deterministic completed-assessment queues, immutable selection generations, frozen resumes | [Offline acceptance](../goal4-offline-acceptance.md) and dated canary; real incremental coverage/transport/reviewed-publication acceptance remains open under #116. |
| 5 | [One closed callback experiment](../goal5-experiment-result.md) | Candidate rejected because it lost successful pairs; production policy unchanged. No new experiment or promotion is implied. |
| 6 | [Linux offline package readiness](../goal6-offline-readiness.md), later verifier/writer/recovery and inert transport checkpoints | [Current runtime packages](../runtime-package-qualification.md) are accepted history. [Single NO-GO packet](../goal6-canary-decision.md) governs hosted custody/distribution/signer/controller/service blockers; no gate flips or activation are authorized. |

#114 can close only after the final compiled Linux package and affected lookup/planning tests pass and this integration is reviewed/merged; the convergence receipt records that decision. Metadata hints and anonymous scope observations remain evidence without a token/consent/API guarantee.

#69 and #74 are explicitly parked outside this milestone. Preserve their immutable historical evidence and held drafts; unresolved passkey enrollment is not retried, imported, released or declared successful. Any later work needs its own scope/authority and must preserve action pins/runtime floors.

Merge and closures remain owner decisions after dot's review. Source publication for this integration grants no authentication, tenant mutation, scheduling, hosted settings/dispatch, release or operational publication authority.

## Operational backlog reconciliation

Reviewed on 2026-11-28 against main `9340ef7301c7c574f2343f26be1e380ce13bffc6`. The results below retain their original source and package identities.

### VM cycle closed under #115

The closeout credits real lock exclusion and exact frozen-cohort recovery after interruption at evidence, checkpoint and projection boundaries. It also credits measured cancellation, stale-inventory refusal, declared expiry, service-side revocation, same-account renewal, different-account refusal, safe stop after reboot, and metadata backup and reconstruction. The reboot evidence covers safe stop. Protected unattended session loading and recurring scheduling are separate. The closeout assigns the remaining production publication and retry acceptance to #113. [Issue #115 and closeout](https://github.com/nathanmcnulty/TokenForge/issues/115), [VM runbook](../vm-operational-cycle.md)

### Incremental assessment acceptance under #116

| Criterion | Evidence and remaining work |
| --- | --- |
| Integrate the queue and preserve frozen selection | The merged Goal 4 implementation supersedes draft #120. It retains deterministic missing/stale/changed selection, immutable generation-bound snapshots and exact frozen resume. [Convergence](../offline-v1-convergence.md), [Goal 4 contract](../goal4-bounded-refresh.md) |
| Compiled package and queue/Weekly regressions | The retained local Linux x64 run passed 86 tests with zero fails or skips. It used the qualified package from `5a682d3373da08d2094ed837837934020116770c` and PowerShell 7.6.6 with Pester 6.2.0. `CiEvidenceQueue` (24), `CiWeekly` (35), `NativeWeekly` (7) and `WeeklyCli` (20) match the test bytes on reviewed main. There were no changes under `native/`, `src/` or `scripts/` between package source and reviewed main. The [Linux receipt](../m4-linux-x64-qualification.md) identifies the archive. The retained local result at `/tmp/tokenforge-116-reconcile.RvKOFT/results.json` has SHA-256 `79246fa34b68c2b70977d3b8f134de3d58a0493240f09b90d0b71a4fa5a3d0a0`. |
| Real completed Graph and ARM assessments | Historical source `9c02b2af51b1c02cbb0ef62aeac55c15f2caf362` demonstrated both fixed GETs, one durable stop/resume, a missing-only follow-up and all-fresh no-work. Stale and relevant-change selection were covered offline. Later rebuilt packages have their own offline qualification. [Historical acceptance credited in PR #129](https://github.com/nathanmcnulty/TokenForge/blob/d892d931150c7b28ee28af7520d1ba6596a70a53/docs/sole-administrator-publication-operator.md#retained-acceptance-credited-without-rerunning) |
| Immutable selection through real transport and publication | PR #129 retains and verifies the private selection bytes during local publication and recovery tests. Operational transport and reviewed publication on the same retained selection remain unproven and depend on #113. [Offline publisher qualification](https://github.com/nathanmcnulty/TokenForge/blob/d892d931150c7b28ee28af7520d1ba6596a70a53/docs/sole-administrator-publication-validation.md#issue-reconciliation) |

Keep [#116](https://github.com/nathanmcnulty/TokenForge/issues/116) open for the missing live stale/relevant-change cycle and for end-to-end evidence continuity. If separately authorized, use one bounded cohort covering the existing fixed Graph and ARM checks. Credit matching retained receipts for cases already proven, record completed operation receipts for any newly selected cells, assert the frozen plan and selection bytes survive a stop/resume across time or changed evidence, and confirm zero requests at the all-fresh boundary. The public catalog publisher does not carry private selection snapshots. For this public deployment, the corresponding acceptance check is to verify the retained selection digest locally against the reviewed export and through publication recovery without recollection.

### Reviewed publication decision under #113

**Publish reviewed catalog exports to the public `discovery-data` branch.**
The [manual publisher](../catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update)
binds the exact public Git commit, file digests and expected parent to the
local review report. It reuses the operator's existing Git access. The
independent review and supporting evidence stay in local custody.

The public split catalog is the scope of this decision. The private-only
publisher in [Draft PR #129](https://github.com/nathanmcnulty/TokenForge/pull/129)
and the [strict hosted deployment](../goal6-deployment-trust-decision.md)
retain their original boundaries. The
[historical hosted compatibility receipt](../publication-acceptance.md#accepted-result-and-retained-limitations)
covers the earlier seven-file artifact and synthetic transport. It is
separate from this public catalog path.

Keep [#113](https://github.com/nathanmcnulty/TokenForge/issues/113) open for
the first independently reviewed public candidate, actual GitHub write and
ref readback. Local tests cover an exact update, stale-parent rejection, a
competing update after the initial read, a lost push acknowledgement, and
repeat invocation against a disposable bare Git remote. Production
verification uses the next meaningful reviewed catalog diff.
