# Supported state after the bounded-collector handoff

The Goal1-only assignment in draft #121 is superseded by the merged Goal1–6 work. Do not restart that assignment. Use [offline-v1 convergence](../offline-v1-convergence.md) for exact backlog disposition and final acceptance, and the current contracts below for operation/review.

Supported qualification is **Linux x64 offline-v1, PowerShell 7.6+, .NET 10**, with Pester 6.2.0 for reproducible tests. Historical cross-platform implementations, live receipts and packages retain their original limits and versions. #106/#122 are merged and #98 is closed; they are retained baseline evidence, not a new task.

| Goal | Actual retained implementation | Acceptance and remaining gate |
| --- | --- | --- |
| 1 | [Bounded collector](../goal1-collector.md), durable intent/recovery, locks, offline status, [seven-file saved candidate](../goal1-export.md) | Offline tests, a dated [canary](../archive/goals/goal1-live-canary-completion.md) and the [VM cycle closeout](#vm-cycle-closed-under-115) cover the scoped operator workflow. |
| 2 | [Typed saved-evidence change reports](../goal2-change-reports.md) | [Offline receipt](../archive/goals/goal2-validation.md); no root-cause, authorization or API assurance inferred. |
| 3 | [Strict profiles and administrator workflows](../goal3-admin-workflows.md) plus public application-evidence lookup | [Offline administrator walkthrough](../walkthroughs/offline-admin.md) and dated canaries; fresh operator/live assurance remains separate. |
| 4 | [Bounded refresh](../goal4-bounded-refresh.md), deterministic completed-assessment queues, immutable selection generations, frozen resumes | [Offline acceptance](../goal4-offline-acceptance.md) and dated canary; Live incremental assessment coverage and reviewed publication remain separate from the closed #116 weekly CI scope. |
| 5 | [One closed callback experiment](../archive/goals/goal5-experiment-result.md) | Candidate rejected because it lost successful pairs; production policy unchanged. No new experiment or promotion is implied. |
| 6 | [Linux offline package readiness](../archive/goals/goal6-offline-readiness.md), later verifier/writer/recovery and inert transport checkpoints | [Current runtime packages](../runtime-package-qualification.md) are accepted history. [Single NO-GO packet](../archive/goals/goal6-canary-decision.md) governs hosted custody/distribution/signer/controller/service blockers; no gate flips or activation are authorized. |

[#114](https://github.com/nathanmcnulty/TokenForge/issues/114) closed for offline lookup and planning after the reviewed integration. The convergence receipt records the exact package and affected checks. Metadata hints and anonymous scope observations remain evidence without a token/consent/API guarantee.

#69 and #74 are explicitly parked outside this milestone. Preserve their immutable historical evidence and held drafts; unresolved passkey enrollment is not retried, imported, released or declared successful. Any later work needs its own scope/authority and must preserve action pins/runtime floors.

Merge and closures remain owner decisions after dot's review. Source publication for this integration grants no authentication, tenant mutation, scheduling, hosted settings/dispatch, release or operational publication authority.

## Operational backlog reconciliation

Status as of reviewed main `dd35fa3`. The retained local test comparison below used main `9340ef7301c7c574f2343f26be1e380ce13bffc6` on 2026-11-28. Receipts retain their original source and package identities.

### VM cycle closed under #115

The closeout credits real lock exclusion and exact frozen-cohort recovery after interruption at evidence, checkpoint and projection boundaries. It also credits measured cancellation, stale-inventory refusal, declared expiry, service-side revocation, same-account renewal, different-account refusal, safe stop after reboot, and metadata backup and reconstruction. The reboot evidence covers safe stop. Protected unattended session loading and recurring scheduling are separate. The closeout assigned reviewed publication and retry to #113, which has since closed. [Issue #115 and closeout](https://github.com/nathanmcnulty/TokenForge/issues/115), [VM runbook](../vm-operational-cycle.md)

### Incremental assessment acceptance under #116

| Criterion | Evidence and remaining work |
| --- | --- |
| Integrate the queue and preserve frozen selection | The merged Goal 4 implementation supersedes draft #120. It retains deterministic missing/stale/changed selection, immutable generation-bound snapshots and exact frozen resume. [Convergence](../offline-v1-convergence.md), [Goal 4 contract](../goal4-bounded-refresh.md) |
| Compiled package and queue/Weekly regressions | The retained local Linux x64 run passed 86 tests with zero fails or skips. It used the qualified package from `5a682d3373da08d2094ed837837934020116770c` and PowerShell 7.6.6 with Pester 6.2.0. `CiEvidenceQueue` (24), `CiWeekly` (35), `NativeWeekly` (7) and `WeeklyCli` (20) match the test bytes on reviewed main. There were no changes under `native/`, `src/` or `scripts/` between package source and reviewed main. The [Linux receipt](../m4-linux-x64-qualification.md) identifies the archive. The retained local result at `/tmp/tokenforge-116-reconcile.RvKOFT/results.json` has SHA-256 `79246fa34b68c2b70977d3b8f134de3d58a0493240f09b90d0b71a4fa5a3d0a0`. |
| Real completed Graph and ARM assessments | Historical source `9c02b2af51b1c02cbb0ef62aeac55c15f2caf362` demonstrated both fixed GETs, one durable stop/resume, a missing-only follow-up and all-fresh no-work. Stale and relevant-change selection were covered offline. Later rebuilt packages have their own offline qualification. [Historical acceptance credited in PR #129](https://github.com/nathanmcnulty/TokenForge/blob/d892d931150c7b28ee28af7520d1ba6596a70a53/docs/sole-administrator-publication-operator.md#retained-acceptance-credited-without-rerunning) |
| Immutable selection through real transport and publication | PR #129 retains and verifies the private selection bytes during local publication and recovery tests. Merged PR #184 verifies the frozen selection before weekly assessment export. End-to-end evidence for the same retained selection through reviewed publication and recovery is still outstanding. [#184](https://github.com/nathanmcnulty/TokenForge/pull/184), [offline publisher qualification](https://github.com/nathanmcnulty/TokenForge/blob/d892d931150c7b28ee28af7520d1ba6596a70a53/docs/sole-administrator-publication-validation.md#issue-reconciliation) |

[#116](https://github.com/nathanmcnulty/TokenForge/issues/116) closed on weekly CI scope after [#195](https://github.com/nathanmcnulty/TokenForge/pull/195) added frozen-selection artifact transport. The latest qualification used retained receipts for both fixed reads, durable stop/resume, a missing-only follow-up and all-fresh no-work. Local assessment tooling is available. Qualification made no new Graph or ARM reads because compatible assessment history, pinned current inputs and an approved supported session were unavailable. Remaining evidence covers live stale and relevant-change selection, exact frozen resume after time or evidence changes, and a local digest check linking the retained selection to the reviewed export. Keep the selection and evidence receipt in private custody for any subsequent publication or retry.

#### Operator checklist for the outstanding live qualification

- **Match the baseline.** Start with the original completed Graph and ARM refresh history from source `9c02b2af51b1c02cbb0ef62aeac55c15f2caf362` (compilation `6c053524510a3c4aaf9e372b927079c754db47f0`). Verify its private receipt, original dates and references, exact account/tenant, request identity and context against the current inputs. Use a reviewed Linux x64 package with matching module/scripts, source and compilation pins, archive and manifest hashes, and executable and credential DLL hashes. The #128 rebuild and M4 receipts establish their own offline scope. The M4 runtime has since diverged from main.
- **Stage and inspect each case offline.** In private custody, pin the current catalog revision and file bytes, approved strict profile and named requirements, current complete inventory, typed evidence snapshot, original history, policy and evaluation time. Use `Get-TokenForgeRefreshPlan` to inspect exact selected requests, deferrals and reuse origins. For stale coverage, require compatible successful observations past their policy freshness windows with the request dependencies unchanged (`OverdueRefresh`). For relevant-change coverage, require a pinned before/after change to a dependency used by each claimed request that invalidates its prior reusable evidence (`ToolCriticalRelevantChange` for tool-critical requests). Missing history, edited dates, display-name changes and synthetic drift do not qualify. Cover each claimed Graph/ARM case with the smallest exact set and record any uncovered case. [Refresh input and history contract](../goal4-bounded-refresh.md#offline-commands-and-operator-boundary)
- **Approve scope and preserve resume.** Before any acquisition, approve the exact account/tenant and client, resource, protocol and callback bindings, the supplied supported session and deadline, bootstrap identity check and the fixed `GraphMeV1` and `ArmSubscriptionsV1` GETs (explicit ARM `user_impersonation`), plus aggregate issuance, HTTP and time limits across stop and resume. Allow a supervised stop at a durable boundary with selected work pending. After time or separately saved evidence changes, resume the same frozen plan in the same stable private account directory with the remaining allowance. Compare exact plan ID, selection bytes/digest, ordered request identities and journal charges before and after resume. Preserve completed observations and record the actual endpoint outcome separately from issuance. Stop on missing or mismatched pins, stale inventory, expired session, unexpected interaction or consent, exceeded scope or budget, or uncertain consumption. Preserve the journal for review. Any inventory refresh, renewal or supported read-only recovery needs its own approval. [Assessment procedure](../administrator-assessment.md)
- **Bind the reviewed local export.** Validate the retained selection against the frozen plan and check that the original evidence receipt accounts for the exact candidate changes. Have an independent reviewer recompute and record the selection, evidence receipt and review report SHA-256 values alongside the plan ID, candidate commit, expected parent and public file digests. Stop on missing provenance, changed bytes or a digest mismatch. Keep these inputs and the review in private custody for any separately authorized publication or retry. [Local catalog review procedure](../catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update)

The local `origin/discovery-data` ref at `d897aaee88f294969514a137b374a8b9f281eae4` contains the three public catalog blobs and can be considered for an input pin. Its current remote status and compatibility with the private assessment inputs remain unverified. Proceed only after the operator supplies and verifies compatible private history, the pinned current input set and session approval. Offline planning and digest checks support readiness only. Record live qualification separately for the exact requests actually observed.

### Reviewed publication decision under #113

**Publish reviewed catalog exports to the public `discovery-data` branch.**
The [manual publisher](../catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update)
binds the exact public Git commit, file digests and expected parent to the
local review report. It reuses the operator's existing Git access. The
independent review and supporting evidence stay in local custody.

The public split catalog is the scope of this decision. The private-only
publisher in [Draft PR #129](https://github.com/nathanmcnulty/TokenForge/pull/129)
and the [strict hosted deployment](../archive/goals/goal6-deployment-trust-decision.md)
retain their original boundaries. The
[historical hosted compatibility receipt](../publication-acceptance.md#accepted-result-and-retained-limitations)
covers the earlier seven-file artifact and synthetic transport. It is
separate from this public catalog path.

[#113](https://github.com/nathanmcnulty/TokenForge/issues/113) closed after an independent reviewer reproduced the candidate's review digest and checked the exact AppId attribution. The authorized publication advanced `discovery-data` to [`3136409`](https://github.com/nathanmcnulty/TokenForge/commit/313640904258ebeacfbb94c9cc8756a0f205be77), read back the exact commit, and returned `AlreadyPublished` on retry with the retained inputs. [PR #183](https://github.com/nathanmcnulty/TokenForge/pull/183) merged the publisher. The published change was a pending-record attribution update. A live receipt tying a reviewed export to a frozen assessment remains outstanding.
