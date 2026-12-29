# Historical validation receipts

For **current** support and open gates, use the [roadmap](../roadmap.md#current-scope-and-acceptance)
and [operator handoff](../HANDOFF.md). For a new check, follow [local validation](../local-validation.md).

Everything below records a past run or review. Match the source revision,
artifact digest, platform and input pins inside the receipt before using a
result. A pass applies only to that combination. A past hosted run, live
trial or platform qualification grants no permission to repeat it.

## Catalog and distribution

| Question | Historical records |
| --- | --- |
| What did the first catalog clients prove? | [A1 CLI receipt](../a1-catalog-search.md#receipt), [A2 stdio receipt](../a2-catalog-mcp.md#local-validation-receipt), [extracted smoke](../a2-catalog-mcp.md#extracted-package-smoke) |
| Which exact builds were exercised? | [Installed Linux x64 catalog checks by revision](../linux-installed-catalog-qualification.md), [integration at 9e8a4e3](../linux-x64-integration-9e8a4e3.md), [runtime packages](../runtime-package-qualification.md) |
| What was reproduced? | [M4 Linux x64](../m4-linux-x64-qualification.md), [independent reproduction](../m4-linux-x64-reproduction.md), [M4 Windows x64](../m4-windows-x64-qualification.md) |
| What evidence was reviewed? | [B3 replay](../b3-public-discovery-replay.md), [publication acceptance](../publication-acceptance.md), [M3 handoff](../m3-cli-handoff.md), [offline benchmark](../offline-catalog-benchmark.md) |

## Earlier reports

- [Runtime baseline](../runtime-baseline-validation.md), [Pester 6](../pester-6-validation.md), [offline convergence](../offline-v1-convergence.md) and [weekly CI history](weekly-ci.md)
- [Live validation](../live-validation.md), [inventory](../inventory-validation.md), [customer workflows](../customer-workflow-validation.md), [administrator assessment](../administrator-assessment-validation.md) and [native authentication](../native-authentication-validation.md)
- [Collector](../archive/goals/goal1-offline-validation.md), [first attempt](../archive/goals/goal1-live-canary-attempt.md), [second attempt](../archive/goals/goal1-live-canary-attempt2.md) and [completion](../archive/goals/goal1-live-canary-completion.md)
- [Change reports](../archive/goals/goal2-validation.md), [administrator checks](../archive/goals/goal3-validation.md), [first canary](../archive/goals/goal3-live-canary.md) and [second canary](../archive/goals/goal3-live-canary2.md)
- [Bounded refresh](../goal4-offline-acceptance.md), [canary](../goal4-live-canary.md), [experiment result](../archive/goals/goal5-experiment-result.md) and [consolidated offline checks](../archive/goals/goal6-consolidated-offline.md)
- [PR 106 review](../pr106-dot-final-review.md), [follow-up](../pr106-review-followup.md) and [runtime identity correction](../pr128-runtime-identity-correction.md)

## Original JSON records

The links below pin the repository inventory at `c3eb554de56c7c740dc69ca4cda56ea5a01bcc14`.
This identifies the archive snapshot. Each record has its own test context.
Packages carry only a subset of the JSON. To read any entry offline, use
the linked filename under `docs/` in a checkout of that revision.

### Catalog, discovery and public health

- [application-metadata-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/application-metadata-validation-2026-10-04.json)
- [catalog-upstream-check-2026-11-24.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/catalog-upstream-check-2026-11-24.json)
- [discovery-coverage-issue-151.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/discovery-coverage-issue-151.json)
- [discovery-source-claims-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/discovery-source-claims-validation-2026-10-13.json)
- [first-party-inventory-v1-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/first-party-inventory-v1-validation.json)
- [inventory-database-review-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/inventory-database-review-validation.json)
- [microsoftapps-adapter-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/microsoftapps-adapter-validation.json)
- [public-health-manual-trial-receipt-20261025.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/public-health-manual-trial-receipt-20261025.json)
- [public-health-manual-trial-result.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/public-health-manual-trial-result.json)
- [public-health-microsoftapps-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/public-health-microsoftapps-validation.json)
- [public-metadata-health-finishing-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/public-metadata-health-finishing-validation.json)
- [public-metadata-health-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/public-metadata-health-validation.json)
- [publication-acceptance-results.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/publication-acceptance-results.json)
- [research-catalog-validation-2026-10-06.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/research-catalog-validation-2026-10-06.json)
- [research-cohort-validation-2026-10-07.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/research-cohort-validation-2026-10-07.json)
- [routine-public-catalog-refresh-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/routine-public-catalog-refresh-validation.json)
- [sqlite-catalog-validation-2026-10-07.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/sqlite-catalog-validation-2026-10-07.json)
- [sqlite-flow-validation-2026-10-06.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/sqlite-flow-validation-2026-10-06.json)
- [sqlite-report-adapter-validation-2026-10-16.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/sqlite-report-adapter-validation-2026-10-16.json)
- [sqlite-scope-validation-2026-10-07.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/sqlite-scope-validation-2026-10-07.json)

### Runtime, packaging and weekly reports

- [native-research-coverage-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-research-coverage-validation-2026-10-13.json)
- [native-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-validation-2026-10-04.json)
- [native-weekly-report-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-weekly-report-validation-2026-10-13.json)
- [offline-v1-convergence-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/offline-v1-convergence-validation.json)
- [pester-6-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/pester-6-validation.json)
- [pr106-review-followup.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/pr106-review-followup.json)
- [pr123-correction-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/pr123-correction-validation.json)
- [runtime-baseline-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/runtime-baseline-validation.json)
- [runtime-package-qualification.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/runtime-package-qualification.json)
- [weekly-catalog-cycle-2026-10-07.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/weekly-catalog-cycle-2026-10-07.json)
- [weekly-catalog-cycle-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/weekly-catalog-cycle-2026-10-13.json)
- [weekly-ci-validation-2026-10-07.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/weekly-ci-validation-2026-10-07.json)
- [weekly-usage-observation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/weekly-usage-observation-2026-10-13.json)

### Collector, change reports and refresh

- [goal1-live-canary-attempt.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal1-live-canary-attempt.json)
- [goal1-live-canary-attempt2.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal1-live-canary-attempt2.json)
- [goal1-live-canary-completion.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal1-live-canary-completion.json)
- [goal1-offline-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal1-offline-validation.json)
- [goal2-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal2-validation.json)
- [goal3-live-canary.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal3-live-canary.json)
- [goal3-live-canary2.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal3-live-canary2.json)
- [goal3-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal3-validation.json)
- [goal4-live-canary.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal4-live-canary.json)
- [goal4-offline-acceptance.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal4-offline-acceptance.json)
- [goal5-experiment-result.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal5-experiment-result.json)

### Offline publication research

- [goal6-attestation-verifier-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-attestation-verifier-validation.json)
- [goal6-canonical-zip-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-canonical-zip-validation.json)
- [goal6-consolidated-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-consolidated-validation.json)
- [goal6-inert-activation-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-inert-activation-validation.json)
- [goal6-local-tls-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-local-tls-validation.json)
- [goal6-offline-provenance.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-offline-provenance.json)
- [goal6-offline-transaction-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-offline-transaction-validation.json)
- [goal6-offline-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-offline-validation.json)
- [goal6-producer-zip-design-review.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-producer-zip-design-review.json)
- [goal6-publication-adapter-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-publication-adapter-validation.json)
- [goal6-publication-writer-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-publication-writer-validation.json)
- [goal6-sealer-followup-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-sealer-followup-validation.json)
- [goal6-sealer-validation.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/goal6-sealer-validation.json)

### Native accounts, planning and recovery

- [native-authentication-hosted-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-authentication-hosted-validation-2026-10-13.json)
- [native-authentication-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-authentication-validation-2026-10-13.json)
- [native-backup-publication-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-backup-publication-validation-2026-10-11.json)
- [native-browser-cli-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-browser-cli-validation-2026-10-11.json)
- [native-forget-key-validation-2026-10-10.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-forget-key-validation-2026-10-10.json)
- [native-fresh-acquisition-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-fresh-acquisition-validation-2026-10-11.json)
- [native-logout-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-logout-validation-2026-10-11.json)
- [native-maintenance-backup-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-maintenance-backup-validation-2026-10-11.json)
- [native-maintenance-recovery-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-maintenance-recovery-validation-2026-10-13.json)
- [native-memory-passkey-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-memory-passkey-validation-2026-10-13.json)
- [native-oauth-validation-2026-10-08.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-oauth-validation-2026-10-08.json)
- [native-passkey-recovery-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-passkey-recovery-validation-2026-10-13.json)
- [native-profile-browser-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-profile-browser-validation-2026-10-11.json)
- [native-profile-lifecycle-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-profile-lifecycle-validation-2026-10-11.json)
- [native-profile-os-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-profile-os-validation-2026-10-11.json)
- [native-profile-passkey-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-profile-passkey-validation-2026-10-13.json)
- [native-profile-validation-2026-10-10.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-profile-validation-2026-10-10.json)
- [native-request-planning-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-request-planning-validation-2026-10-11.json)
- [native-scope-planning-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-scope-planning-validation-2026-10-11.json)
- [native-software-passkey-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-software-passkey-validation-2026-10-11.json)
- [native-token-policy-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-token-policy-validation-2026-10-11.json)
- [native-vault-inspection-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/native-vault-inspection-validation-2026-10-11.json)

### Sessions, profiles and storage

- [browser-service-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/browser-service-validation-2026-10-11.json)
- [browser-validation-2026-10-03.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/browser-validation-2026-10-03.json)
- [live-validation-2026-10-02.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/live-validation-2026-10-02.json)
- [os-vault-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/os-vault-validation-2026-10-04.json)
- [passkey-adapter-validation-2026-10-13.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/passkey-adapter-validation-2026-10-13.json)
- [passkey-validation-2026-10-03.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/passkey-validation-2026-10-03.json)
- [preconsent-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/preconsent-validation-2026-10-04.json)
- [private-file-publication-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/private-file-publication-validation-2026-10-11.json)
- [private-maintenance-validation-2026-10-07.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/private-maintenance-validation-2026-10-07.json)
- [profile-core-validation-2026-10-10.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/profile-core-validation-2026-10-10.json)
- [profile-workflow-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/profile-workflow-validation-2026-10-04.json)
- [scope-workflow-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/scope-workflow-validation-2026-10-04.json)
- [session-validation-2026-10-03.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/session-validation-2026-10-03.json)
- [signin-sweep-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/signin-sweep-validation-2026-10-04.json)
- [timestamp-policy-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/timestamp-policy-validation-2026-10-11.json)
- [vault-core-validation-2026-10-08.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/vault-core-validation-2026-10-08.json)
- [vault-file-validation-2026-10-10.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/vault-file-validation-2026-10-10.json)
- [vault-record-validation-2026-10-11.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/vault-record-validation-2026-10-11.json)
- [vault-validation-2026-10-04.json](https://github.com/nathanmcnulty/TokenForge/blob/c3eb554de56c7c740dc69ca4cda56ea5a01bcc14/docs/vault-validation-2026-10-04.json)
