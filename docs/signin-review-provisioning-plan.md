# TokenForge manual sign-in review provisioning

The sign-in and combined modes use the same manual workflow path. Hosted dispatch requires specific authorization. The initial activation replaced only the claim-proof workflow at its proved path with the tested split-job template. The initial activation was manual-only; see the schedule rollout below. It scans the preceding 30 days of the four supported beta sign-in categories and uses exact v1.0 service-principal candidate enrichment. The attended directory provisioner and its v1.0 AppId parser are separate sources. The completed initial hosted run excluded directory provisioning.

## Scope and order

1. Record the current repository rules, environments, actions state and exact main and catalog refs. The source inspection found no workflow that writes directly to main. Discovery writes only `refs/heads/discovery-data`. The release workflow uses an exact main commit for release artifacts and tags. Read back the ruleset match conditions and confirm these paths before enforcing anything. Any integration that expects direct pushes to main has to move to a normal PR first.
2. Add one active branch ruleset named `TokenForge main PR only` with include `refs/heads/main`, no exclusions, and no bypass actors. Enable **Require a pull request before merging** with zero approving reviews and no extra review requirements. Preserve existing permitted merge methods. Enable **Block force pushes** and **Restrict deletions**. Add no other rule. Verify literal scope, normal PR merge, no bypass, and that the rule excludes `discovery-data` and release tags. Leave the GitHub Actions and repository-wide OIDC settings as they were. [GitHub rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
3. Verify `entra-audit` allows one literal main branch and no tags. Store only the exact staged tenant and application identifiers as environment secrets `TOKENFORGE_AUDIT_TENANT_ID` and `TOKENFORGE_AUDIT_CLIENT_ID`. Confirm the exact self-repo ID `1402673320`, repository owner ID `6653432`, and source path `.github/workflows/signin-review-candidates.yml`. The reader verifies these claims again before exchanging the GitHub assertion. The reader job has `contents: read` and `id-token: write`.
4. Create one dedicated `entra-audit-issue` environment with exactly one literal main branch rule, no tags or wildcard. Generate a fresh native age X25519 pair for this production handoff. Keep the private identity only in `TOKENFORGE_AGE_IDENTITY` in the writer environment. Configure the public recipient as `TOKENFORGE_AGE_RECIPIENT`. The writer job has `issues: write` only. It fetches the exact reviewed code anonymously from the public repository and consumes fixed-length ciphertext from its sole upstream job.
5. Have the repository owner reserve one issue in `nathanmcnulty/TokenForge`. Its initial body is exactly `<!-- tokenforge-signin-review:v3 -->`. Set `TOKENFORGE_SIGNIN_REVIEW_ISSUE` and `TOKENFORGE_SIGNIN_REVIEW_ISSUE_NODE` as writer environment variables after verifying the exact issue number, node ID, and owner. Reserve the issue body for this writer. Workflow concurrency serializes this writer's runs. Other automations and manual body edits must stay out of the queue.
6. Create exactly one federated identity credential on the staged single-tenant app. Use name `tokenforge-entra-audit-main`, issuer `https://token.actions.githubusercontent.com`, subject `repo:nathanmcnulty@6653432/TokenForge@1402673320:environment:entra-audit`, and sole audience `api://AzureADTokenExchange`. These strings match the [claim proof](https://github.com/nathanmcnulty/TokenForge/actions/runs/45285959655). Keep the separate synthetic proof environment out of the trust. The FIC binds the environment. The environment branch rule and reviewed workflow code bind main and the exact workflow path. [Microsoft Entra federated trust](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust)
7. After separate authorization, assign exactly the two Microsoft Graph application roles to the staged principal. Use Graph resource app ID `00000003-0000-0000-c000-000000000000`. The roles are `AuditLog.Read.All` (`b0afded3-3588-46d8-8b3d-9842eff778da`) and `Application.Read.All` (`9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30`). Read back exactly these declarations and exactly these two effective app-role assignments. Check the sole credential is the exact FIC and the app has zero passwords, certificates, redirects, delegated grants or directory roles. [Microsoft Graph permissions](https://learn.microsoft.com/en-us/graph/permissions-reference#applicationreadall)
8. Merge the exact independently reviewed activation through the main PR rule. An explicitly authorized first dispatch must use exact main with the expected catalog pin. Reverify all scopes and workflow bytes before dispatch. Review the result manually before designing any schedule. A partial, failed, or throttled collection produces no handoff and emits only a fixed public failure message. Completed collection can add normalized AppIds and fixed source, account-class and publisher-verification labels to the reserved issue. Provider retention remains unknown. [GitHub synthetic handoff proof](https://github.com/nathanmcnulty/TokenForge/actions/runs/45292190000)

## Rollback

Disable this workflow and cancel its active run. Remove only the newly added FIC and the two exact assignments on the staged workload. Recheck that no matching trust or effective assignment remains. Previously issued access tokens can remain usable until expiry, so do not treat removal as instant token invalidation. Remove the writer identity, recipient and reader environment configuration created for this rollout. Preserve the app registration and review issue as evidence. Restore the claim-only workflow through a reviewed PR. If rollback also targets branch rules, remove only this recorded ruleset after restoring the source; re-read other active rules, environments, refs, and access. Leave the catalog branch, unrelated trust relationships, release configuration and proof history intact.

## Separately reviewed directory provisioning follow-up

The directory follow-up stages adjacent UTC-day collection of successful v1.0 **Add service principal** events. The sign-in option still calls `collect` and `issue`. Combined mode calls `collect-directory` and `issue-directory` on the same manual workflow. Both jobs use the same mode. A live dispatch requires separate authorization. Before activating or dispatching it, verify that the existing two granted roles, protected branch, both environments, and the reserved issue are unchanged. No new roles or settings are required for this source change. Its encrypted handoff requires every expected UTC-day segment to reach a terminal page and revalidates the exact segment bounds on the writer. The encrypted coverage records unresolved-row counts without ever substituting object or initiator IDs. It checks both catalog partitions and tags each candidate as sign-in, provisioning, or both. The public issue preserves the exact existing candidate lines and adds only eligible new AppIds with fixed labels. The writer verifies the configured issue number, node ID, and creator before writing. Provider retention and missing AppId coverage remain unknown. Unresolved counts refer to returned rows. Candidate AppIds are deduplicated across windows, pages, and sources. A failed directory page or window suppresses the whole handoff in directory mode. In sign-in labels, **sign-in** means the AppId was observed in a sign-in event, which may have failed. It establishes neither Microsoft ownership nor user or admin consent. Publisher labels come only from the separate exact service-principal lookup and do not establish Microsoft ownership.

### One-time hosted directory validation

The manual workflow defaults to `sign-in`. After review, merge and coordination of the intended run, choose `directory-validation` on exact `main` to run only the validation job. It uses the existing `entra-audit` workload and only the Graph v1.0 directory-audit endpoint. Its fixed window is 2026-11-24 01:00–02:00 UTC with a five-page cap and a ten-minute job timeout. The reader requires a terminal traversal and at least one canonical target AppId in the pinned catalog. Public output is a fixed pass or incomplete message. Provider retention remains unknown. The validation mode has no issue writer, handoff, artifact or schedule.

### Combined review

The manual workflow offers `sign-in-and-directory` on exact `main` and keeps `sign-in` as the default. The reader fetches the current `discovery-data` commit from the public TokenForge repository and validates both partitions before Entra authentication. The issue job independently resolves that branch before processing the handoff. If its commit differs from the reader’s encrypted catalog identity, the writer exits before accessing the issue. A later authorized run uses the newer catalog without a workflow change. The run summary records the catalog commit and coverage for a shared 30-day UTC interval across interactive user, non-interactive user, service principal, and managed identity sign-ins and successful service-principal provisioning. Here, provisioning is the Entra directory-audit activity **Add service principal**. The Microsoft Graph list APIs have tenant-dependent retention. [Microsoft Graph sign-in categories](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta) · [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) · [Service principal creation audit events](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-view-service-principal-creation-with-audit-log-properties)

The summary distinguishes terminal, empty, unresolved AppId, incomplete and unattempted slices. The collector log includes a JSON coverage receipt with the catalog commit, requested interval and counts of those window statuses per source. It contains no event counts, raw rows, AppIds, continuation links or tenant identifiers. A terminal empty slice leaves activity and provider retention unknown. A failed window records a numeric HTTP status when available. The reader continues through other windows after a window-specific failure and stops probing a source after a credential denial. An incomplete traversal prevents an issue update. Once all windows are terminal, only distinct candidates absent from both pinned catalog partitions are eligible for the reserved issue. Repeated runs keep existing lines and skip a write when there are no new AppIds. The encrypted handoff retains the provisioning unresolved-row counts for its validated window ledger.

Before an authorized dispatch, verify the protected branch, the two read-only Graph roles, both environments and the reserved issue. Select the combined mode and sign in to GitHub to view the coverage summary. Compare issue additions with both partitions at the commit shown in the summary.

For [issue #151](https://github.com/nathanmcnulty/TokenForge/issues/151), verified catalog eligibility requires direct readback of a Microsoft-owned application service principal at the exact AppId in ShareMyLabs. Use the live readback for ownership and verified metadata. Public sources can help discover candidates and provide review context. Keep missing or inconclusive lookups pending and record each check date, source and disposition privately.

Current live permission is limited to separately manager-coordinated, exact read-only lookups using an existing ShareMyLabs session. If ShareMyLabs write access is separately authorized, attempt service-principal creation for every exact AppId lookup that returns HTTP 404, then read back the exact AppId after creation. Publication requires its own approval and follows the [reviewed catalog publication procedure](catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update). Publish only approved app-level metadata and keep tenant-local identifiers and records private.

The published non-verified partition is dated 2026-11-23 at 19:43:46 UTC and carries individual upstream check timestamps. The [2026-11-24 upstream recheck](catalog-upstream-check-2026-11-24.json) compares all three file revisions with the catalog then in use. The revisions matched, so this run reused the previous capture evidence and left the partition's list date intact. Compare file revisions first on the next check, and capture changed upstream bytes for candidate review. [Offline catalog delta](catalog-candidate-ingestion.md#compare-retained-public-source-observations)

### Milestone evidence

The first combined hosted check reached terminal pages for the requested 30 days across all five sources. It updated the single reserved issue with 17 distinct AppIds absent from both catalog partitions. The coverage table records empty and unresolved windows, and provider retention remains unknown. [Hosted run](https://github.com/nathanmcnulty/TokenForge/actions/runs/45735818610) · [Reserved review issue](https://github.com/nathanmcnulty/TokenForge/issues/151)

On November 25 in Alaska, separate ownership review verified two AppIds through exact service-principal reads and two through exact sign-in records with a Microsoft application-owner tenant. All four were published. One other AppId was a managed identity. The remaining 12 had no exact service principal in the designated disposable tenant, and their creation requests returned HTTP 400 `Request_BadRequest`. The refusals leave ownership unresolved. [Service-principal evidence](https://github.com/nathanmcnulty/TokenForge/pull/158) · [Sign-in owner evidence](https://github.com/nathanmcnulty/TokenForge/pull/160)

## Scheduled rollout

The workflow can run daily at 16:37 UTC, but scheduled jobs skip unless the repository variable `TOKENFORGE_SIGNIN_SCHEDULE_ENABLED` is set to `true`. Manual modes are unchanged. Scheduled runs always use the combined Graph sign-in and directory provisioning mode with an overlapping 48-hour window. Both jobs keep their existing permissions, environments and exact-main restrictions; the one-time directory-validation mode remains manual. Do not configure new Graph roles for this rollout.

Before opting in, verify the existing environment branch rules, read-only roles and intended review issue. Verify the first scheduled run reports completed windows for all five sources and updates the reserved queue only for new candidates. An incomplete run never writes to the issue. To stop scheduled access, unset the variable and cancel any in-progress scheduled run; the manual workflow remains usable.

GitHub can delay or drop scheduled runs. Compare saved coverage receipts and use one authorized 30-day manual combined run to backfill a gap that exceeds the rolling window. Advanced Hunting and live Sentinel queries are outside this change.

## Run collection and delivery on a local host

The nominally scheduled workflow may be disabled. The local Paseo readback
worker consumes the queue and can run independently of the collector.
The local collector reuses the combined workflow's 48-hour windows, paging
checks, catalog exclusions and fixed public labels.

Run the source from an exact reviewed release. Give the collector a separate,
approved app-only Graph identity with `AuditLog.Read.All` and
`Application.Read.All` for the intended audit tenant. The old GitHub workload
federation requires a GitHub Actions assertion. The local collector receives
a short-lived token on stdin from the host's approved credential provider.
The collector rejects a delegated token and checks the tenant, client, issuer,
audience, and exact roles before sending it to Graph. It completes every window
before emitting a candidate packet. The packet carries only normalized
candidates, coverage status, time window and the catalog commit.

```bash
set -euo pipefail
umask 077
approved-audit-token-provider |
  python3 -B examples/signin-review/review_local.py --repo "$catalog_repo" \
    collect --tenant "$audit_tenant_id" --client "$audit_client_id" > "$candidate_packet"
```

From a separate issue writer process, supply a repository-scoped issue credential
through its approved provider as `GH_TOKEN`, with no audit credential in that
process. Use the current catalog tip and the separately recorded SHA-256 for the
packet. Delivery validates the pinned issue #151 node and owner, preserves
existing entries, and writes only newly observed candidates. A stale packet or
a catalog change requires a fresh collection. Schedule collection and delivery
as a single serialized cycle so only one writer can update the reserved issue.

```bash
python3 -B examples/signin-review/review_local.py --repo "$catalog_repo" \
  deliver --packet "$candidate_packet" --sha256 "$packet_sha256" \
  --issue-node "$issue_node_id"
```

### Compare saved coverage receipts offline

Save the JSON object following `Graph discovery window receipt ` from each retained combined collector log to a separate local file. Use the object following `Graph discovery coverage receipt ` for older logs. The aggregate line retains its existing format. Supply the files and the UTC interval to check.

```sh
python3 -B examples/signin-review/coverage_gaps.py \
  --since 2026-12-01T00:00:00Z --until 2026-12-08T00:00:00Z \
  earlier.json later.json
```

The command reports UTC intervals with inclusive starts and exclusive ends in `uncovered` for each Graph source. It clips and combines overlapping or adjacent terminal spans for each source. Empty terminal windows and terminal windows with unresolved AppIds count as completed traversals. Provider retention remains unknown, so a completed traversal can still miss historical events.

The output includes each input's requested span, catalog commit, status counts, and any missing sources. Use receipts from the same collection scope. Different catalog pins can support traversal of adjoining dates, and each pin stays attached to its own receipt. A version 1 window receipt supplies the exact bounds of each terminal window. For an aggregate-only receipt, a source contributes its full requested span when all its windows are terminal. If its aggregate counts include incomplete or unattempted windows, those counts leave their dates unknown and the source contributes no span from that receipt. Numeric HTTP statuses, including 401 and 403, stay visible in the counts. Missing receipts leave dates without evidence. The command uses only the supplied files and exits 0 for a valid comparison even when it finds gaps. Invalid bounds or receipt JSON exit 2.


#### Window receipt version 1

The combined collector emits the window receipt alongside the aggregate receipt when the step summary is configured. The object carries the same aggregate fields plus `version`, `windows`, and `stages`.

- `windows` maps the five source names to chronological records with UTC `since`, exclusive `until`, and `status`. Records follow the collector's UTC midnight splits, including partial days at the edges. There are at most 31 records per source. Their statuses must reproduce the aggregate counts.
- Attempted windows include `elapsedMs` and `pagesReturned`. The timer uses monotonic time, truncates to whole milliseconds, and saturates at 2,147,483,647 ms. The page count measures reader calls that returned a payload, including payloads later rejected by validation. It ranges from 0 to 100. Retry delays are included in elapsed time. Retry counts are unavailable at the collector boundary. Unattempted windows carry only bounds and status.
- `stages` records elapsed milliseconds for each entered discovery stage, including failures. Stage names are `catalog`, `readerSetup`, `signIns`, and `directoryProvisioning`. A completed collection stage includes its distinct pre-enrichment `candidateCount` after filtering both catalog partitions, bounded at 1,000. A candidate can contribute to both stage totals.

The receipt contains no credentials, tenant identifiers, provider URLs, app identities, event counts, raw rows, or exception text. The offline checker validates the schema version, exact window grid, status counts, and metric bounds before using the receipt. Timing and counts measure collector work. Provider retention remains unknown.

#### Handoff receipt version 1

When a combined run reaches handoff preparation with the step summary configured, the collector logs a separate JSON object after `Graph discovery handoff receipt `. It carries the same catalog commit and UTC bounds as the coverage receipts.

- `enrichment` measures candidate labeling and includes `lookupCount`, the number of distinct candidate lookups attempted, including failures.
- `seal` measures serialization and encryption. `write` measures encoding and writing ciphertext to the job output.

Each entered stage reports monotonic `elapsedMs` and a status of `completed` or `incomplete`. A missing stage was never entered. The receipt describes the collector handoff through the job output. Issue writing happens separately. Use the coverage receipts for interval comparisons.
