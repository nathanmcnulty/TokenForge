# Directory provisioning discovery

For permission activity, see [replay delegated grant and consent audits](#replay-delegated-grant-and-consent-audits).

This source-only candidate adds a distinct bounded directory-audit phase alongside sign-in collection. Microsoft Graph v1.0 supports `GET /auditLogs/directoryAudits` filtered to `Add service principal`, with `AuditLog.Read.All` as the least application and delegated permission. The prototype checks UTC half-open day windows and exact Graph continuations. The workload can reuse the fixed no-redirect transport only after independent review of the AppId evidence and workflow. [Microsoft Graph directory audits](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0) · [Microsoft Entra provisioning evidence](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-view-service-principal-creation-with-audit-log-properties)

Microsoft documents service-principal provisioning and owner clues. A bounded read-only sample corroborated one successful provisioning event by comparing the scalar `additionalDetails.AppId` value with an independently known client AppId. The parser accepts the exact case-sensitive key `AppId` only with one such scalar and a sole service-principal target with a canonical nonzero object ID. The object ID is only a structural check. Extra targets, missing or duplicate case-insensitive keys, arrays, untyped values, and malformed targets remain unresolved. This sample does not establish a general guarantee that every provider event has the field. Values of owner and provisioning clues, raw rows, initiators and target object IDs are discarded. The target resource ID identifies an object, and the initiating AppId describes the actor. Neither can supply the provisioned client AppId. The new reader remains separate from the workflow until independently reviewed. [Graph audit target shape](https://learn.microsoft.com/en-us/graph/api/resources/targetresource?view=graph-rest-1.0)

The attended companion can replay a caller-minimized private JSON file with format `TokenForgeAttendedTargetAppIdEvidenceV1` and rows with exactly `targetAppId`, `audiences`, and `localManagedIdentity`. Use this only when the target client AppId and optional audience or managed-identity evidence were independently established through a trustworthy supported source. The adapter does not authenticate the caller's evidence or supply provider retention coverage. Use an empty audience list when evidence is unavailable. Set the local managed-identity flag only with explicit supporting evidence. A trusted `AzureADMyOrg` audience is excluded. Conflicting or missing audience evidence is kept as unknown. Owner identity and provisioning clues never prove publisher or account audience. JWT audience is outside this report.

The companion reads both catalog partitions from the exact Git commit and emits a private candidate-only result. The shared replay function accepts previously observed client AppIds for cross-source deduplication. The future issue writer accepts the resulting fixed provenance labels. There is no catalog write, public issue update, authentication, or live Graph action in this replay companion.

```sh
python3 -B examples/signin-review/directory_provisioning.py <normalized-evidence.json> <catalog-repository> <exact-catalog-commit>
```

## Attended Microsoft Graph SDK companion

Run `scripts/Get-TokenForgeGraphDirectoryProvisioningGaps.ps1` in a dedicated, attended PowerShell 7.6 process with an existing Global process-scoped delegated SDK context for the exact account and tenant, existing `AuditLog.Read.All`, and an authorized directory audit reader role. The script makes GET requests only and checks the existing context before each page. Keep required organizational auditing in place. The SDK may require reauthentication. Stop at a new consent prompt.

```powershell
./scripts/Get-TokenForgeGraphDirectoryProvisioningGaps.ps1 -TenantId $tenantId -Account $account -CatalogRepository $catalogRepository -CatalogCommit $catalogCommit -Since $sinceUtc -Until $untilUtc
```

Use a past interval of up to 31 days. The companion splits the interval at UTC midnight, checks both catalog partitions at the exact local Git commit and returns distinct candidate AppIds from terminal windows. Counts refer to returned rows. Missing or ambiguous AppIds stay unresolved. An interrupted window never supplies candidates, and later windows are marked unattempted. Invoke the companion normally as shown or with the PowerShell call operator. Dot-sourcing is unsupported. Exit code 0 denotes complete traversal and exit code 2 denotes an incomplete run. The report contains candidate AppIds, fixed request status, bounded time windows and counts. Keep it private as it is tenant-derived. Raw event records, actor and object IDs, and continuation URLs stay out of the output. Hosted activation remains separate.

The companion validates every explicit continuation and rejects an SDK response with a changed effective URI before processing its body. The installed SDK controls its internal redirects, buffering and retry behavior. The 16 MiB parsing bound applies after the SDK returns a response. [Microsoft Graph PowerShell request reference](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.authentication/invoke-mggraphrequest?view=graph-powershell-1.0)

## Replay delegated grant and consent audits

Use a private, minimized JSON file for one tenant. Review each retained
`Add delegated permission grant`, `Consent to application`, or (in schema
v2) `Remove delegated permission grant` event. Record its UTC timestamp and
result. Record exact client and resource AppIds and scope evidence only when
they can be attributed to that event and grant. An OAuth2 permission grant's `clientId` and
`resourceId` can identify service-principal objects. Resolve them against
independently retained directory evidence before entering their application
IDs. Use `null` for each ambiguous or missing field. Keep actor IDs, principal
object IDs, raw modified properties, and tokens out of the file. [Permission audit activities](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs) · [Delegated grant schema](https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0)

This fictional schema v2 input records a removal with one verified scope
removed and one retained.

```json
{
  "Format": "TokenForgeGrantConsentAuditInput",
  "SchemaVersion": 2,
  "Events": [
    {
      "Activity": "Remove delegated permission grant",
      "ObservedAt": "2026-12-01T08:00:00Z",
      "Result": "success",
      "ClientAppId": "00000000-0000-4000-8000-000000000001",
      "ResourceAppId": "00000000-0000-4000-8000-000000000002",
      "GrantId": "synthetic-grant-1",
      "ScopesBefore": ["Mail.Read", "Tasks.Read"],
      "ScopesAfter": ["Mail.Read"]
    }
  ]
}
```

```sh
(umask 077; python3 -B scripts/Replay-TokenForgeGrantConsentAudit.py retained-grants.json > grant-review.json)
```

The replay accepts up to 5,000 events and 1 MiB of JSON. Results use
`success`, `failure`, `timeout`, or `unknown`. The report counts unresolved
rows and unsuccessful results by activity and omits their fields.

- **Schema v1** uses `GrantedScopes` in place of `GrantId`, `ScopesBefore`,
  and `ScopesAfter`. Only add and consent activities are accepted. Successful
  rows require both AppIds and a nonempty scope set to produce a dated
  observation. Equivalent observations coalesce by timestamp, activity,
  AppId pair, and case-sensitive scope set.
- **Schema v2** produces a dated observation for every successful event with
  both AppIds, including a removal whose scopes are unknown. Use the exact
  opaque grant identifier in `GrantId` when established, or `null` when
  unavailable. Enter the complete scope set on each side only when retained
  evidence corroborates that side of this event for the same grant. Use
  `null` for an unknown set and `[]` for a verified empty set. Both sets
  must be known for case-sensitive `AddedScopes` and `RemovedScopes`
  differences. Otherwise both differences are `null`. An empty after set
  establishes only the scope evidence, leaving whole-grant revocation
  undetermined. A consent label alone leaves scope additions unknown.
  Each row is replayed independently. App pairs, grant IDs, and timestamps
  never cause scope evidence to be carried across rows or grants.

Malformed input exits 1 without a report. Check the exit code before using
the redirected output.

The report stays private. It describes historical grant evidence supplied by
the operator with unknown source-window coverage. Current consent, provider
retention, and issued token `scp` cannot be established from this replay.
Raw Graph or Sentinel export qualification remains contingent on sanctioned,
retained examples. The replay tests use synthetic minimized input.

### Compare with a supplied grant snapshot

For v2 replay, add `--snapshot` and `--same-tenant` to compare against a
separately retained, read-only inventory of current delegated grants. By
passing `--same-tenant`, the operator attests that both files describe the
same tenant and use the same exact grant identifiers and resolved application
IDs. The tool neither verifies tenant membership nor collects inventory.
Record the UTC observation time of the supplied snapshot. Use `complete`
only when coverage of the tenant's delegated grant inventory is established,
`partial` for a known subset, and `unknown` when coverage is unestablished.

```json
{
  "Format": "TokenForgeCurrentGrantSnapshot",
  "SchemaVersion": 1,
  "ObservedAt": "2026-12-02T08:00:00Z",
  "Coverage": "partial",
  "Grants": [
    {
      "GrantId": "synthetic-grant-1",
      "ClientAppId": "00000000-0000-4000-8000-000000000001",
      "ResourceAppId": "00000000-0000-4000-8000-000000000002",
      "Scopes": ["Mail.Read"]
    }
  ]
}
```

```sh
(umask 077; python3 -B scripts/Replay-TokenForgeGrantConsentAudit.py retained-grants.json --snapshot current-grants.json --same-tenant > grant-comparison.json)
```

The snapshot accepts up to 5,000 rows and 1 MiB of JSON. Use only the fields
shown. Use `null` for unknown identity fields or an unknown scope set, and
`[]` for a verified empty scope set. Scope names and grant identifiers are
case-sensitive. Keep the inputs and the resulting report private.

The report embeds the original `AuditReplay`, the separately observed
`CurrentSnapshot`, and dated comparisons for identifiable grants. A
`ScopesMatch` or `ScopesDiffer` compares the latest successful audit
observation's `ScopesAfter` against the supplied snapshot's `Scopes`. Both
must be known and the snapshot must be strictly later. Earlier audit sets
are never carried forward over a later unknown set. Equal-time audit rows
must agree on the after set, and repeated snapshot rows must agree on the
snapshot set. Disagreement yields `ConflictingScopeEvidence`.

Comparisons require the exact GrantId and both exact AppIds. Reuse of a
GrantId with conflicting AppId pairs yields `ConflictingIdentity`. A known
GrantId with unresolved endpoints in a successful audit event or snapshot
row yields `UnresolvedIdentity` unless a conflict already exists. Rows
without GrantIds cannot be correlated, even when their AppIds match.
`NoObservedHistory` means the supplied replay has no successful observation
for the listed grant. `NotListedInSnapshot` means the identifier did not
appear in the supplied inventory. Coverage describes the operator's inventory
claim, so a partial or unknown inventory cannot establish absence, and
nonlisting even in a complete inventory does not establish revocation.

Scope agreement does not establish current consent from history, and scope
differences do not explain how or why state changed. This implementation is
qualified only with synthetic minimized inputs. A raw export adapter and
qualification with real evidence depend on approved retained inputs.
