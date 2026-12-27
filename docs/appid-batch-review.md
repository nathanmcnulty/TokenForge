# Automated exact-AppId review

The local reviewer reconciles a saved TokenForge issue snapshot with an exact catalog commit and retained evidence. It keeps published catalog dispositions, local findings, and operator attention separate. Run it after a new snapshot or reviewed evidence arrives. The initial import records the batch. Subsequent runs surface material changes, such as an exact ownership finding, a managed identity, an authoritative audience, or a changed public claim. Issue labels and aggregate observations remain provenance.

## Run the read-only lab worker on Paseo

Run `Invoke-TokenForgeLabAppIdReview.py` from cron on the Linux Paseo host. The
worker reads open issue #151 and the current public `discovery-data` commit,
skips already verified AppIDs, and selects up to five due IDs by default
(maximum ten). An empty batch exits before sign-in. The worker runs PowerShell
noninteractively and completes the approved portal passkey sign-in, then uses
TokenForge's own authorization-code flow for the dedicated public client.
The worker verifies the pinned sign-in module before importing it and passes
the full in-memory portal session to TokenForge's OAuth transport. The worker
confirms the configured tenant and principal, validates the client, Graph
audience, and delegated Graph scopes, and confirms the identity with Graph
`/me` before looking up exact application IDs. The approved public client must
already have delegated `User.Read` and `Application.Read.All`. The token may
also contain the standard OpenID Connect protocol scopes `openid`, `profile`,
`email`, and `offline_access`; any other delegated scope is refused.

Use Python 3.10+, PowerShell 7.6+, a trusted Git checkout and an installed
TokenForge module with the native OAuth transport. The PowerShell entry point
uses one pinned local module for passkey sign-in:

- [MSCloudInternals/M365Internals](https://github.com/MSCloudInternals/M365Internals)
  at commit `9e743b4e4244f8b65d8c3243e29c4c1b000fbec1`.

`scripts/lab-auth-dependencies.json` records the source, commit and canonical
tree SHA-256. Install the module from its pinned commit into a
private, owned `0700` directory; do not point the settings at a moving
checkout. The tree digest covers every file below the module manifest's parent
directory except `.git`, sorted by ordinal relative path as
`path\0sha256\n`. The runbook's test fixture exercises the same digest and
identity gates.

Configure an approved local software passkey. Put the settings JSON at mode
`0600` and use a private, owned `0700` state directory outside the checkout.
Copy the issue's public GitHub API `node_id` into `issueNodeId` and set the
exact authorized lab tenant ID, user principal name and preauthorized client
ID. You can add the user's object ID as `principalId` for an additional strict
binding. Supply credential and module paths only. Keep the passkey's private
key in its existing file and use the private permissions required by the
signer. When sharing a credential with Chromium, use the same credential path
so both signers see the same `.browser-counter` file. Run Chromium and
PowerShell sign-ins sequentially when they share a credential.

```json
{
  "tenantId": "<lab tenant GUID>",
  "principalName": "<approved lab sign-in name>",
  "principalId": "<optional approved user object GUID>",
  "clientId": "<preauthorized public client GUID>",
  "redirectUri": "https://login.microsoftonline.com/common/oauth2/nativeclient",
  "issueNodeId": "<GitHub issue node ID>",
  "issuer": "<approved evidence producer name>",
  "modulePath": "/absolute/installed/TokenForge.psd1",
  "portalModulePath": "/absolute/pinned/M365Internals.psd1",
  "dependencyLockPath": "/absolute/checkout/scripts/lab-auth-dependencies.json",
  "passkeyPath": "/absolute/private/passkey.json"
}
```

Export the reviewed commit into a dedicated private release directory and
point cron and `dependencyLockPath` at that same release. Keep the writable Git
repository used for fetching the catalog separate from the executable files.
Use the same command for a bounded manual check and cron. For example, this
wrapper sets the PATH needed by `pwsh` and appends only the worker's bounded
JSON summary and sanitized phase markers to a private log. Use a service
account that can read the approved modules and credential file. Route a
nonzero exit status to local monitoring.

```sh
#!/bin/sh
umask 077
export HOME=/home/paseo
export PATH=/home/paseo/.local/bin:/usr/local/bin:/usr/bin:/bin
exec /usr/bin/python3 -B /private/lab/releases/REVIEWED_COMMIT/scripts/Invoke-TokenForgeLabAppIdReview.py \
  --repo /private/lab/catalog.git \
  --config /private/lab/settings.json \
  --state-dir /private/lab/runs
```

```cron
17 * * * * umask 077 && /private/lab/run-worker.sh >> /private/lab/worker.log 2>&1
```

Set the umask in cron because the shell opens the log before the wrapper
starts. Run logrotate daily as the worker account with a private state file.
This example retains seven rotations and delays compression so an in-flight
batch can finish writing. Each invocation opens the current log afresh.

```text
/private/lab/worker.log /private/lab/publisher.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0600
}
```

At startup under the exclusive lock, the worker removes owned private
`.auth-*` directories whose modification time is more than 24 hours old.
It skips symlinks and recent directories. This cleanup leaves registration
markers, cooldowns and evidence in place.

Exit 0 means the batch completed or no work was due. On a lookup failure the
worker saves the completed prefix, defers the failed AppId for six hours, and
exits 2. A later run can attempt the remaining IDs while the failed item is
deferred. Setup and authentication failures exit 1. A local lock prevents concurrent
runs and a second process exits before any sign-in. Recent Microsoft-owner and
managed-identity findings have a 30-day cooldown. Other completed lookups have
a seven-day cooldown. The SQLite state database is created inside the private
state directory at mode `0600`; each run directory is `0700` and the JSON
receipts are `0600`. PowerShell checkpoints each completed row privately.
If the subprocess times out or exits abruptly, the worker validates the
contiguous prefix against the request before saving it and its cooldowns.
Cron diagnostics expose only recognized failure phases from the fixed
PowerShell error format.

The private run directory contains the issue snapshot, a minimized readback
receipt and an **unsigned** draft for the existing evidence format. The receipt
binds the ordered `selectedAppIds`, `completedCount` and `issueSha256` of the
exact saved snapshot to the returned rows. Microsoft
ownership, recognized configured audience, and managed identity can produce
draft bindings. Missing or inconclusive lookups are retained as observations.
The readback worker keeps tenant object IDs, passkeys and tokens out of receipts.
Its scheduled launcher can pass completed readback receipts to the automatic
catalog publisher below.

### Optional ShareMyLabs service-principal resolution

Keep issue discovery on the existing GitHub Actions audit federation. Its
Graph grants are read-only. Paseo can use a separate public client for
registration with delegated `User.Read` and `Application.ReadWrite.All`
consented for the Paseo account. The account also needs an Entra role
authorized to create the eligible service principals.

Set `registrationClientId` to that client, `principalId` to the exact Paseo
object ID and `registrationLimit` to an integer from 1 through 10. With the
default limit of 0 the worker uses its original read-only client. Only exact
AppIds from sign-in or combined audit rows qualify for registration, and only
after an exact read returns 404. The worker uses the existing lab registration
command, grants no consent to candidates, and requires an independent readback
of Microsoft ownership before producing a verification draft. Provisioning-only
rows continue through readback. A definite creation refusal is retained as
inconclusive evidence and the worker continues to other candidates.
Within a due batch, eligible AppIds that have never had a registration slot
go first, then those offered a slot least recently. Lookup order breaks ties.
The slot history and cooldowns commit together after the receipts are saved.

The worker clears the pending marker after the receipts and SQLite commit
are durable, or after a recognized setup failure before any lookup.
An unresolved registration leaves `registration-pending.json` in private state.
Later runs can still read candidates using the original reader. Investigate
the recorded AppIds in ShareMyLabs and clear the marker only after reconciling
the effects. Keep the marker and confirmation in the private evidence archive.

### Automatic publication to TokenForge

Run `scripts/Invoke-TokenForgeLabCatalogPublication.py` from the same pinned
release after the local worker. Give it the worker config, state directory and
catalog Git repository, a private publication journal, and the dedicated local
signing key and allowed-signers entry for the worker issuer. Use
`--publish` in the scheduled invocation. Omitting it prepares a private
candidate and receipt.

Use `--preflight` with `--repo`, `--config`, `--state` and `--journal` for a
read-only status check. It reads the remote tip and uses locally available Git
objects to verify pending attempts. It never fetches, signs, pushes, or updates
the journal. A partial run with a verified selection and matching draft appears
in `partialRuns` for information. Its completed prefix remains eligible.
Exit 2 flags runs or transactions needing attention. A missing
local commit can leave a transaction unresolved. A torn readback blocks
publication because it may contain contrary evidence. Inspect the named run
in private storage before resuming.

The publisher matches completed lookups, including the returned prefix of a
partial batch, to the reserved issue snapshot and its exact draft. It checks
the ordered prefix, count, and snapshot digest. Older complete receipts remain
usable. Older partial receipts without the selection (`UnboundPartial`) and
receipts missing a draft or snapshot (`IncompleteRun`) can reveal contradictions
but cannot authorize a promotion. Collect a new complete readback for those
cases. The publisher requires the receipt's catalog commit in the current
catalog history, and verifies the candidate is still queued and unverified.
An exact Graph Microsoft-owner finding with no contradictory finding or
audience conflict qualifies an entry for staging. The publisher compares the
Git diff against the admitted AppIds and applies the
[publication quality policy](catalog-quality-gates.md#publication-policy)
before signing evidence or creating a journal transaction, including dry runs.
New owners without discovery claims and new audiences supported only by
receipt IDs block the batch. After qualification the publisher signs the
evidence and writes the reviewed digest and quality decision to the private
journal before pushing the validated catalog commit.
The existing reviewed-parent lease and remote commit readback apply on every
push. The policy needs no per-candidate human approval for TokenForge's
`discovery-data` branch.

The summary reports `blocked`, `contradicted` and counts by reason, including
when other candidates are promoted. `Blocked` distinguishes withheld promotions
from `NoWork`. Investigate `OwnerOutsideRegistry`, `ManagedIdentity`,
`OtherPrincipalType`, `AudienceConflict` and `CatalogConflict` against retained
evidence. Newer positive observations do not erase historical contradictions.

Each authorization starts as `prepared`. A dry run finishes as `Ready`.
Publishing persists `attempted` before calling Git and `confirmed` after
readback. Startup checks unfinished attempts before reading the queue.
An exact match or a descendant containing the reviewed commit
(`PublishedThenAdvanced`) confirms publication without another push.
Older authorizations missing a result are treated as possible attempts.
An unconfirmed attempt stays `reconciliation-required` and blocks dispatch
(exit 2 on subsequent checks). Investigate the recorded commit and remote
history before resuming. Keep the journal for reconciliation.

The journal also records which pinned upstream source snapshots lack each
promoted AppId. Use the latest upstream revision and that project's required
public field evidence for a PR. Creating a PR in someone else's repository
requires explicit human approval.

### Resolve an uncertain publication

Pause the scheduled publisher and let any in-flight push finish. Use the
same release, account, repository, state and journal as cron. No signing key
is needed for either command.

```sh
catalog_status() {
    python3 -B /private/lab/releases/REVIEWED_COMMIT/scripts/Invoke-TokenForgeLabCatalogPublication.py \
        --repo /private/lab/catalog.git --config /private/lab/settings.json \
        --state /private/lab/runs --journal /private/lab/journal "$@"
}
catalog_status --preflight
```

Copy the exact `transactions[].receipt` value, including `review-`. Compare
its commit with the private authorization, attempted marker (when present),
catalog review and remote `discovery-data` history. Only an existing
`result.json` in `reconciliation-required` can be resolved. Preflight reports
the current observation, so a previously uncertain push may already show
`AlreadyPublished` or `PublishedThenAdvanced`. A normal restart can also
confirm these automatically.

Choose **one** decision. Use `confirmed` for the exact candidate or a later
tip containing it. Use `abandoned` only after establishing that the candidate
is absent and no push is pending. Abandoning allows a later tick to prepare
and publish eligible evidence again. Replace the example receipt and reason.
Avoid secrets in the note because command arguments can appear in process
listings and shell history.

```sh
tx=review-EXAMPLE
catalog_status --resolve-reconciliation "$tx" --resolution abandoned \
    --note 'Incident 1234, push stopped before dispatch and branch still at reviewed parent'
# For a verified push, use this instead of the abandoned command above.
# catalog_status --resolve-reconciliation "$tx" --resolution confirmed \
#     --note 'Incident 1234, verified candidate in discovery-data history'
catalog_status --preflight
```

Resolution takes the worker lock, fetches the observed tip, checks ancestry
and the authorized review digest, then checks the tip again. It never pushes.
If the ref changes or verification fails, inspect the repository and retry
preflight. Preserve the journal and local candidate objects during recovery.
The command atomically writes `resolution.json` with the prior result and
then replaces `result.json`. Both files are private (`0600`) and record the
UTC time, note, candidate, observed tip and `resolved-confirmed` or
`resolved-abandoned` state. If preflight reports `ResolutionPending` after
an interruption, a normal preparation run without `--publish` finishes the
result update from the audit. Recheck preflight and address any remaining
blockers before resuming cron. Never edit or delete a transaction to clear it.

### Retain run history

The publisher maintains `.run-index.json` (`0600`) under `--state`. It reuses
complete summaries only after checking the issuer, issue identity and SHA-256
of each snapshot, readback and draft. It still checks catalog ancestry and
current eligibility. New, changed, partial and incomplete runs go through
the normal disk checks. A missing or corrupt cache triggers a fresh scan.
Preflight always reads the originals independently.

Monitor disk usage and back up run directories, the SQLite database, pending
markers and the full journal together in private storage. Retain historical
runs in place, including negative findings that can veto a later promotion.
The index is disposable and cannot replace a receipt. To rebuild it, stop the
publisher, remove only `.run-index.json` and let the next evidence scan finish.

## Deliver a job

Use Python 3.10 or later on Linux and a Git checkout containing the catalog objects. Keep the inbox, approved signer list, and state database in a private local directory. Use a separate state database per issue. Place the input files first, then atomically rename the finished manifest to a unique, chronologically sortable `*.job.json` filename in the inbox. Run the same command from a local service or manually.

To rehearse with synthetic inputs, run `python3 -B tests/AppIdBatchReview.test.py` from the checkout. The [test fixture](../tests/AppIdBatchReview.test.py) provisions temporary private state, a synthetic catalog and snapshots, and a local test signing key. It exercises quiet bootstrap, review and acknowledgment, replay, and inbox recovery.

```sh
python3 -B scripts/Review-TokenForgeAppIdBatch.py \
  --repo /path/to/TokenForge \
  --state /private/review/issue-151.sqlite \
  --allowed-signers /private/config/allowed-signers \
  --inbox /private/review/inbox
```

The manifest format is `TokenForgeAppIdReviewJob`. The following example uses placeholder SHA-256 values. Use `sha256sum` on the exact files and substitute the resulting digests.

```json
{
  "format": "TokenForgeAppIdReviewJob",
  "issue": 151,
  "snapshot": {"file": "issue-151.json", "sha256": "<64 lowercase hex digits>"},
  "catalogCommit": "ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62",
  "captures": "captures"
}
```

The snapshot wraps the issue record as `{"issue": {...}}`. Supply `body`, `updated_at` in UTC, and either GitHub's `number` and `html_url` or the connector's `issue_number` and `url`. The body must use the sign-in review v3 marker and exact candidate rows. File paths are relative to the manifest or absolute. Supply `roadtools.json`, `microsoftApps.json` and `resources.json` in the capture directory. Their SHA-256 hashes and projected AppId sets must agree with the catalog's upstream stamps and source claims.

For newer public evidence, the optional `publicHandoff` file descriptor can point to a complete, locally produced [public catalog review handoff](catalog-candidate-ingestion.md#hand-public-changes-to-candidate-review) for the same pin. The reviewer checks its provenance and transition IDs against the exact AppId and source in the replay inventory, and compares previous claims with the pinned catalog. For new AppIds, the inventory records the source but not the current claim digest. The reviewer does not reproject the captures or run public discovery. Retain the producer's `nextState` separately when producing the next public handoff. Public claim transitions can open a review item. Ownership remains based on catalog or reviewed exact-ID evidence.

### Recover an interrupted inbox scan

The inbox scan attempts ready manifests in filename order and commits each job separately. Successful scans print a JSON object to stdout. Its `accepted` array lists the runs committed by that invocation. An empty array means the scan succeeded with no new work.

A malformed or incomplete job stops the scan with exit status 2. Stderr identifies the failing manifest and gives the reason. If earlier jobs committed during that scan, stdout still contains their run numbers in `accepted`. If no jobs committed during the scan, stdout is empty. Use `--report RUN` to inspect a committed run and `--queue` to check current outstanding decisions.

The scan leaves manifests in place. Later ready manifests wait behind the failed one, and retrying with the failed manifest still in place hits the same error if the problem persists. Correct the problem or move the failing manifest outside the ready inbox, then rerun the command with the same state database. Previously accepted jobs are skipped. If you set a manifest aside and accept a later snapshot, check snapshot order before returning it to the inbox. Later snapshots must preserve chronological order and catalog pins must descend from the prior pin.

## Admit reviewed evidence

An approved reviewer or upstream adapter can attest to a retained source record. For sign-in evidence bind the client application AppId to the application owner. For provisioning evidence bind the target application AppId to a service-principal type or application owner. Use an authoritative source to corroborate a Microsoft owner. Generic publisher verification, an owner outside the observed tenant, a create refusal, or a resource, object or initiator ID cannot establish ownership or application type.

Each signed JSON file uses format `TokenForgeReviewedAppIdEvidence`, `schemaVersion: 1`, the same issue number, the signer's `issuer` principal, and a `records` array. Each record has these fields.

| Field | Meaning |
| --- | --- |
| `appId` | Exact canonical application ID |
| `observedOn` | UTC calendar date in YYYY-MM-DD form |
| `receiptId` | Stable identifier unique to the issuer and record |
| `receiptSha256` | SHA-256 of the retained source bytes reviewed by the issuer |
| `recordLocator` | Locator of the exact record within those bytes |
| `outcome`, `source` | One supported binding from the table below |
| `audience` | Required for `Audience`, using an authoritative Entra `signInAudience` value |
| `supersedes` | Optional prior evidence ID from the report for a correction of the same AppId, issuer, and decision dimension, dated after the original |

| Outcome | Accepted sources |
| --- | --- |
| `MicrosoftOwner` | `SignInOwner`, `ServicePrincipalOwner`, `AuthoritativeMicrosoftRecord` |
| `NonMicrosoftOwner` | `SignInOwner`, `ServicePrincipalOwner`, `AuthoritativeOwnerRecord` |
| `ManagedIdentity` | `ServicePrincipalType` |
| `Audience` | `DeclaredAudience` |
| `Inconclusive` | `CreationRefusal`, `OwnerUnavailable` |

Sign the exact document bytes with `ssh-keygen -Y sign -f /path/to/reviewer-key -n tokenforge-appid-review reviewed.json`. Add `reviewed` and `signature` to the job as pinned file descriptors for the JSON and its detached `.sig`. Configure the verifier with a trusted OpenSSH allowed-signers file outside the inbox. The signer attests to the identity binding and corroboration. The reviewer verifies the attestation and records the source reference while leaving raw source processing to the producer. Conflicting ownership conclusions produce a conflict. A correction keeps both receipts in history and recomputes the finding.

## Read decisions

```sh
python3 -B scripts/Review-TokenForgeAppIdBatch.py --state /private/review/issue-151.sqlite --queue
python3 -B scripts/Review-TokenForgeAppIdBatch.py --state /private/review/issue-151.sqlite --report
python3 -B scripts/Review-TokenForgeAppIdBatch.py --state /private/review/issue-151.sqlite --ack APP_ID FINGERPRINT
```

`--queue` returns outstanding items in the `attention` array. Copy both `appId` and `fingerprint` from the same item into `--ack`, then rerun `--queue` to confirm that the item cleared. An acknowledgment changes local review state only and applies to the displayed decision. A changed finding can require a fresh acknowledgment. `--report` reads the latest stored run, or use `--report RUN` for history. It includes counts, exact-ID evidence references, required evidence and a local draft comment when the run has material decisions.

For unattended delivery, invoke the inbox command from an existing local job runner. A Linux user timer can run a oneshot service with the same command at startup and every few minutes. Send the service's exit status to normal local monitoring and read `--queue` when the service reports new attention. This process reads local evidence and never edits the issue or catalog.

The issue #151 bootstrap uses the saved 107-AppId issue snapshot (SHA-256 `a51fae02887aa5a06359a012dfc4c59dfa3cee33fa5fa7280788c3140808d7e6`) and the catalog pin above. It yields 22 Microsoft-owned catalog entries, 85 unresolved cases, and zero initial attention items. The 13 earlier unresolved cases retain their historical association. The managed identity reported in aggregate remains unassigned until an exact receipt arrives.

## Select the issue #151 public fallback batch

Use the numbered run that accepted the pinned issue snapshot, catalog revision,
and retained dispositions. Set `run` to that run number and `limit` to the
approved positive batch size.

```sh
python3 -B scripts/Review-TokenForgeAppIdBatch.py \
  --state "$state" --report "$run" --public-fallback-limit "$limit"
```

The JSON includes the snapshot SHA-256, catalog commit, run number, limit, total
eligible count, and the selected AppIds in ascending exact-ID order. Only rows
with source exactly `provisioning` qualify. Selection skips `sign-in` and
`sign-in and provisioning` rows, both catalog partitions, and any AppId with an
accepted exact review receipt, including inconclusive or superseded receipts.
Issue hints, public claims, and queue acknowledgments do not affect selection.
Nearby AppIds remain independent. An empty batch means the pinned run has no
eligible IDs.

The command reads accepted local state and prints the batch to stdout. Reusing
the same run and limit reproduces the same selection even after later imports.
To advance the batch, accept the new dispositions through the existing
reviewed-evidence workflow and select from that numbered run. The batch is a
list of public review candidates. Verified promotion for issue #151 requires
direct lab service-principal readback at the exact AppId.

## Stage a public catalog candidate

Run these commands from the source checkout. Set `parent` to the full catalog
commit pinned by the job and `app_id` to the exact AppId you reviewed. Set
`staging_summary` to a new path in your private review directory.

```sh
python3 -B scripts/Review-TokenForgeAppIdBatch.py \
  --repo "$data_checkout" --state "$state" --allowed-signers "$allowed_signers" --job "$job"

python3 -B scripts/Stage-TokenForgePublicCatalogUpdate.py \
  --repo "$data_checkout" --state "$state" --expected-parent "$parent" \
  --app-id "$app_id" --output-review "$staging_summary"

candidate=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["candidate"])' < "$staging_summary")
python3 -B scripts/Publish-TokenForgePublicCatalog.py \
  --repo "$data_checkout" --expected-parent "$parent" --candidate "$candidate" > "$review_file"
sha256sum "$review_file"
```

Staging reads the latest accepted run by default. Use `--run RUN` to select
an older run with the same catalog pin. Repeat `--app-id` to stage several
cases or use `--all-eligible` to consider every case and record skip reasons
in the summary. Promotions require active, unconflicted Microsoft ownership
evidence for the exact AppId. Manual staging accepts signed `SignInOwner`,
`ServicePrincipalOwner` and `AuthoritativeMicrosoftRecord` receipts under
the reviewed evidence contract above. A queue source label alone cannot
establish ownership. For issue #151, follow the [direct lab readback
requirement](issue-151-first-batch.md) before publication. Automatic
`PaseoMicrosoftOwnerV1` promotion only uses direct `ServicePrincipalOwner`
readbacks. A single agreed declared audience is stored as
`SignInAudience` in the entry's evidence and can update an existing entry
in either partition. The evidence includes binding IDs that resolve back to
the accepted run. Keep the state database and source receipts in private
custody.

The candidate is an unreferenced commit in the local object store. Keep it
reachable with a private local ref if it must survive Git garbage collection.
Compare the independently regenerated review's SHA-256 with `reviewSha256`
in the staging summary. Follow the [publication review procedure](catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update)
to inspect the exact diff and record approval before publication.
