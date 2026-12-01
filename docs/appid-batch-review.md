# Automated exact-AppId review

The local reviewer reconciles a saved TokenForge issue snapshot with an exact catalog commit and retained evidence. It keeps published catalog dispositions, local findings, and operator attention separate. Run it after a new snapshot or reviewed evidence arrives. The initial import records the batch. Subsequent runs surface material changes, such as an exact ownership finding, a managed identity, an authoritative audience, or a changed public claim. Issue labels and aggregate observations remain provenance.

## Deliver a job

Use Python 3.10 or later on Linux and a Git checkout containing the catalog objects. Keep the inbox, approved signer list, and state database in a private local directory. Use a separate state database per issue. Place the input files first, then atomically rename the finished manifest to a unique, chronologically sortable `*.job.json` filename in the inbox. Run the same command from a local service or manually.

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

Each job commits atomically. Repeated manifests produce no new work. A malformed or incomplete job exits 2 and leaves previous successful runs intact. Repair or move the failing manifest out of the ready inbox so the scan can continue. Later snapshots must preserve chronological order and catalog pins must descend from the prior pin. Catalog pins, receipt hashes, exact case decisions, and drafts remain available by run number.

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

`--queue` returns outstanding items and the exact fingerprints the operator can acknowledge. An acknowledgment applies to the displayed decision. A changed finding can require a fresh acknowledgment. `--report` reads the latest stored run, or use `--report RUN` for history. It includes counts, exact-ID evidence references, required evidence and a local draft comment when the run has material decisions. `--ack` changes local review state only.

For unattended delivery, invoke the inbox command from an existing local job runner. A Linux user timer can run a oneshot service with the same command at startup and every few minutes. Send the service's exit status to normal local monitoring and read `--queue` when the service reports new attention. The inbox scan and SQLite transaction allow safe retries after restart. An empty result is a successful run with no new work. This process reads local evidence and never edits the issue or catalog.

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
evidence for the exact AppId. A single agreed declared audience is stored as
`SignInAudience` in the entry's evidence and can update an existing entry
in either partition. The evidence includes binding IDs that resolve back to
the accepted run. Keep the state database and source receipts in private
custody.

The candidate is an unreferenced commit in the local object store. Keep it
reachable with a private local ref if it must survive Git garbage collection.
Compare the independently regenerated review's SHA-256 with `reviewSha256`
in the staging summary. Follow the [publication review procedure](catalog-candidate-ingestion.md#publish-a-reviewed-catalog-update)
to inspect the exact diff and record approval before publication.
