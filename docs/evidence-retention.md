# TokenForge evidence retention

On the primary Paseo host, the catalog and audit archive lives at
`/srv/paseo-data/tokenforge-evidence`. Find prior bundles in the TokenForge
memory project at `evidence/index.md`. The index records the host or storage
locator, catalog and tool revisions, input provenance, and manifest digest.
Git contains the tools, synthetic fixtures, and runbook.

Keep required regression inputs reproducible from a clean checkout. Commit
small, reviewed, non-sensitive fixtures under `tests/fixtures/` with their
source and expected hash when byte identity matters. Preserve the original
receipt and compiled artifacts in durable storage. If a receipt needs
redaction, label the fixture separately and keep its digest distinct from
the original. A gitignored worktree cache can disappear with the worktree.

## Save a bundle

1. Create a private staging directory under the archive root. Use `umask 077`
   and a bundle name such as `2026-12-12-d897aae-observed-client-audit`.
2. Copy the reviewed inputs, outputs, and the instructions needed to reproduce
   them. Record which captures are public, which are approved minimized
   tenant evidence, and which are synthetic. Store the original observation
   date separately from the source publication date where both are known.
3. Write `INDEX.json` with the full catalog and tool commits, relative paths
   to the main files, and remaining evidence gaps. Keep the payload tree
   stable from sealing through promotion. Run the manifest writer below
   and save the manifest digest separately from the staging directory.
4. Run the promotion command below with the separately recorded digest and
   a fresh final bundle basename. It verifies staging and atomically renames
   it to that sibling name.
5. Replay an applicable report using the archived inputs. Add the exact
   locator and the pinned SHA-256 of `SHA256SUMS` to `evidence/index.md` in
   TokenForge memory. Record the replay result and any verified backup
   location before closing the work. Workspace `.cache` paths are scratch
   space.

```bash
python3 scripts/New-TokenForgeEvidenceManifest.py "$staging_directory" || exit 1
# Record manifest_sha256 from the JSON receipt separately.
# Set pinned_manifest_sha256 to that recorded digest before promotion.
python3 scripts/Promote-TokenForgeEvidenceArchive.py "$staging_directory" \
    --manifest-sha256 "$pinned_manifest_sha256" --name "$bundle_name" || exit 1
```

The writer requires Linux, Python 3.10 or later, and a staging directory with
no group or other permissions. It uses `O_TMPFILE` and `/proc/self/fd` when
available. If that publication mechanism is unsupported, the writer creates
private scratch in the staging directory's writable parent, which must be
on the same filesystem and outside the payload tree. The filesystem must
support hard links from scratch to staging. Publication atomically links
the complete manifest into the opened staging directory and removes the
scratch entry. Keep the payload, staging path, and directory entries stable
during sealing, and use a parent where other users cannot replace the
writer's scratch entry. The writer seals the complete regular-file
inventory in raw-byte filename order using GNU text records with `./`
paths. Including the `./` prefix and terminating NUL, each unescaped path
must fit within Linux's 4096-byte pathname syscall limit so GNU
`sha256sum -c` can open it from the bundle root. The verifier still accepts
longer paths in independently pinned historic manifests because it opens
one component at a time. The writer installs the completed `SHA256SUMS`
at mode `0600` and fails if it already exists. The writer emits the same
JSON receipt fields as the verifier. Failures exit nonzero with empty stdout
and a path-free diagnostic on stderr.

Promotion requires Linux with Python 3.10 or later and filesystem support
for `renameat2(RENAME_NOREPLACE)`. It opens the private staging directory
through symlink-free ancestors and uses the same opened parent for both
rename operands. The rename preserves permissions and fails if any entry,
including a symlink, occupies the final name. Failed verification or rename
leaves staging in place. The command prints a JSON receipt with
`manifest_sha256` and `name` after a successful rename.

Keep the staging contents, its directory entry, and the parent path stable
through promotion. The command checks the source entry's identity just
before rename. That check and the rename are separate operations, so the
atomic destination protection does not protect against malicious same-user
changes to the source or its contents.

Keep tenant evidence and reports derived from it inside the private archive.
Use minimized records with the exact fields needed for review. Tokens,
credentials, access keys, and SAS URLs have no place in an evidence bundle
or the index. A documented TokenForge Azure container can serve as an
additional location once its access and retention are verified. Record its
container and object path in private memory and verify the uploaded bytes
against the same manifest. The local directory and memory index are the
current default.

## Restore from a locally mounted archive

On Linux with Python 3.10 or later, use the path to the locally mounted
bundle and the manifest digest independently recorded in `evidence/index.md`.
Choose a fresh destination under an existing, trusted parent outside the
source archive.

```bash
python3 scripts/Restore-TokenForgeEvidenceArchive.py "$mounted_archive_directory" \
    "$fresh_output_directory" --manifest-sha256 "$indexed_manifest_sha256"
```

Keep the source tree and caller-supplied paths stable during restore. The
restore uses the verifier's manifest formats and inventory checks. It hashes
payload bytes as it copies them into a private scratch directory under the
output parent. After successful verification it publishes the copy with
`renameat2(RENAME_NOREPLACE)`, which the destination filesystem must support.
An existing destination entry, including one created during the copy, causes
the restore to fail and the scratch copy to be removed.

The copy preserves exact `SHA256SUMS` bytes and all listed file paths and
contents. Its directories use mode `0700` and files use mode `0600`. Empty
directories and source metadata such as timestamps, permissions, and
hard-link relationships are outside the checksum contract. Success emits
the same JSON receipt as verification. Failures exit nonzero with empty
stdout and a path-free diagnostic on stderr.

## Verify a restored bundle

On Linux with Python 3.10 or later, find the bundle's previously recorded
`SHA256SUMS` digest in `evidence/index.md`. Pass that digest independently
of the restored copy.

```bash
python3 scripts/Verify-TokenForgeEvidenceArchive.py "$restored_directory" \
    --manifest-sha256 "$indexed_manifest_sha256"
```

The verifier first hashes the exact manifest bytes, then checks every listed
file's bytes and matches the complete recursive file inventory. The archive
and its supplied path must be free of symlinks. Special files, unlisted files,
missing entries, duplicate paths, and manifest self-references are errors.
Ordinary hard links are checked by name. Empty directories and an empty
manifest for an archive with no payload files are allowed.

Manifests are limited to 16 MiB. The verifier accepts GNU `sha256sum` text
and binary records with either bare relative paths or a single leading
`./`. It preserves filename bytes, including leading and trailing
whitespace and non-UTF-8 bytes, and decodes GNU backslash, newline, and
carriage return escapes. Each record must end in LF. Tagged, NUL-delimited, blank,
unterminated, and noncanonical escaped records are rejected.

Keep the restored tree stable during verification. On success, stdout
contains one JSON object with `manifest_sha256`, `file_count`, and
`bytes_verified`. The counters cover payload files. On failure, the verifier
exits nonzero with empty stdout and a path-free diagnostic on stderr.
Verification covers the pinned manifest and file inventory and bytes.
An application report replay is a separate step.

## Draft an inventory from a pinned index export

On Linux with Python 3.10 or later, use a local UTF-8 export of the private
index and its independently recorded SHA-256. Set the archive names and
digest line numbers from your review of that export. Use a fresh private
output path for the draft.

```bash
umask 077
python3 scripts/New-TokenForgeEvidenceInventory.py \
    --index "$index_export" --index-sha256 "$recorded_index_sha256" \
    --archive "$first_archive_name" "$first_digest_line" \
    --archive "$second_archive_name" "$second_digest_line" "$second_manifest_sha256" \
    > "$snapshot_path" || exit 1
sha256sum -- "$snapshot_path"
```

The export must be a regular file reached without symlinks and at most
1 MiB. Its pin covers the exact bytes, including any UTF-8 BOM and line
endings. Lines are one-based, include frontmatter and blank lines, and
recognize LF, CRLF, and CR. A selected line must contain a whole 64-digit
hex digest bounded by non-word characters or line edges. Repeated copies
of the same digest count once, ignoring case. When several distinct digests
appear, supply the intended manifest digest as the third argument. An
explicit digest must appear on that line.

The case-sensitive archive basename must appear as a whole tab- or
pipe-delimited field, backtick-delimited value, or filesystem locator.
An absolute locator can also appear as an unquoted whitespace-delimited
path in prose. A locator can end at the archive directory or at its
`INDEX.json` or `SHA256SUMS` file. The command checks the selected line and
up to two lines on each side, stopping at Markdown ATX section boundaries,
including empty headings. Heading and locator checks skip backtick and
tilde fences at the start of a line (with up to three leading spaces) or
after bullet markers (`-`, `+`, `*`) or ordered markers (such as `1.` or
`1)`), including indented and nested lists. A list fence closes with a
matching fence aligned to the list item content, with up to three extra
spaces. The section's opening heading can also contain the name or locator. If
the context mentions several archives, the reviewer supplies the intended
name and digest line explicitly. Duplicate archive names are rejected.

The command emits only the v1 JSON to stdout, with rows in request order.
Both `sourceIndexChecksum` and `sourceIndexSha256` record the verified
raw export SHA-256. The provenance label defaults to `evidence/index.md`
and can be set with `--source-index LABEL`. Review the draft and record
its SHA-256 separately for verification. The export SHA-256 pins the
source bytes, each manifest SHA-256 pins an archive's `SHA256SUMS`, and
the snapshot SHA-256 pins the reviewed JSON.

## Verify an inventory from a frozen index snapshot

On Linux with Python 3.10 or later, pass the existing local archive root,
the frozen snapshot file, and the SHA-256 of that file from an independent
record. Keep the snapshot, supplied paths, and archive trees stable during
verification.

```bash
python3 scripts/Verify-TokenForgeEvidenceInventory.py "$archive_root" \
    --snapshot "$snapshot_path" --snapshot-sha256 "$recorded_snapshot_sha256"
```

The command checks the exact snapshot bytes against the supplied pin before
parsing them. It opens each listed archive beneath the root without following
symlinks and runs the single-archive gate against the manifest pin from that
row. Extra directories at the root are ignored. No files are written and
verification runs entirely offline.

The frozen `TokenForgeEvidenceIndexPinSnapshot` format is UTF-8 JSON (at most
1 MiB) with the fields shown in this fictional example.

```json
{
  "format": "TokenForgeEvidenceIndexPinSnapshot",
  "schemaVersion": 1,
  "sourceIndex": "Fictional evidence index",
  "sourceIndexChecksum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "sourceIndexSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "archives": [
    {
      "name": "2030-01-01-example-review",
      "manifestSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "indexLine": 42
    }
  ]
}
```

The three `sourceIndex` fields identify the frozen source index and record
its checksums as provenance. `indexLine` is the positive, one-based line
number in that index. Each digest must be a 64-digit hexadecimal string.
The archive array must contain at least one row. Each name must be a single
directory component. Empty names, dot components, slash, backslash, NUL,
and drive prefixes are invalid. Duplicate JSON keys, duplicate names, and
directory aliases of the root or another row are errors.

Success emits one JSON object with `snapshot_sha256`, `archive_count`,
`file_count`, and `bytes_verified`. File and byte totals cover payloads.
Failure anywhere in the inventory exits nonzero with empty stdout and a
path-free diagnostic on stderr. Row numbers in diagnostics refer to array
positions starting at one.

## Back up a frozen inventory

Use Linux with Python 3.10 or later and a private, trusted output parent
outside the source tree. Use a different storage device for protection
against loss of the source. Keep all paths and inputs stable throughout the
operation. Require symlink-free paths and no mount aliases. Choose a new
generation name each time. Obtain the reviewed snapshot's SHA-256 from an
independent record before reading the copy.

```bash
umask 077
python3 -I -B -S scripts/Backup-TokenForgeEvidence.py "$archive_root" "$fresh_generation" \
    --snapshot "$snapshot_path" --snapshot-sha256 "$recorded_snapshot_sha256" || exit 1
```

The generation contains the exact `snapshot.json` and `archives/` with only
the exact basenames from the snapshot. The source can contain unrelated
bundles. The backup refuses hard-linked inputs, symlinks, special files and
existing destinations. Each archive goes through the pinned restore
primitive. Before a single no-replace rename, the command reopens the copied
snapshot, checks its external pin and verifies the complete copied inventory
against its manifests. The same Linux rename requirement as restore applies.
Copies are read-only (0400 files, 0500 directories). The owner can change
permissions. Use storage-enforced immutability where required.

Save the JSON receipt and generation locator privately, separately from the
copy. Compare `snapshot_sha256`, `archive_count`, `file_count` and
`bytes_verified` with the independent inventory verification. Require exit
zero and `destination_verified: true`. A true `same_volume` means the output
shares a filesystem device with the source root, snapshot or listed evidence.
This can support a restore drill but a single device failure may destroy both
copies. Different device numbers can still share physical storage or a host.
`independent_storage_verified` is always false. Confirm separation operationally.

Failures return nonzero with a generic diagnostic and no success receipt.
Preserve prior generations. The tool cleans up its own failed staging tree
when possible. After an interruption inspect any private `.tokenforge-backup-*`
scratch and any generation without a receipt. A final directory may already
exist if the parent sync failed after rename. Quarantine, investigate and
retry to a fresh path. Never merge partial trees or trust an unverified copy.

## Retention and restore drills

* Back up after each new seal or inventory change and check coverage nightly.
  Keep sealed originals, independent pins, provenance, generations and
  verification receipts for the lifetime of their regression or audit use,
  subject to applicable evidence holds and approved private-data limits.
  Review coverage and storage quarterly. No automatic pruning is performed.
* Keep the latest private [worker health status](lab-worker-health.md) in
  place. If retaining a history, keep redacted observations and alert events
  for 30 days. Follow the [worker log policy](appid-batch-review.md#run-the-read-only-lab-worker-on-paseo).
  Run logrotate daily as the worker account with a private state file,
  retain seven generations and delay compression for in-flight writes.
  Preserve the current worker status, journal, registration markers, run
  receipts, original evidence and review files outside log rotation. Hold
  relevant records during incidents. Never log raw preflight or child stderr.
* Monthly and after storage or tooling changes, restore **all** rows to a
  fresh private location from the backup alone. Use the independently held
  pin and a trusted checkout. Then run the inventory verifier in a separate
  process against the restored archives using the independently retained
  snapshot. Compare totals with the original receipt and replay a representative
  report. Record date, source pin, storage location and result privately.

```bash
python3 -I -B -S scripts/Backup-TokenForgeEvidence.py "$generation/archives" "$fresh_restore" \
    --snapshot "$generation/snapshot.json" --snapshot-sha256 "$recorded_snapshot_sha256" || exit 1
python3 -B -S scripts/Verify-TokenForgeEvidenceInventory.py "$fresh_restore/archives" \
    --snapshot "$independent_snapshot" --snapshot-sha256 "$recorded_snapshot_sha256" || exit 1
```

On any mismatch, retain both trees, alert the evidence owner and investigate
against the original independent pins. Suspend any planned retirement until
a clean drill succeeds. The backup and verification commands never expire
evidence, reports or logs.
