# Standalone offline catalog review kit

Use this source archive on Linux with Python 3.10 or later and Git 2.31 or
later. The tools use the Python standard library. Start with the
[fictional review exercise](walkthroughs/offline-catalog-review.md) or replay
a received export using the [catalog pack commands](offline-catalog-review.md#include-the-catalog-for-offline-replay).
The archive includes the review and refresh report commands, their Python
dependencies, and the fictional fixture. To prepare a real review or run
refresh reports against a catalog, supply the local catalog repository and
the independently pinned inputs described by the review guide. A complete
chain export with a pinned catalog pack can replay without that repository.

## Produce the kit

From a local TokenForge worktree that uses SHA-1 object IDs, choose a full
40-character commit ID and an unused output directory under an existing
parent. Use the commit that introduces the kit or a later compatible commit.
The producer requires all allowlisted files, including the kit guide and
the local candidate helper, at that pin.

```bash
python3 -B scripts/New-TokenForgeOfflineReviewKit.py \
  --source-repo "$PWD" --source-commit "$source_commit" \
  --output-directory "$output_directory"
```

The producer reads exact regular-file Git blobs from the named commit. It
uses a fixed allowlist and local Git objects with replacement and transport
disabled. The output directory contains `TokenForge-offline-review-kit.zip`.
The command prints JSON containing the archive name, byte count, SHA-256 and
source commit after the directory is in place. Send the SHA-256 and source
commit over a separate trusted channel. The digest commits to the entire
archive. Inside it, `MANIFEST.json` lists the source commit and the size
and SHA-256 of each payload member. The ZIP uses sorted paths, fixed Unix
file modes and timestamps, and stored entries for reproducibility across
runs without depending on a compression library. The kit carries source
and fictional example data. Keep real evidence and catalog packs separate.

## Verify and extract a received archive

Obtain `scripts/Expand-TokenForgeOfflineReviewKit.py` separately from a
trusted TokenForge checkout or another authenticated source for the receiver.
Copy that single file to a trusted location before receiving the kit. Obtain
the archive SHA-256 and full lowercase 40-character source commit through an
authenticated channel independent of the ZIP. Use the source commit for the
kit payload, which may be older than the receiver.

On Linux with Python 3.10 or later, set `receiver` to the trusted script,
`received_zip` to the archive, `kit_sha256` and `source_commit` to the two
pins, and `kit_dir` to a fresh output name in an existing private local
parent you control.

```bash
python3 -I -B "$receiver" "$received_zip" \
  --archive-sha256 "$kit_sha256" --source-commit "$source_commit" \
  --output-directory "$kit_dir"
```

The receiver uses only the Python standard library and Linux atomic
no-replace rename. It needs no Git checkout or network connection and
treats the extracted files as data. It verifies the SHA-256 of the private
staged archive before opening the ZIP, then checks the v1 manifest, source
commit, complete member inventory, and each payload's size and SHA-256.
The receiver accepts the producer's regular Unix files in stored ZIP
entries. Member paths use ASCII letters, digits, periods, underscores,
hyphens and slash separators. The limits are 64 MiB for the archive,
32 MiB per payload, 1 MiB each for the manifest and ZIP directory,
1,024 ZIP entries, and 32 path components.

On success the receiver publishes the whole directory at once and prints
one JSON receipt with `archiveSha256`, `sourceCommit`, `payloadFiles` and
`payloadBytes`. The counters exclude `MANIFEST.json`. Verification errors
exit nonzero with empty stdout, and an existing destination is preserved.

From the extracted root, open the exercise or the review guide and use the
bundled scripts. For a received chain export, retain the independent chain
manifest and catalog pack pins and pass them explicitly to `replay-chain`.
