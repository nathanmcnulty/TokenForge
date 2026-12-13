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

Set `received_zip` to the received file, `kit_sha256` to the SHA-256 from
the trusted channel, and `kit_dir` to a fresh directory name under a private
local parent. Run the block in Bash. It verifies a private copy of the
archive before extracting those same bytes. A hash mismatch stops before
creating the kit directory.

```bash
(
  set -euo pipefail
  umask 077
  [[ "$kit_sha256" =~ ^[0-9a-f]{64}$ ]]
  scratch=$(mktemp -d)
  trap 'rm -r -- "$scratch"' EXIT
  cp -- "$received_zip" "$scratch/kit.zip"
  printf '%s  %s\n' "$kit_sha256" "$scratch/kit.zip" | sha256sum --check
  mkdir -- "$kit_dir"
  python3 -I -B -m zipfile -e "$scratch/kit.zip" "$kit_dir"
)
```

Read `MANIFEST.json` and compare its `sourceCommit` with the separately
received source commit. From the extracted root, open the exercise or the
review guide and use the bundled scripts. For a received chain export,
retain the separate chain manifest and catalog pack pins and pass them
explicitly to `replay-chain`. The archive digest covers the toolkit itself.
