#!/usr/bin/env python3
"""Verify the local archives listed in an independently pinned inventory snapshot."""

import json
import os
import sys


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib import evidence_archive as archive
from tokenforge_lib import evidence_inventory as inventory


def main():
    parser = archive.ArgumentParser(
        prog="Verify-TokenForgeEvidenceInventory.py", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("archive_root")
    parser.add_argument("--snapshot", required=True, help="local frozen inventory JSON")
    parser.add_argument("--snapshot-sha256", required=True, help="independently recorded SHA-256")
    args = parser.parse_args()
    try:
        if not args.archive_root:
            raise archive.VerificationError("archive root is required")
        if not inventory.is_sha256(args.snapshot_sha256):
            raise archive.VerificationError("expected snapshot SHA-256 must have 64 hex digits")
        pin = args.snapshot_sha256.lower()
        records = inventory.snapshot_rows(inventory.read_snapshot(args.snapshot, pin))
        with archive.archive_root(args.archive_root) as root:
            files, size = inventory.verify_archives(root, records)
    except archive.VerificationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("error: could not read the archive root", file=sys.stderr)
        return 1
    print(json.dumps({
        "snapshot_sha256": pin, "archive_count": len(records), "file_count": files, "bytes_verified": size,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
