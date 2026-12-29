#!/usr/bin/env python3
"""Verify a restored evidence directory against an independently pinned manifest."""

import json
import os
import sys


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib.evidence_archive import ArgumentParser, VerificationError, verify


def main():
    parser = ArgumentParser(
        prog="Verify-TokenForgeEvidenceArchive.py", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("archive_directory")
    parser.add_argument("--manifest-sha256", required=True, help="independently recorded SHA-256")
    args = parser.parse_args()
    try:
        if not args.archive_directory:
            raise VerificationError("archive directory is required")
        result = verify(args.archive_directory, args.manifest_sha256)
    except VerificationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("error: could not read the archive directory or a required entry", file=sys.stderr)
        return 1
    except RecursionError:
        print("error: archive directory nesting exceeds the traversal limit", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
