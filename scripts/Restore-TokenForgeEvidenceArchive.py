#!/usr/bin/env python3
"""Copy a local evidence archive verified against an independently pinned manifest."""

import json
import os
import sys


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib import evidence_archive as archive
from tokenforge_lib.evidence_copy import restore


def main():
    parser = archive.ArgumentParser(
        prog="Restore-TokenForgeEvidenceArchive.py", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("archive_directory")
    parser.add_argument("output_directory", help="fresh directory under an existing parent")
    parser.add_argument("--manifest-sha256", required=True, help="independently recorded SHA-256")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = restore(args.archive_directory, args.manifest_sha256, args.output_directory)
    except archive.VerificationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except FileExistsError:
        print("error: output or scratch entry already exists", file=sys.stderr)
        return 1
    except OSError:
        print("error: could not read, copy, or atomically publish the archive", file=sys.stderr)
        return 1
    except RecursionError:
        print("error: archive directory nesting exceeds the traversal limit", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
