#!/usr/bin/env python3
"""Verify a private Linux evidence staging directory and rename it to a fresh sibling."""

import json
import os
import sys


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib import evidence_archive as archive
from tokenforge_lib import evidence_rename as publication


def promote(path, pin, name):
    parent_path, separator, source = path.rstrip("/").rpartition("/")
    if not publication.valid_basename(source):
        raise archive.VerificationError("staging path must name a directory entry")
    if not publication.valid_basename(name) or name == source:
        raise archive.VerificationError("choose a fresh sibling basename")
    pin = archive.normalize_pin(pin)
    with archive.archive_root(parent_path or ("/" if separator else ".")) as parent:
        directory = os.open(source, archive.DIRECTORY_FLAGS, dir_fd=parent)
        try:
            opened = os.fstat(directory)
            if opened.st_mode & 0o077:
                raise archive.VerificationError("staging directory permissions must be private")
            archive.verify_open_directory(directory, pin)
            current = os.stat(source, dir_fd=parent, follow_symlinks=False)
            if not os.path.samestat(opened, current):
                raise archive.VerificationError("staging directory identity changed during verification")
            publication.rename_noreplace(parent, source, name)
        finally:
            os.close(directory)
    return {"manifest_sha256": pin, "name": name}


def main():
    parser = archive.ArgumentParser(
        prog="Promote-TokenForgeEvidenceArchive.py", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("staging_directory")
    parser.add_argument("--manifest-sha256", required=True, help="independently recorded SHA-256")
    parser.add_argument("--name", required=True, help="fresh sibling basename")
    args = parser.parse_args()
    try:
        result = promote(args.staging_directory, args.manifest_sha256, args.name)
    except archive.VerificationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except FileExistsError:
        print("error: destination already exists", file=sys.stderr)
        return 1
    except OSError:
        print("error: could not read or atomically promote the staging directory", file=sys.stderr)
        return 1
    except RecursionError:
        print("error: archive directory nesting exceeds the traversal limit", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
