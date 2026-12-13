#!/usr/bin/env python3
"""Seal a private Linux evidence staging directory with a GNU SHA-256 manifest."""

from contextlib import closing
import hashlib
from importlib import import_module
import json
import os
import sys


sys.dont_write_bytecode = True
archive = import_module("Verify-TokenForgeEvidenceArchive")

# Linux pathname arguments allow 4096 bytes including the terminating NUL.
LINUX_PATH_MAX = 4096


def manifest_name(path):
    escaped = path.replace(b"\\", b"\\\\").replace(b"\n", b"\\n").replace(b"\r", b"\\r")
    return (b"\\" if escaped != path else b""), b"./" + escaped


def seal(path):
    with archive.archive_root(path) as directory:
        if os.fstat(directory).st_mode & 0o077:
            raise archive.VerificationError("staging directory permissions must be private")
        try:
            os.stat(archive.MANIFEST, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise archive.VerificationError("manifest already exists")

        records = []
        manifest_size = 0
        total = 0
        with closing(archive.payload_files(directory)) as files:
            for parent, name, relative_path in files:
                if len(b"./") + len(relative_path) >= LINUX_PATH_MAX:
                    raise archive.VerificationError("payload path exceeds the Linux GNU checksum limit")
                marker, encoded = manifest_name(relative_path)
                manifest_size += len(marker) + 64 + 2 + len(encoded) + 1
                if manifest_size > archive.MANIFEST_LIMIT:
                    raise archive.VerificationError("manifest exceeds the 16 MiB limit")
                with archive.regular_file(parent, name) as (stream, metadata):
                    digest = archive.file_digest(stream, metadata.st_size)
                    total += metadata.st_size
                records.append((relative_path, marker + digest + b"  " + encoded + b"\n"))
        records.sort()

        manifest_digest = hashlib.sha256()
        # O_TMPFILE keeps the inode off the inventory until the no-clobber link.
        # linkat follows the procfs fd reference without AT_EMPTY_PATH privileges.
        fd = os.open(b".", os.O_TMPFILE | os.O_WRONLY, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                os.fchmod(fd, 0o600)
                for _, record in records:
                    stream.write(record)
                    manifest_digest.update(record)
                stream.flush()
                os.fsync(fd)
            try:
                os.link(
                    f"/proc/self/fd/{fd}", archive.MANIFEST,
                    dst_dir_fd=directory, follow_symlinks=True,
                )
            except FileExistsError:
                raise archive.VerificationError("manifest already exists") from None
        finally:
            os.close(fd)
    return {
        "manifest_sha256": manifest_digest.hexdigest(),
        "file_count": len(records),
        "bytes_verified": total,
    }


def main():
    parser = archive.ArgumentParser(
        prog="New-TokenForgeEvidenceManifest.py", description=__doc__, allow_abbrev=False,
    )
    parser.add_argument("staging_directory")
    args = parser.parse_args()
    try:
        if not args.staging_directory:
            raise archive.VerificationError("staging directory is required")
        result = seal(args.staging_directory)
    except archive.VerificationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("error: could not read staging or install the manifest", file=sys.stderr)
        return 1
    except RecursionError:
        print("error: staging directory nesting exceeds the traversal limit", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
