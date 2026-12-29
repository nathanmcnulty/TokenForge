#!/usr/bin/env python3
"""Make a read-only, verified Linux backup or restore of one pinned evidence inventory."""

from contextlib import contextmanager
import json
import os
import sys
import uuid

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib import evidence_archive as archive
from tokenforge_lib import evidence_copy as archive_copy
from tokenforge_lib import evidence_inventory as inventory
from tokenforge_lib import evidence_rename as publication
from tokenforge_lib.fs_safe import DIRECTORY_FLAGS, open_checked_file, open_dir_nofollow, single_file_info


def require(condition):
    if not condition:
        raise archive.VerificationError("invalid inventory copy")


def check_sources(root, records, parent):
    """Tighten the ordinary archive verifier's link policy for backups."""
    archive_copy.require_outside_source(root, parent)
    destination = os.fstat(parent)
    devices = {os.fstat(root).st_dev}
    identities = {inventory.directory_identity(root)}
    entries = set(os.listdir(root))
    for name, _ in records:
        require(name in entries)
        source = os.open(name, DIRECTORY_FLAGS, dir_fd=root)
        try:
            identity = inventory.directory_identity(source)
            require(identity not in identities)
            identities.add(identity)
            devices.add(identity[0])
            devices.add(single_file_info(source, archive.MANIFEST).st_dev)
            for directory, leaf, _ in archive.payload_files(source, excluded_directory=destination):
                devices.add(single_file_info(directory, leaf).st_dev)
        finally:
            os.close(source)
    return destination.st_dev in devices


def walk_error(error):
    raise error


def make_read_only(stage):
    # Children first so a failure leaves only private scratch to unlock for cleanup.
    for _, _, files, directory in os.fwalk(".", topdown=False, dir_fd=stage, onerror=walk_error):
        for name in files:
            info = single_file_info(directory, name)
            with open_checked_file(directory, name, info) as stream:
                os.fchmod(stream.fileno(), 0o400)
                os.fsync(stream.fileno())
        os.fchmod(directory, 0o500)
        os.fsync(directory)


@contextmanager
def staging(parent, name):
    require(publication.valid_basename(name))
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError
    scratch = ".tokenforge-backup-" + uuid.uuid4().hex
    require(scratch != name)
    os.mkdir(scratch, 0o700, dir_fd=parent)
    installed = False
    try:
        stage = os.open(scratch, DIRECTORY_FLAGS, dir_fd=parent)
        try:
            yield scratch, stage
            current = os.stat(scratch, dir_fd=parent, follow_symlinks=False)
            require(os.path.samestat(current, os.fstat(stage)))
            publication.rename_noreplace(parent, scratch, name)
            installed = True
            os.fsync(parent)
        finally:
            try:
                if not installed:
                    for _, _, _, directory in os.fwalk(".", dir_fd=stage, onerror=walk_error):
                        os.fchmod(directory, 0o700)
                    archive_copy.clear_stage(stage)
            finally:
                os.close(stage)
    finally:
        if not installed:
            os.rmdir(scratch, dir_fd=parent)


def backup(source_path, output_path, snapshot, pin):
    require(source_path and output_path and inventory.is_sha256(pin))
    pin = pin.lower()
    snapshot_parent, snapshot_name = os.path.split(snapshot)
    with open_dir_nofollow(snapshot_parent or ".") as directory:
        snapshot_device = single_file_info(directory, snapshot_name).st_dev
    records = inventory.snapshot_rows(inventory.read_snapshot(snapshot, pin))
    data = inventory.read_pinned_file(snapshot, pin, "snapshot")
    parent_path, name = os.path.split(output_path.rstrip("/"))
    parent_path = parent_path or "."
    with open_dir_nofollow(source_path) as source, open_dir_nofollow(parent_path) as parent:
        same_volume = check_sources(source, records, parent) or snapshot_device == os.fstat(parent).st_dev
        with staging(parent, name) as (scratch, stage):
            stage_path = os.path.join(parent_path, scratch)
            with archive_copy.open_copy(stage, b"snapshot.json") as stream:
                stream.write(data)
            os.mkdir("archives", 0o700, dir_fd=stage)
            copies = os.path.join(stage_path, "archives")
            for basename, manifest_pin in records:
                archive_copy.restore(os.path.join(source_path, basename), manifest_pin, os.path.join(copies, basename))
            make_read_only(stage)

            # Restore hashes the source stream. Independently reopen the destination.
            copied = inventory.read_snapshot(os.path.join(stage_path, "snapshot.json"), pin)
            rows = inventory.snapshot_rows(copied)
            require(rows == records and set(os.listdir(stage)) == {"archives", "snapshot.json"})
            with open_dir_nofollow(copies) as root:
                require(set(os.listdir(root)) == {name for name, _ in rows})
                files, size = inventory.verify_archives(root, rows)
    return {"snapshot_sha256": pin, "archive_count": len(records), "file_count": files,
            "bytes_verified": size, "destination_verified": True, "same_volume": same_volume,
            "independent_storage_verified": False}


def main():
    parser = archive.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive_root")
    parser.add_argument("output_directory", help="fresh directory outside the archive root")
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--snapshot-sha256", required=True, help="independently recorded SHA-256")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        receipt = backup(args.archive_root, args.output_directory, args.snapshot, args.snapshot_sha256)
    except FileExistsError:
        print("error: destination or staging entry already exists", file=sys.stderr)
        return 1
    except (archive.VerificationError, OSError, ValueError, RecursionError):
        print("error: inventory backup or destination verification failed", file=sys.stderr)
        return 1
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
