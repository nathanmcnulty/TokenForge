"""Read pinned evidence snapshots and verify the listed archive directories."""

import hashlib
import json
import os
import re

from . import evidence_archive as archive


SNAPSHOT_LIMIT = 1024 * 1024
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
SNAPSHOT_FIELDS = {
    "format", "schemaVersion", "sourceIndex", "sourceIndexChecksum", "sourceIndexSha256", "archives",
}
ROW_FIELDS = {"name", "manifestSha256", "indexLine"}


def is_sha256(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise archive.VerificationError("snapshot contains a duplicate JSON key")
        result[key] = value
    return result


def read_pinned_file(path, pin, label):
    parent, name = os.path.split(path)
    try:
        with archive.archive_root(parent or ".") as directory:
            with archive.regular_file(directory, name) as (stream, _):
                data = stream.read(SNAPSHOT_LIMIT + 1)
    except (OSError, archive.VerificationError):
        raise archive.VerificationError(f"could not read a regular {label} file") from None
    if len(data) > SNAPSHOT_LIMIT:
        raise archive.VerificationError(f"{label} exceeds the 1 MiB limit")
    if hashlib.sha256(data).hexdigest() != pin:
        raise archive.VerificationError(f"{label} SHA-256 does not match the supplied pin")
    return data


def read_snapshot(path, pin):
    data = read_pinned_file(path, pin, "snapshot")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise archive.VerificationError("invalid snapshot JSON") from None


def snapshot_rows(snapshot):
    if (not isinstance(snapshot, dict) or snapshot.keys() != SNAPSHOT_FIELDS
            or snapshot["format"] != "TokenForgeEvidenceIndexPinSnapshot"
            or type(snapshot["schemaVersion"]) is not int or snapshot["schemaVersion"] != 1):
        raise archive.VerificationError("invalid snapshot schema")
    if (not isinstance(snapshot["sourceIndex"], str) or not snapshot["sourceIndex"].strip()
            or not is_sha256(snapshot["sourceIndexChecksum"])
            or not is_sha256(snapshot["sourceIndexSha256"])):
        raise archive.VerificationError("invalid snapshot provenance")
    rows = snapshot["archives"]
    if not isinstance(rows, list) or not rows:
        raise archive.VerificationError("snapshot requires a nonempty archives array")

    names = set()
    records = []
    for number, row in enumerate(rows, 1):
        if (not isinstance(row, dict) or row.keys() != ROW_FIELDS
                or type(row["indexLine"]) is not int or row["indexLine"] < 1
                or not is_sha256(row["manifestSha256"])):
            raise archive.VerificationError(f"row {number}: invalid archive record")
        name = row["name"]
        if (not isinstance(name, str) or name in ("", ".", "..")
                or re.search(r"[/\\\x00\ud800-\udfff]|^[a-zA-Z]:", name)):
            raise archive.VerificationError(f"row {number}: invalid archive name")
        if name in names:
            raise archive.VerificationError(f"row {number}: duplicate archive name")
        names.add(name)
        records.append((name, row["manifestSha256"].lower()))
    return records


def directory_identity(directory):
    metadata = os.fstat(directory)
    return metadata.st_dev, metadata.st_ino


def verify_archives(root, records):
    identities = {directory_identity(root)}
    files = size = 0
    for number, (name, manifest_pin) in enumerate(records, 1):
        try:
            directory = os.open(name, archive.DIRECTORY_FLAGS, dir_fd=root)
            try:
                identity = directory_identity(directory)
                if identity in identities:
                    raise archive.VerificationError("archive directory aliases the root or another row")
                identities.add(identity)
                receipt = archive.verify_open_directory(directory, manifest_pin)
            finally:
                os.close(directory)
        except (OSError, UnicodeError):
            raise archive.VerificationError(f"row {number}: could not read the archive or a required entry") from None
        except RecursionError:
            raise archive.VerificationError(f"row {number}: archive directory nesting exceeds the traversal limit") from None
        except archive.VerificationError as error:
            raise archive.VerificationError(f"row {number}: {error}") from None
        files += receipt["file_count"]
        size += receipt["bytes_verified"]
    return files, size
