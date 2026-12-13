#!/usr/bin/env python3
"""Verify a restored evidence directory against an independently pinned manifest."""

import argparse
from contextlib import closing, contextmanager, nullcontext
import hashlib
import json
import os
import re
import stat
import sys


MANIFEST = b"SHA256SUMS"
MANIFEST_LIMIT = 16 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
RECORD = re.compile(rb"(\\?)([0-9a-fA-F]{64}) [ *](.+)")
ESCAPES = {b"\\": b"\\", b"n": b"\n", b"r": b"\r"}


class VerificationError(Exception):
    pass


@contextmanager
def archive_root(path):
    # Open each component separately, including the caller-supplied ancestors.
    directory = os.open("/" if path.startswith("/") else ".", DIRECTORY_FLAGS)
    try:
        for component in filter(None, path.split("/")):
            child = os.open(component, DIRECTORY_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


@contextmanager
def regular_file(directory, name):
    if not stat.S_ISREG(os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode):
        raise VerificationError("archive contains a nonregular entry")
    with os.fdopen(os.open(name, FILE_FLAGS, dir_fd=directory), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise VerificationError("archive contains a nonregular entry")
        yield stream, metadata


def decode_name(name, escaped):
    if b"\r" in name or (not escaped and b"\\" in name):
        raise VerificationError("invalid manifest filename encoding")
    if escaped:
        parts = re.split(rb"\\(.)", name)
        if len(parts) == 1 or any(b"\\" in part for part in parts[::2]):
            raise VerificationError("invalid manifest filename escape")
        try:
            parts[1::2] = [ESCAPES[code] for code in parts[1::2]]
        except KeyError:
            raise VerificationError("invalid manifest filename escape") from None
        name = b"".join(parts)
    return name


def parse_manifest(data):
    entries = {}
    if data and not data.endswith(b"\n"):
        raise VerificationError("manifest record lacks a newline terminator")
    for line in data.split(b"\n")[:-1]:
        match = RECORD.fullmatch(line)
        if match is None:
            raise VerificationError("invalid manifest record")
        escaped, digest, name = match.groups()
        name = decode_name(name, escaped).removeprefix(b"./")
        if b"\0" in name or any(part in (b"", b".", b"..") for part in name.split(b"/")):
            raise VerificationError("invalid relative path in manifest")
        if name == MANIFEST or name in entries:
            raise VerificationError("manifest lists itself or a duplicate path")
        entries[name] = digest.lower()
    return entries


def payload_files(directory, prefix=b"", excluded_directory=None):
    """Yield a borrowed parent descriptor, filename and relative path."""
    if excluded_directory is not None and os.path.samestat(os.fstat(directory), excluded_directory):
        raise VerificationError("output directory must be outside the source archive")
    with os.scandir(directory) as children:
        for entry in children:
            name = os.fsencode(entry.name)
            if not prefix and name == MANIFEST:
                continue
            path = prefix + name
            metadata = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(metadata.st_mode):
                child = os.open(name, DIRECTORY_FLAGS, dir_fd=directory)
                try:
                    yield from payload_files(child, path + b"/", excluded_directory)
                finally:
                    os.close(child)
                continue
            if not stat.S_ISREG(metadata.st_mode):
                raise VerificationError("archive contains a nonregular entry")
            yield directory, name, path


def file_digest(stream, size, copy=None):
    digest = hashlib.sha256()
    unread = size
    while unread:
        chunk = stream.read(min(CHUNK_SIZE, unread))
        if not chunk:
            raise VerificationError("evidence file size changed during verification")
        unread -= len(chunk)
        if copy is not None:
            copy.write(chunk)
        digest.update(chunk)
    if os.fstat(stream.fileno()).st_size != size:
        raise VerificationError("evidence file size changed during verification")
    return digest.hexdigest().encode("ascii")


def verify_directory(directory, remaining, manifest_identity, open_copy=None, excluded_directory=None):
    total = 0
    with closing(payload_files(directory, excluded_directory=excluded_directory)) as files:
        for parent, name, path in files:
            expected = remaining.pop(path, None)
            if expected is None:
                raise VerificationError("archive contains an unlisted file")
            with regular_file(parent, name) as (stream, opened):
                if (opened.st_dev, opened.st_ino) == manifest_identity:
                    raise VerificationError("manifest lists an alias of itself")
                with (open_copy(path) if open_copy else nullcontext()) as copy:
                    if file_digest(stream, opened.st_size, copy) != expected:
                        raise VerificationError("evidence file checksum mismatch")
                total += opened.st_size
    return total


def normalize_pin(pin):
    if re.fullmatch(r"[0-9a-fA-F]{64}", pin) is None:
        raise VerificationError("expected manifest SHA-256 must have 64 hex digits")
    return pin.lower()


def verify_open_directory(directory, pin, *, open_copy=None, excluded_directory=None):
    """Verify through a borrowed directory descriptor with a normalized pin."""
    with regular_file(directory, MANIFEST) as (stream, manifest_metadata):
        data = stream.read(MANIFEST_LIMIT + 1)
    if len(data) > MANIFEST_LIMIT:
        raise VerificationError("manifest exceeds the 16 MiB limit")
    if hashlib.sha256(data).hexdigest() != pin:
        raise VerificationError("manifest SHA-256 does not match the supplied pin")
    remaining = parse_manifest(data)
    file_count = len(remaining)
    manifest_identity = (manifest_metadata.st_dev, manifest_metadata.st_ino)
    bytes_verified = verify_directory(directory, remaining, manifest_identity, open_copy, excluded_directory)
    if remaining:
        raise VerificationError("archive is missing a listed file")
    if open_copy is not None:
        with open_copy(MANIFEST) as copy:
            copy.write(data)
    return {"manifest_sha256": pin, "file_count": file_count, "bytes_verified": bytes_verified}


def verify(path, pin):
    pin = normalize_pin(pin)
    with archive_root(path) as directory:
        return verify_open_directory(directory, pin)


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostic can include raw user arguments.
        self.exit(2, "error: invalid arguments (see --help)\n")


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
