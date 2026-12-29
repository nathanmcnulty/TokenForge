#!/usr/bin/env python3
"""Seal a private Linux evidence staging directory with a GNU SHA-256 manifest."""

from contextlib import closing, contextmanager
import errno
import hashlib
import json
import os
import secrets
import sys


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib import evidence_archive as archive

# Linux pathname arguments allow 4096 bytes including the terminating NUL.
LINUX_PATH_MAX = 4096
UNSUPPORTED = {errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL}
MISSING_PROC = {errno.ENOENT, errno.ENOTDIR}


def manifest_name(path):
    escaped = path.replace(b"\\", b"\\\\").replace(b"\n", b"\\n").replace(b"\r", b"\\r")
    return (b"\\" if escaped != path else b""), b"./" + escaped


def write_manifest(fd, records):
    digest = hashlib.sha256()
    with os.fdopen(fd, "wb", closefd=False) as stream:
        os.fchmod(fd, 0o600)
        for _, record in records:
            stream.write(record)
            digest.update(record)
        stream.flush()
        os.fsync(fd)
    return digest.hexdigest()


def proc_reference_missing(source):
    try:
        os.stat(source)
    except OSError as error:
        if error.errno in MISSING_PROC:
            return True
        raise
    return False


def link_manifest(source, directory, **kwargs):
    try:
        os.link(source, archive.MANIFEST, dst_dir_fd=directory, **kwargs)
    except FileExistsError:
        raise archive.VerificationError("manifest already exists") from None


def publish_unnamed(directory, records):
    # The inode stays off the inventory until linkat follows its procfs fd
    # reference. None indicates that the publication mechanism is unavailable.
    flag = getattr(os, "O_TMPFILE", 0)
    if not flag:
        return None
    try:
        fd = os.open(b".", flag | os.O_WRONLY, 0o600, dir_fd=directory)
    except OSError as error:
        if error.errno in UNSUPPORTED:
            return None
        raise
    try:
        digest = write_manifest(fd, records)
        source = f"/proc/self/fd/{fd}"
        try:
            link_manifest(source, directory, follow_symlinks=True)
        except OSError as error:
            if error.errno in UNSUPPORTED or (
                error.errno in MISSING_PROC and proc_reference_missing(source)
            ):
                return None
            raise
        return digest
    finally:
        os.close(fd)


def require_identity(directory, name, expected):
    current = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not os.path.samestat(current, expected):
        raise archive.VerificationError("temporary manifest entry changed")


@contextmanager
def cleanup_guard(cleanup, *args):
    failed = False
    try:
        yield
    except BaseException:
        failed = True
        raise
    finally:
        try:
            cleanup(*args)
        except (OSError, archive.VerificationError):
            if not failed:
                raise


@contextmanager
def owned_entry(directory, name, remove, fd=None):
    identity = None

    def remove_owned_entry():
        # If the first metadata read failed, rely on exclusive creation and
        # the stable, trusted parent. Directory removal still requires emptiness.
        if identity is not None:
            require_identity(directory, name, identity)
        remove(name, dir_fd=directory)

    with cleanup_guard(remove_owned_entry):
        identity = (os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if fd is None else os.fstat(fd))
        yield identity


def publish_named(directory, records):
    parent = os.open(b"..", archive.DIRECTORY_FLAGS, dir_fd=directory)
    with cleanup_guard(os.close, parent):
        stage_stat = os.fstat(directory)
        parent_stat = os.fstat(parent)
        if os.path.samestat(stage_stat, parent_stat) or parent_stat.st_dev != stage_stat.st_dev:
            raise archive.VerificationError("manifest fallback requires a separate same-filesystem parent")
        # A bind-mounted parent can alias a directory below staging.
        for _ in archive.payload_files(directory, excluded_directory=parent_stat):
            pass

        scratch = ".tokenforge-manifest-" + secrets.token_hex(16)
        os.mkdir(scratch, mode=0o700, dir_fd=parent)
        with owned_entry(parent, scratch, os.rmdir) as scratch_stat:
            temporary = os.open(scratch, archive.DIRECTORY_FLAGS, dir_fd=parent)
            with cleanup_guard(os.close, temporary):
                if not os.path.samestat(os.fstat(temporary), scratch_stat):
                    raise archive.VerificationError("temporary manifest directory changed")
                name = b"manifest"
                fd = os.open(
                    name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600, dir_fd=temporary,
                )
                with cleanup_guard(os.close, fd):
                    with owned_entry(temporary, name, os.unlink, fd) as file_stat:
                        digest = write_manifest(fd, records)
                        require_identity(temporary, name, file_stat)
                        link_manifest(
                            name, directory, src_dir_fd=temporary, follow_symlinks=False,
                        )
                        return digest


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

        manifest_digest = publish_unnamed(directory, records)
        if manifest_digest is None:
            manifest_digest = publish_named(directory, records)
    return {
        "manifest_sha256": manifest_digest,
        "file_count": len(records),
        "bytes_verified": total,
    }


def main():
    parser = archive.ArgumentParser(
        prog="New-TokenForgeEvidenceManifest.py", description=__doc__, allow_abbrev=False,
    )
    parser.add_argument("staging_directory")
    args = parser.parse_args()
    os.umask(0o077)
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
