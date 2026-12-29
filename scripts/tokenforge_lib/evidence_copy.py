"""Copy and atomically install one pinned archive without following symlinks."""

from contextlib import closing, contextmanager
from functools import partial
import os
import stat
import uuid

from . import evidence_archive as archive
from . import evidence_rename as publication


def require_outside_source(source, parent):
    source_identity = os.fstat(source)
    current = os.dup(parent)
    try:
        while True:
            identity = os.fstat(current)
            if os.path.samestat(identity, source_identity):
                raise archive.VerificationError("output directory must be outside the source archive")
            ancestor = os.open("..", archive.DIRECTORY_FLAGS, dir_fd=current)
            os.close(current)
            current = ancestor
            if os.path.samestat(identity, os.fstat(current)):
                return
    finally:
        os.close(current)


@contextmanager
def open_copy(stage, path):
    components = path.split(b"/")
    directory = os.dup(stage)
    try:
        for name in components[:-1]:
            created = False
            try:
                os.mkdir(name, 0o700, dir_fd=directory)
                created = True
            except FileExistsError:
                pass
            child = os.open(name, archive.DIRECTORY_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
            if created:
                os.fchmod(directory, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(components[-1], flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as copy:
                yield copy
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def clear_stage(stage):
    # Walk iteratively so cleanup still works if source traversal hit Python's
    # recursion limit. Each scandir iterator is relative to an open directory.
    stack = []
    try:
        stack.append((stage, None, os.scandir(stage)))
        while stack:
            directory, name, children = stack[-1]
            entry = next(children, None)
            if entry is None:
                stack.pop()
                children.close()
                if stack:
                    os.close(directory)
                    os.rmdir(name, dir_fd=stack[-1][0])
            elif stat.S_ISDIR(entry.stat(follow_symlinks=False).st_mode):
                child = os.open(entry.name, archive.DIRECTORY_FLAGS, dir_fd=directory)
                try:
                    stack.append((child, entry.name, os.scandir(child)))
                except BaseException:
                    os.close(child)
                    raise
            else:
                os.unlink(entry.name, dir_fd=directory)
    finally:
        for directory, _, children in reversed(stack):
            children.close()
            if directory != stage:
                os.close(directory)


def restore(source_path, pin, output_path):
    if not source_path:
        raise archive.VerificationError("source archive directory is required")
    parent_path, separator, name = output_path.rstrip("/").rpartition("/")
    if not publication.valid_basename(name):
        raise archive.VerificationError("output path must name a fresh directory entry")
    pin = archive.normalize_pin(pin)
    with archive.archive_root(source_path) as source, \
            archive.archive_root(parent_path or ("/" if separator else ".")) as parent:
        require_outside_source(source, parent)
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError

        # A bind-mounted alias can hide its source ancestry from the ".." walk.
        # Check directory identities throughout the source before writing anything.
        parent_identity = os.fstat(parent)
        with closing(archive.payload_files(source, excluded_directory=parent_identity)) as files:
            for _ in files:
                pass

        scratch = ".tokenforge-restore-" + uuid.uuid4().hex
        # It must remain a distinct name even when the caller chooses a stage-like basename.
        while scratch == name:
            scratch = ".tokenforge-restore-" + uuid.uuid4().hex
        os.mkdir(scratch, 0o700, dir_fd=parent)
        published = False
        try:
            stage = os.open(scratch, archive.DIRECTORY_FLAGS, dir_fd=parent)
            try:
                os.fchmod(stage, 0o700)
                result = archive.verify_open_directory(
                    source, pin, open_copy=partial(open_copy, stage),
                    excluded_directory=parent_identity,
                )
                current = os.stat(scratch, dir_fd=parent, follow_symlinks=False)
                if not os.path.samestat(os.fstat(stage), current):
                    raise archive.VerificationError("scratch directory identity changed during restore")
                publication.rename_noreplace(parent, scratch, name)
                published = True
                return result
            finally:
                try:
                    if not published:
                        clear_stage(stage)
                finally:
                    os.close(stage)
        finally:
            if not published:
                os.rmdir(scratch, dir_fd=parent)
