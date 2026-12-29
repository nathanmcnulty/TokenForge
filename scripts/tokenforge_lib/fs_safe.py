"""FD-relative filesystem operations for local worker and evidence state."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import uuid


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


@contextmanager
def open_dir_nofollow(path, parent=None, *, forbidden_prefix=None):
    """Open each ancestor separately and keep the final directory descriptor."""
    fd = None
    try:
        for part in Path(path).parts or ('.',):
            if forbidden_prefix and part.startswith(forbidden_prefix):
                raise ValueError('Invalid directory component')
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=parent)
            if fd is not None:
                os.close(fd)
            fd = parent = child
        yield fd
    finally:
        if fd is not None:
            os.close(fd)


def single_file_info(parent, name):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('Expected a regular file with one link')
    return info


@contextmanager
def open_checked_file(parent, name, info):
    with os.fdopen(os.open(name, FILE_FLAGS, dir_fd=parent), 'rb') as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError('File changed before opening')
        yield stream


def atomic_replace_json(parent, name, value, *, prefix='.health-'):
    data = (json.dumps(value, separators=(',', ':'), sort_keys=True) + '\n').encode()
    scratch = prefix + uuid.uuid4().hex
    fd = os.open(scratch, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(fd, 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        os.replace(scratch, name, src_dir_fd=parent, dst_dir_fd=parent)
    except BaseException:
        os.unlink(scratch, dir_fd=parent)
        raise
    os.fsync(parent)
