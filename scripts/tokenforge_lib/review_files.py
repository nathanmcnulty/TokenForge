"""Verify private evidence pins and publish complete review directories."""

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory

from tokenforge_lib.output_promotion import promote_output

SHA256 = re.compile(r'[a-f0-9]{64}')
FILENAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}')
MAX_RECEIPT = 4 * 1024 * 1024
MAX_FILE = 128 * 1024 * 1024
MAX_BUNDLE = 512 * 1024 * 1024
HASH_CHUNK_BYTES = 1024 * 1024


class ReviewInputError(ValueError):
    pass


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')


def plain_date(value):
    if not isinstance(value, str) or date.fromisoformat(value).isoformat() != value:
        raise ReviewInputError('Expected a date in YYYY-MM-DD form')
    return date.fromisoformat(value)


@contextmanager
def open_evidence(path, limit, *, dir_fd=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or (limit is not None and info.st_size > limit):
            raise ReviewInputError('Evidence input must be a bounded regular file')
        yield stream


def require_digest(actual, expected):
    if not isinstance(expected, str) or not SHA256.fullmatch(expected) or actual != expected:
        raise ReviewInputError('Evidence digest does not match its independent pin')


def file_bytes(path, limit, expected=None):
    with open_evidence(path, limit) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ReviewInputError('Evidence input exceeds its size limit')
    if expected is not None:
        require_digest(digest(raw), expected)
    return raw


def file_digest(path, limit, expected=None, *, destination=None):
    checksum = hashlib.sha256()
    size = 0
    with open_evidence(path, limit) as stream:
        while chunk := stream.read(min(HASH_CHUNK_BYTES, limit - size + 1)):
            size += len(chunk)
            if size > limit:
                raise ReviewInputError('Evidence input exceeds its size limit')
            checksum.update(chunk)
            if destination is not None:
                destination.write(chunk)
    actual = checksum.hexdigest()
    if expected is not None:
        require_digest(actual, expected)
    return actual, size


def open_private_output(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb')


def private_write(path, raw):
    with open_private_output(path) as stream:
        stream.write(raw)


def copy_evidence(source, target, limit, expected):
    # The output transaction discards staged files if copying or verification fails.
    with open_private_output(target) as stream:
        _, size = file_digest(source, limit, expected, destination=stream)
    return size


def output_transaction(output, action):
    if output.exists() or output.is_symlink():
        raise ReviewInputError('Review output already exists. Choose a new round directory.')
    with TemporaryDirectory(prefix='.tokenforge-review-', dir=output.parent) as scratch:
        stage = Path(scratch) / 'round'
        stage.mkdir(mode=0o700)
        summary = action(stage)
        promote_output(stage, output)
    return summary


def validate_header(value, kind, keys):
    if (not isinstance(value, dict) or value.keys() != {'format', 'schemaVersion', *keys}
            or value['format'] != kind or type(value['schemaVersion']) is not int or value['schemaVersion'] != 1):
        raise ReviewInputError(f'Invalid {kind} document')


def inventory(root):
    if root.is_symlink() or not root.is_dir():
        raise ReviewInputError('Expected a local review bundle directory')
    result = {}
    total = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        for path in sorted(directory.iterdir()):
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode) and relative in ('snapshot', 'inputs'):
                pending.append(path)
                continue
            if not stat.S_ISREG(info.st_mode) or len(result) >= 512:
                raise ReviewInputError('Review bundle contains an invalid object or too many files')
            if relative == 'BUNDLE.json':
                continue
            if total + info.st_size > MAX_BUNDLE:
                raise ReviewInputError('Review bundle exceeds its aggregate byte limit')
            checksum, size = file_digest(path, min(MAX_FILE, MAX_BUNDLE - total))
            result[relative] = checksum
            total += size
    return result
