"""Transfer bounded pinned catalog Git objects for offline replay."""

import hashlib
import os
import subprocess
from contextlib import contextmanager, nullcontext
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic

from tokenforge_offline_catalog import CATALOG_PATHS, SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH
from tokenforge_lib.review_files import (
    HASH_CHUNK_BYTES, ReviewInputError, SHA256, file_digest, open_private_output,
)

MAX_PACK_BYTES = 512 * 1024 * 1024
MAX_PACK_OBJECTS = 25_000
MAX_TREE_LIST_BYTES = 16 * 1024 * 1024
PACK_GIT_TIMEOUT = 120


def stream_catalog_git(git, env, command, limit, consume, *, stdin=subprocess.DEVNULL):
    deadline = monotonic() + PACK_GIT_TIMEOUT
    with subprocess.Popen([*git, *command], env=env, stdin=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            size = 0
            with DefaultSelector() as selector:
                selector.register(process.stdout, EVENT_READ)
                while True:
                    remaining = deadline - monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise ReviewInputError('Catalog pack Git operation timed out')
                    chunk = process.stdout.read1(min(HASH_CHUNK_BYTES, limit - size + 1))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > limit:
                        raise ReviewInputError('Catalog pack Git output exceeds its size limit')
                    consume(chunk)
            if process.wait(timeout=max(0, deadline - monotonic())):
                raise ReviewInputError('Catalog pack requires readable local Git objects')
        finally:
            if process.poll() is None:
                process.kill()


def isolated_catalog_git_environment():
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH='1',
               GIT_ALLOW_PROTOCOL='', GIT_TERMINAL_PROMPT='0')
    return env


@contextmanager
def import_catalog_pack(path, pin):
    if not SHA256.fullmatch(pin):
        raise ReviewInputError('Catalog pack requires a lowercase SHA-256 pin')
    with TemporaryDirectory(prefix='tokenforge-catalog-') as scratch:
        repo = Path(scratch) / 'catalog.git'
        env = isolated_catalog_git_environment()
        with TemporaryFile(dir=scratch) as staged:
            try:
                actual, size = file_digest(path, MAX_PACK_BYTES, destination=staged)
            except (OSError, ReviewInputError) as exc:
                raise ReviewInputError('Catalog pack must be a readable bounded regular file; check input and TMPDIR') from exc
            if actual != pin:
                raise ReviewInputError('Catalog pack SHA-256 does not match its independent pin')
            staged.seek(0)
            header = os.pread(staged.fileno(), 12, 0)
            if size < 32 or header[:8] != b'PACK\x00\x00\x00\x02':
                raise ReviewInputError('Catalog pack has an invalid Git pack header')
            if not 1 <= int.from_bytes(header[8:], 'big') <= MAX_PACK_OBJECTS:
                raise ReviewInputError('Catalog pack exceeds its object count limit or is empty')
            options = dict(env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=PACK_GIT_TIMEOUT)
            try:
                subprocess.run(['git', 'init', '--quiet', '--bare', '--object-format=sha1', '--template=', repo],
                               stdin=subprocess.DEVNULL, **options)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ReviewInputError('Could not initialize the temporary catalog; check Git and TMPDIR') from exc
            try:
                subprocess.run(['git', '-C', repo, '-c', 'pack.threads=1',
                                'index-pack', '--stdin', '--fsck-objects'], stdin=staged, **options)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ReviewInputError('Could not index the catalog pack; check that the export is complete and TMPDIR has space') from exc
        yield repo, env


def write_catalog_pack(repo, commits, target, *, git_env):
    git = ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '-C', str(repo)]

    def read(*command, data=None):
        result = subprocess.run([*git, *command], env=git_env, input=data, capture_output=True, timeout=30)
        if result.returncode:
            raise ReviewInputError('Catalog pack requires readable local Git objects')
        return result.stdout

    if read('rev-parse', '--show-object-format').strip() != b'sha1':
        raise ReviewInputError('Catalog pack requires a SHA-1 Git repository')
    objects = set()
    fixed_paths = set(CATALOG_PATHS)
    for commit in commits:
        objects.update((commit.encode('ascii'), read('rev-parse', f'{commit}^{{tree}}').strip()))
        listing = bytearray()
        stream_catalog_git(git, git_env, ('ls-tree', '-r', '-t', '-z', '--full-tree', commit),
                           MAX_TREE_LIST_BYTES, listing.extend)
        for entry in listing.split(b'\0')[:-1]:
            metadata, raw_path = entry.split(b'\t', 1)
            mode, kind, oid = metadata.split()
            path = raw_path.decode('utf-8', errors='surrogateescape')
            if kind == b'tree' or (kind == b'blob' and mode in (b'100644', b'100755') and (
                    path in fixed_paths or WEEKLY_SCOPE_PATH.fullmatch(path) or SUPPLEMENTAL_SCOPE_PATH.fullmatch(path))):
                objects.add(bytes(oid))
                if len(objects) > MAX_PACK_OBJECTS:
                    raise ReviewInputError('Catalog pack exceeds its object count limit')
        if len(objects) > MAX_PACK_OBJECTS:
            raise ReviewInputError('Catalog pack exceeds its object count limit')

    ordered = sorted(objects)
    object_list = b'\n'.join(ordered) + b'\n'
    info = read('cat-file', '--batch-check=%(objectname) %(objectsize)', data=object_list).splitlines()
    size = 0
    for oid, row in zip(ordered, info, strict=True):
        actual, length = row.split()
        if actual != oid or not length.isdigit():
            raise ReviewInputError('Catalog pack requires readable local Git objects')
        size += int(length)
        if size > MAX_PACK_BYTES:
            raise ReviewInputError('Catalog pack exceeds its uncompressed size limit')

    checksum = hashlib.sha256()
    with TemporaryFile(dir=target.parent) as source, open_private_output(target) as output:
        source.write(object_list)
        source.seek(0)

        def write(chunk):
            output.write(chunk)
            checksum.update(chunk)

        # An explicit object list avoids traversing commit parents or tree entries.
        stream_catalog_git(git, git_env, ('pack-objects', '--stdout', '--window=0', '--threads=1',
                                         '--compression=6', '--no-reuse-object', '--no-reuse-delta'),
                           MAX_PACK_BYTES, write, stdin=source)
    return checksum.hexdigest()


def chain_catalog(args):
    if args.catalog_pack is None:
        return nullcontext((args.catalog_repo or Path('.'), None))
    return import_catalog_pack(args.catalog_pack, args.catalog_pack_sha256)
