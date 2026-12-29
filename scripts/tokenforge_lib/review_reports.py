"""Write and independently verify private review-chain report bundles."""

import errno
import hashlib
import os
import re
from contextlib import contextmanager
from pathlib import Path

from tokenforge_lib.catalog_pack import chain_catalog
from tokenforge_offline_catalog import canonical, decode
from tokenforge_lib.review_chain import (
    CHAIN_REPORT_FORMATS, OPTIONAL_CHAIN_REPORT, replay_chain_reports,
)
from tokenforge_lib.review_files import (
    HASH_CHUNK_BYTES, ReviewInputError, SHA256, digest, encoded, open_evidence,
    output_transaction, private_write, require_digest, validate_header,
)

CHAIN_REPORT_MANIFEST = 'TokenForgeCatalogReviewChainReportManifest'


def report_chain(args, rounds):
    output = args.output.parent.resolve(strict=True) / args.output.name
    if any(output.is_relative_to(Path(root).resolve()) for root, _ in rounds):
        raise ReviewInputError('Chain report output cannot be inside a source round')
    names = tuple(CHAIN_REPORT_FORMATS)
    if args.metadata_app is None:
        names = tuple(name for name in names if name != OPTIONAL_CHAIN_REPORT)

    def write_reports(stage):
        with chain_catalog(args) as (repo, env):
            reports = replay_chain_reports(repo, rounds, names, metadata_app=args.metadata_app,
                                           metadata_field=args.metadata_field, git_env=env)
        files = {}
        for name, report in reports.items():
            raw = encoded(report)
            private_write(stage / name, raw)
            files[name] = digest(raw)
        sources = [{'bundleSha256': row['bundleSha256'], 'catalogCommit': row['catalogCommit']}
                   for row in reports['replay.json']['rounds']]
        manifest = canonical({'format': CHAIN_REPORT_MANIFEST, 'schemaVersion': 1,
                              'files': files, 'rounds': sources})
        private_write(stage / 'manifest.json', manifest)
        return {'format': 'TokenForgeCatalogReviewChainReport', 'schemaVersion': 1,
                'manifest': 'manifest.json', 'manifestSha256': digest(manifest)}

    return output_transaction(output, write_reports)


@contextmanager
def open_report_directory(path):
    # Anchor file opens and enumeration to one directory, with no symlink traversal.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root, *parts = path.absolute().parts
    directory = os.open(root, flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


def reject_sparse_report(stream, info):
    # Preallocated unwritten extents can still be reported as holes.
    if info.st_size == 0 or not hasattr(os, 'SEEK_HOLE'):
        return
    try:
        hole = os.lseek(stream.fileno(), 0, os.SEEK_HOLE)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
            raise
    else:
        if hole < info.st_size:
            raise ReviewInputError('Report bundle files must not contain sparse holes')
    finally:
        stream.seek(0)


def verify_report_file(directory, name, pin, *, read_manifest=False):
    with open_evidence(name, None, dir_fd=directory) as stream:
        info = os.fstat(stream.fileno())
        reject_sparse_report(stream, info)
        remaining = info.st_size
        checksum = hashlib.sha256()
        while remaining:
            chunk = stream.read(min(HASH_CHUNK_BYTES, remaining))
            if not chunk:
                break
            checksum.update(chunk)
            remaining -= len(chunk)
        if remaining or stream.read(1):
            raise ReviewInputError('Report bundle file changed size during verification')
        require_digest(checksum.hexdigest(), pin)
        if read_manifest:
            # Allocate only after verifying the pin, and authenticate the bytes
            # that will actually be parsed in case the descriptor was modified.
            stream.seek(0)
            raw = stream.read(info.st_size)
            if len(raw) != info.st_size or stream.read(1):
                raise ReviewInputError('Report bundle file changed size during verification')
            require_digest(digest(raw), pin)
            return raw


def verify_chain_report(path, pin):
    if not SHA256.fullmatch(pin):
        raise ReviewInputError('Expected an exact manifest SHA-256 pin')
    with open_report_directory(path) as directory:
        raw = verify_report_file(directory, 'manifest.json', pin, read_manifest=True)
        try:
            manifest = decode(raw.decode('utf-8'))
        except (ValueError, RecursionError) as exc:
            raise ReviewInputError('Report manifest must be strict UTF-8 JSON with unique keys') from exc
        validate_header(manifest, CHAIN_REPORT_MANIFEST, {'files', 'rounds'})
        files = manifest['files']
        required = CHAIN_REPORT_FORMATS.keys() - {OPTIONAL_CHAIN_REPORT}
        if (not isinstance(files, dict) or not required <= files.keys() <= CHAIN_REPORT_FORMATS.keys()
                or any(not isinstance(value, str) or not SHA256.fullmatch(value) for value in files.values())):
            raise ReviewInputError('Report manifest requires the standard filenames and exact file pins')
        rounds = manifest['rounds']
        if not isinstance(rounds, list) or not rounds:
            raise ReviewInputError('Report manifest requires a nonempty ordered rounds array')
        seen = set()
        for row in rounds:
            if (not isinstance(row, dict) or row.keys() != {'bundleSha256', 'catalogCommit'}
                    or not isinstance(row['bundleSha256'], str) or not SHA256.fullmatch(row['bundleSha256'])
                    or not isinstance(row['catalogCommit'], str) or not re.fullmatch(r'[a-f0-9]{40}', row['catalogCommit'])
                    or row['bundleSha256'] in seen):
                raise ReviewInputError('Report manifest requires distinct round pins and full catalog commits')
            seen.add(row['bundleSha256'])

        missing = {'manifest.json', *files}
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name not in missing or not entry.is_file(follow_symlinks=False):
                    raise ReviewInputError('Report directory contains unexpected or non-regular entries')
                missing.remove(entry.name)
        if missing:
            raise ReviewInputError('Report directory is missing manifest-listed files')
        for name, expected in files.items():
            verify_report_file(directory, name, expected)

    return {'manifest': 'manifest.json', 'manifestSha256': pin, 'files': files,
            'roundCount': len(rounds), 'rounds': rounds}
