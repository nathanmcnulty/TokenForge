"""Package the standalone offline catalog review tools from one local Git commit."""

import argparse
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from tokenforge_offline_catalog import OfflineCatalog


promote_output = import_module('New-TokenForgeRuntimePackages').promote_output
ARCHIVE = 'TokenForge-offline-review-kit.zip'
MANIFEST = 'MANIFEST.json'
SOURCE_PATHS = (
    'THIRD-PARTY-NOTICES.md',
    'docs/offline-catalog-review.md',
    'docs/offline-review-kit.md',
    'docs/walkthroughs/offline-catalog-review.md',
    'examples/offline-catalog-review/make_fixture.py',
    'examples/offline-catalog/snapshot/applications.json',
    'examples/offline-catalog/snapshot/applications.non-verified.json',
    'examples/offline-catalog/snapshot/applications.verified-evidence.json',
    'scripts/Compare-TokenForgeObservedClientAudits.py',
    'scripts/Measure-TokenForgeObservedClientAudit.py',
    'scripts/Measure-TokenForgeVerifiedCoverage.py',
    'scripts/New-TokenForgeRuntimePackages.py',  # Shared atomic output promotion.
    'scripts/Replay-TokenForgeGrantConsentAudit.py',
    'scripts/Report-TokenForgeCatalogRefresh.py',
    'scripts/Run-TokenForgeCatalogReview.py',
    'scripts/Stage-TokenForgeCatalogAudienceReview.py',
    'scripts/tokenforge_catalog_candidate.py',
    'scripts/tokenforge_catalog_metadata.py',
    'scripts/tokenforge_offline_catalog.py',
    'scripts/tokenforge_refresh_sources.py',
)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode('utf-8')


def describe(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read_sources(repo, commit):
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Use a full lowercase 40-character SHA-1 source commit ID')
    # Do not inherit overrides such as GIT_DIR, config injection or an object directory.
    env = {
        'PATH': os.environ.get('PATH', os.defpath),
        'LC_ALL': 'C',
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': os.devnull,
    }
    object_format = subprocess.check_output(
        ['git', '--no-replace-objects', '-C', repo, 'rev-parse', '--show-object-format'],
        env=env, stderr=subprocess.DEVNULL, timeout=30,
    ).strip()
    if object_format != b'sha1':
        raise ValueError('The source repository must use SHA-1 object IDs')
    source = OfflineCatalog(repo, commit, git_env=env)
    tree = source._read('ls-tree', '--full-tree', '-rz', commit, '--', *SOURCE_PATHS)
    objects = {}
    for entry in tree.split(b'\0')[:-1]:
        metadata, name = entry.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        path = name.decode('utf-8')
        if path not in SOURCE_PATHS or kind != b'blob' or mode not in (b'100644', b'100755'):
            raise ValueError(f'Expected an allowlisted regular source file: {path}')
        objects[path] = oid.decode('ascii')
    missing = set(SOURCE_PATHS) - objects.keys()
    if missing:
        raise ValueError('Source commit is missing kit files: ' + ', '.join(sorted(missing)))
    return {path: source._read('cat-file', 'blob', oid) for path, oid in objects.items()}


def make_kit(repo, commit, output):
    if output.exists() or output.is_symlink():
        raise ValueError('Kit output already exists. Choose a fresh directory.')
    files = read_sources(repo, commit)
    manifest = {
        'format': 'TokenForgeOfflineReviewKit',
        'schemaVersion': 1,
        'sourceCommit': commit,
        'files': {path: describe(raw) for path, raw in files.items()},
    }
    files[MANIFEST] = json_bytes(manifest)
    with TemporaryDirectory(prefix='.tokenforge-kit-', dir=output.parent) as scratch:
        stage = Path(scratch) / 'kit'
        stage.mkdir(mode=0o700)
        archive_path = stage / ARCHIVE
        with ZipFile(archive_path, 'x') as archive:
            for path, raw in sorted(files.items()):
                entry = ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
                entry.create_system = 3  # Unix.
                entry.external_attr = (stat.S_IFREG | 0o600) << 16
                archive.writestr(entry, raw, compress_type=ZIP_STORED)
        result = {
            'sourceCommit': commit,
            'archive': ARCHIVE,
            **describe(archive_path.read_bytes()),
        }
        promote_output(stage, output)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--source-repo', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output-directory', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = make_kit(args.source_repo, args.source_commit, args.output_directory)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'Offline review kit failed: {exc}\n')
    print(json_bytes(result).decode('utf-8'), end='')


if __name__ == '__main__':
    main()
