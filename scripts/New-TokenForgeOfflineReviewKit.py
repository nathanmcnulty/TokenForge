"""Package the standalone offline catalog review tools from one local Git commit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from tokenforge_offline_catalog import OfflineCatalog
from tokenforge_lib.output_promotion import promote_output


ARCHIVE = 'TokenForge-offline-review-kit.zip'
MANIFEST = 'MANIFEST.json'
REVIEW = 'scripts/Run-TokenForgeCatalogReview.py'
LEGACY_PACKAGER = 'scripts/New-TokenForgeRuntimePackages.py'
COMMON_SOURCE_PATHS = (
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
    'scripts/Replay-TokenForgeGrantConsentAudit.py',
    'scripts/Report-TokenForgeCatalogRefresh.py',
    REVIEW,
    'scripts/Stage-TokenForgeCatalogAudienceReview.py',
    'scripts/tokenforge_catalog_candidate.py',
    'scripts/tokenforge_catalog_metadata.py',
    'scripts/tokenforge_offline_catalog.py',
    'scripts/tokenforge_refresh_sources.py',
)
REVIEW_MODULES = (
    'scripts/tokenforge_lib/audience_parent.py',
    'scripts/tokenforge_lib/audience_receipts.py',
    'scripts/tokenforge_lib/audience_review.py',
    'scripts/tokenforge_lib/audit_comparison.py',
    'scripts/tokenforge_lib/catalog_pack.py',
    'scripts/tokenforge_lib/grant_replay.py',
    'scripts/tokenforge_lib/metadata_claims.py',
    'scripts/tokenforge_lib/observed_audit.py',
    'scripts/tokenforge_lib/output_promotion.py',
    'scripts/tokenforge_lib/refresh_coverage.py',
    'scripts/tokenforge_lib/refresh_metadata.py',
    'scripts/tokenforge_lib/refresh_provenance.py',
    'scripts/tokenforge_lib/refresh_report.py',
    'scripts/tokenforge_lib/refresh_rounds.py',
    'scripts/tokenforge_lib/refresh_scope_queues.py',
    'scripts/tokenforge_lib/refresh_timeline.py',
    'scripts/tokenforge_lib/review_cases.py',
    'scripts/tokenforge_lib/review_chain.py',
    'scripts/tokenforge_lib/review_export.py',
    'scripts/tokenforge_lib/review_files.py',
    'scripts/tokenforge_lib/review_history.py',
    'scripts/tokenforge_lib/review_plan.py',
    'scripts/tokenforge_lib/review_reports.py',
    'scripts/tokenforge_lib/review_rounds.py',
    'scripts/tokenforge_lib/verified_coverage.py',
)
SOURCE_PATHS = COMMON_SOURCE_PATHS + ('scripts/tokenforge_lib/__init__.py',) + REVIEW_MODULES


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
    # Both layouts have fixed allowlists. Use the legacy layout only when the
    # pinned review command identifies it and none of the new modules are present.
    candidates = (*SOURCE_PATHS, LEGACY_PACKAGER)
    tree = source._read('ls-tree', '--full-tree', '-rz', commit, '--', *candidates)
    objects = {}
    for entry in tree.split(b'\0')[:-1]:
        metadata, name = entry.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        path = name.decode('utf-8')
        if path not in candidates:
            raise ValueError(f'Expected an allowlisted regular source file: {path}')
        objects[path] = (mode, kind, oid)

    def read_regular(path):
        mode, kind, oid = objects[path]
        if kind != b'blob' or mode not in (b'100644', b'100755'):
            raise ValueError(f'Expected an allowlisted regular source file: {path}')
        return source._read('cat-file', 'blob', oid.decode('ascii'))

    files = {}
    paths = SOURCE_PATHS
    if REVIEW in objects and not (objects.keys() & REVIEW_MODULES):
        files[REVIEW] = read_regular(REVIEW)
        if b"\npromote_output = import_module('New-TokenForgeRuntimePackages').promote_output\n" in files[REVIEW]:
            paths = (*COMMON_SOURCE_PATHS, LEGACY_PACKAGER)
    missing = set(paths) - objects.keys()
    if missing:
        raise ValueError('Source commit is missing kit files: ' + ', '.join(sorted(missing)))
    files.update((path, read_regular(path)) for path in paths if path not in files)
    return files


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
