"""Validate pinned private candidate receipts, history and their Git bundles."""

from pathlib import Path
from tempfile import TemporaryDirectory

from tokenforge_offline_catalog import CATALOG_PATHS, OfflineCatalog, decode, read_blob
from tokenforge_lib.review_files import (
    MAX_FILE, MAX_RECEIPT, ReviewInputError, copy_evidence, file_bytes, inventory,
    validate_header,
)

REF = 'refs/heads/tokenforge-private-audience-candidate'


def candidate_manifest(root, pin):
    if root.is_symlink():
        raise ReviewInputError('The candidate directory must not be a symlink')
    outer = decode(file_bytes(root / 'BUNDLE.json', MAX_RECEIPT, pin))
    validate_header(outer, 'TokenForgePrivateAudienceCandidate', {'parentCommit', 'candidateCommit', 'files'})
    actual = inventory(root)
    required = {'candidate.bundle', 'acceptance.json', 'candidate-diff.json', 'audit.json', 'rollback.json',
                'trusted-v3.json', *(f'snapshot/{name}' for name in CATALOG_PATHS)}
    if actual != outer['files'] or set(actual) != required:
        raise ReviewInputError('The candidate package files differ from the pin')
    return outer


def import_candidate(root, outer, git, repository):
    files = outer['files']
    revision = outer['candidateCommit']
    with TemporaryDirectory(dir=repository) as scratch:
        bundle = Path(scratch) / 'candidate.bundle'
        copy_evidence(root / 'candidate.bundle', bundle, MAX_FILE, files['candidate.bundle'])
        references = git._read('bundle', 'unbundle', str(bundle.resolve())).decode().splitlines()
    if references != [f'{revision} {REF}']:
        raise ReviewInputError('The Git bundle must contain exactly the private candidate reference')
    candidate = OfflineCatalog(repository, revision, git_env=git.environment)
    if candidate._read('rev-list', '--parents', '-n', '1', revision).decode().strip() != f'{revision} {outer["parentCommit"]}':
        raise ReviewInputError('The candidate does not have exactly the recorded parent')
    for name in CATALOG_PATHS:
        if read_blob(candidate, name)[1]['sha256'] != files[f'snapshot/{name}']:
            raise ReviewInputError('The Git candidate differs from its snapshot')
    manifest = decode(file_bytes(root / 'trusted-v3.json', MAX_RECEIPT, files['trusted-v3.json']))
    if manifest != {'SchemaVersion': 3, 'CatalogRevision': revision, 'PrivateAuditSha256': files['audit.json'],
                   'Files': {name: files[f'snapshot/{name}'] for name in CATALOG_PATHS}}:
        raise ReviewInputError('The candidate trusted manifest does not bind its snapshot and audit')
    return candidate


def previous_review(root, pin, round_receipt):
    previous = candidate_manifest(root, pin)
    files = previous['files']
    acceptance = decode(file_bytes(root / 'acceptance.json', MAX_RECEIPT, files['acceptance.json']))
    if acceptance['reviewBundleSha256'] != round_receipt['previousBundleSha256']:
        raise ReviewInputError('The follow-up review must directly follow the previous candidate’s review round')
    audit = decode(file_bytes(root / 'audit.json', MAX_FILE, files['audit.json']))
    prior = {}
    for client in audit['clients']:
        metadata = client['after']['SignInAudience']
        if 'reviewedValue' in metadata:
            prior[client['AppId']] = {key: metadata[key] for key in ('reviewedValue', 'reviewHistory') if key in metadata}
    if not prior:
        raise ReviewInputError('The previous candidate has no prior audience decisions')
    return previous, prior
