#!/usr/bin/env python3
"""Stage and check an exact, private sign-in audience candidate."""

import argparse
from copy import deepcopy
from datetime import datetime, time, timezone
from importlib import import_module
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from tokenforge_offline_catalog import CATALOG_PATHS, OfflineCatalog, decode, read_blob

rounds = import_module('Run-TokenForgeCatalogReview')
staging = import_module('Stage-TokenForgePublicCatalogUpdate')
ERROR = rounds.ReviewInputError
EVIDENCE = 'applications.verified-evidence.json'
REF = 'refs/heads/tokenforge-private-audience-candidate'


def selected_claims(acceptance, parent_pin, case_rows):
    rounds.validate_header(acceptance, 'TokenForgePrivateAudienceAcceptance',
                           {'reviewBundleSha256', 'acceptedOn', 'decisions'})
    day = rounds.plain_date(acceptance['acceptedOn'])
    decisions = acceptance['decisions']
    if (acceptance['reviewBundleSha256'] != parent_pin or not isinstance(decisions, list)
            or not 1 <= len(decisions) <= 100):
        raise ERROR('An acceptance must pin the review bundle and select up to 100 exact cases')
    cases = {row['caseId']: row for row in case_rows}
    selected = {}
    for choice in decisions:
        if not isinstance(choice, dict) or choice.keys() != {
                'caseId', 'caseEvidenceSha256', 'claimSha256', 'reason'}:
            raise ERROR('Invalid audience acceptance decision fields')
        case = cases.get(choice['caseId'])
        if (case is None or case['appId'] in selected or case['evidenceSha256'] != choice['caseEvidenceSha256']
                or not isinstance(choice['reason'], str) or not 1 <= len(choice['reason'].strip()) <= 512):
            raise ERROR('An acceptance does not match a distinct active case')
        claim = rounds.eligible_audience_claims(case, day).get(choice['claimSha256'])
        if claim is None:
            raise ERROR('An accepted claim must be the latest corroborated approved audience observation')
        selected[case['appId']] = (choice, claim)
    return day, selected


def candidate_documents(base, selected, acceptance_sha):
    documents = [decode(read_blob(base, name)[0]) for name in CATALOG_PATHS]
    evidence = documents[2]['Applications']
    changes = []
    for app_id, (choice, claim) in sorted(selected.items()):
        row = evidence.get(app_id)
        if not isinstance(row, dict) or app_id not in documents[0]['Applications']:
            raise ERROR('The exact app must already be in the verified catalog')
        if row.get('AudienceReviewedEvidenceIds') or row.get('SignInAudienceReview'):
            raise ERROR('An existing catalog audience decision needs separate reconciliation')
        if row.get('SignInAudience') == claim['value']:
            raise ERROR('The selected value already matches the parent catalog')
        before = {'SignInAudience': row.get('SignInAudience')}
        review = {
            'Classification': 'PrivateCandidate', 'ObservedOn': claim['source']['evidenceDate'],
            'SourceSha256': claim['source']['sha256'], 'ClaimSha256': choice['claimSha256'],
            'CaseEvidenceSha256': choice['caseEvidenceSha256'], 'AcceptanceSha256': acceptance_sha,
        }
        row.update(SignInAudience=claim['value'], SignInAudienceReview=review)
        changes.append({'appId': app_id, 'path': EVIDENCE, 'before': before,
                        'after': {'SignInAudience': claim['value'], 'SignInAudienceReview': review}})
    return documents, changes


def isolated_git(root, base):
    repository = root / 'objects.git'
    subprocess.run(['git', 'init', '--bare', '--quiet', repository], capture_output=True, check=True, timeout=15)
    path = base._read('rev-parse', '--path-format=absolute', '--git-path', 'objects').strip()
    if not path.startswith(b'/') or b'\n' in path:
        raise ERROR('Could not locate the pinned parent object database')
    (repository / 'objects/info/alternates').write_bytes(path + b'\n')
    return OfflineCatalog(repository, base.commit), repository


def inputs(args):
    receipt, current, cases = rounds.verify_bundle(args.review_bundle, args.review_bundle_sha256)
    base = OfflineCatalog(args.catalog_repo, receipt['catalogCommit'])
    for name in CATALOG_PATHS:
        if read_blob(base, name)[1]['sha256'] != receipt['files'][f'snapshot/{name}']:
            raise ERROR('The review snapshot differs from the pinned Git parent')
    plan = decode(rounds.file_bytes(args.review_bundle / 'plan.json', rounds.MAX_RECEIPT,
                                    receipt['files']['plan.json']))
    return base, receipt, current, cases, rounds.plain_date(plan['asOf'])


def candidate_audit(current, revision, digest_by_name, documents, selected, accepted_on):
    audit = deepcopy(current)
    audit['catalog']['commit'] = revision
    audit['catalog']['sources'] = [{'path': row['path'], 'sha256': digest_by_name[row['path']]}
                                  for row in audit['catalog']['sources']]
    for client in audit['clients']:
        app_id = client['AppId']
        if app_id in selected:
            _, picked = selected[app_id]
            client['catalogVerification'] = documents[2]['Applications'][app_id]
            client['after']['SignInAudience']['reviewedValue'] = {
                **picked, 'acceptedOn': accepted_on.isoformat(), 'classification': 'privateCandidate',
            }
    return audit


def rollback_spec(receipt, pin):
    return {'reviewBundleSha256': pin, 'catalogCommit': receipt['catalogCommit'],
            'auditSha256': receipt['files']['audit.json'], 'trustedManifestSha256': receipt['files']['trusted-v3.json']}


def stage(args, output):
    base, receipt, current, case_rows, as_of = inputs(args)
    raw = rounds.file_bytes(args.acceptance, rounds.MAX_RECEIPT, args.acceptance_sha256)
    day, selected = selected_claims(decode(raw), args.review_bundle_sha256, case_rows)
    if day < as_of:
        raise ERROR('An acceptance cannot predate the review round')
    documents, changes = candidate_documents(base, selected, args.acceptance_sha256)
    with TemporaryDirectory(dir=output.parent) as scratch:
        git, repository = isolated_git(Path(scratch), base)
        revision = staging.candidate_commit(git, documents, {2},
                                             datetime.combine(day, time.min, timezone.utc),
                                             'Stage private sign-in audience review')
        staging.git_write(git, 'update-ref', REF, revision, data=None)
        staging.git_write(git, 'bundle', 'create', str((output / 'candidate.bundle').resolve()),
                          REF, f'^{base.commit}', data=None)
        (output / 'candidate.bundle').chmod(0o600)
        candidate = OfflineCatalog(repository, revision)
        snapshot = output / 'snapshot'
        snapshot.mkdir(mode=0o700)
        hashes = {}
        for name in CATALOG_PATHS:
            contents, source = read_blob(candidate, name)
            hashes[name] = source['sha256']
            rounds.private_write(snapshot / name, contents)
    audit = rounds.encoded(candidate_audit(current, revision, hashes, documents, selected, day))
    payloads = {
        'acceptance.json': raw,
        'audit.json': audit,
        'candidate-diff.json': rounds.encoded(changes),
        'rollback.json': rounds.encoded(rollback_spec(receipt, args.review_bundle_sha256)),
        'trusted-v3.json': rounds.encoded({'SchemaVersion': 3, 'CatalogRevision': revision,
                                           'Files': hashes, 'PrivateAuditSha256': rounds.digest(audit)}),
    }
    for name, value in payloads.items():
        rounds.private_write(output / name, value)
    manifest = {'format': 'TokenForgePrivateAudienceCandidate', 'schemaVersion': 1,
                'parentCommit': base.commit, 'candidateCommit': revision, 'files': rounds.inventory(output)}
    rounds.private_write(output / 'BUNDLE.json', rounds.encoded(manifest))
    pin = rounds.digest(rounds.encoded(manifest))
    return verify(args, output, pin)


def verify(args, root, pin):
    base, receipt, current, cases, as_of = inputs(args)
    if root.is_symlink():
        raise ERROR('The candidate directory must not be a symlink')
    outer = decode(rounds.file_bytes(root / 'BUNDLE.json', rounds.MAX_RECEIPT, pin))
    rounds.validate_header(outer, 'TokenForgePrivateAudienceCandidate', {'parentCommit', 'candidateCommit', 'files'})
    actual = rounds.inventory(root)
    expected_paths = {'candidate.bundle', 'acceptance.json', 'candidate-diff.json', 'audit.json', 'rollback.json',
                      'trusted-v3.json', *(f'snapshot/{name}' for name in CATALOG_PATHS)}
    if actual != outer['files'] or set(actual) != expected_paths or outer['parentCommit'] != base.commit:
        raise ERROR('The candidate package files or expected parent differ from the pin')

    def read(name):
        return rounds.file_bytes(root / name, rounds.MAX_FILE, actual[name])

    day, selected = selected_claims(decode(read('acceptance.json')), args.review_bundle_sha256, cases)
    if day < as_of:
        raise ERROR('An acceptance cannot predate the review round')
    documents, changes = candidate_documents(base, selected, actual['acceptance.json'])
    if decode(read('candidate-diff.json')) != changes:
        raise ERROR('The semantic diff differs from the accepted fields')
    revision = outer['candidateCommit']
    bundle = (root / 'candidate.bundle').resolve()
    with TemporaryDirectory() as scratch:
        git, repository = isolated_git(Path(scratch), base)
        references = git._read('bundle', 'unbundle', str(bundle)).decode().splitlines()
        if references != [f'{revision} {REF}']:
            raise ERROR('The Git bundle must contain exactly the private candidate')
        candidate = OfflineCatalog(repository, revision)
        if candidate._read('rev-list', '--parents', '-n', '1', revision).decode().strip() != f'{revision} {base.commit}':
            raise ERROR('The candidate does not have exactly the pinned parent')
        if candidate._read('diff-tree', '--no-commit-id', '--name-only', '-r', base.commit, revision).splitlines() != [
                EVIDENCE.encode()]:
            raise ERROR('Candidate changes other catalog paths')
        for name, document in zip(CATALOG_PATHS, documents, strict=True):
            candidate_bytes = read_blob(candidate, name)[0]
            expected = (staging.compact_json(document) + b'\n' if name == EVIDENCE
                        else read_blob(base, name)[0])
            if candidate_bytes != read(f'snapshot/{name}') or candidate_bytes != expected:
                raise ERROR('The Git candidate, snapshot or accepted fields disagree')
    hashes = {name: actual[f'snapshot/{name}'] for name in CATALOG_PATHS}
    if (decode(read('audit.json')) != candidate_audit(current, revision, hashes, documents, selected, day)
            or decode(read('trusted-v3.json')) != {'SchemaVersion': 3, 'CatalogRevision': revision, 'Files': hashes,
                                                   'PrivateAuditSha256': actual['audit.json']}
            or decode(read('rollback.json')) != rollback_spec(receipt, args.review_bundle_sha256)):
        raise ERROR('The private audit or rollback binding differs from the accepted candidate')
    return {'candidateBundleSha256': pin, 'parentCommit': base.commit, 'candidateCommit': revision,
            'changedApps': len(selected), 'rollback': rollback_spec(receipt, args.review_bundle_sha256)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for mode in ('stage', 'verify'):
        command = commands.add_parser(mode)
        command.add_argument('--catalog-repo', type=Path, default=Path('.'))
        command.add_argument('--review-bundle', type=Path, required=True)
        command.add_argument('--review-bundle-sha256', required=True)
        if mode == 'stage':
            command.add_argument('--acceptance', type=Path, required=True)
            command.add_argument('--acceptance-sha256', required=True)
            command.add_argument('--output', type=Path, required=True)
        else:
            command.add_argument('--candidate', type=Path, required=True)
            command.add_argument('--candidate-sha256', required=True)
    args = parser.parse_args()
    try:
        result = (rounds.output_transaction(args.output, lambda output: stage(args, output)) if args.command == 'stage'
                  else verify(args, args.candidate, args.candidate_sha256))
        print(rounds.encoded(result).decode('utf-8'), end='')
    except ERROR as exc:
        parser.exit(1, f'error: {exc}\n')
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, 'error: candidate inputs failed verification or local Git staging\n')


if __name__ == '__main__':
    main()
