"""Review and publish one exact commit of the public split catalog."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from importlib import import_module
import json
import os
import re
import subprocess
import sys

from tokenforge_offline_catalog import OfflineCatalog, unique


DATA_URL = 'https://github.com/nathanmcnulty/TokenForge.git'
DATA_REF = 'refs/heads/discovery-data'
CATALOG_FILES = (
    'applications.json',
    'applications.non-verified.json',
    'applications.verified-evidence.json',
)
CATALOG_CONTRACTS = (
    ('TokenForgeApplicationMetadata', 2),
    ('TokenForgeNonVerifiedApplications', 1),
    ('TokenForgeVerifiedApplicationEvidence', 1),
)
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
MAX_SNAPSHOT_DEPTH = 64
QUALITY_MAX_AGE_DAYS = 30


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + '\n').encode()


def reject_json_constant(value):
    raise ValueError(f'Invalid JSON constant: {value}')


def validate_depth(value, depth=1):
    if depth > MAX_SNAPSHOT_DEPTH:
        raise ValueError('Catalog JSON exceeds the native reader depth limit')
    children = value.values() if isinstance(value, dict) else value
    for child in children:
        if isinstance(child, (dict, list)):
            validate_depth(child, depth + 1)


def nullable_field(row, name, expected_type):
    value = row.get(name)
    if value is not None and type(value) is not expected_type:
        raise ValueError(f'Invalid {name} field')
    if isinstance(value, str):
        value.encode('utf-8', errors='strict')
    return value


def validate_observation(observation, *, verified):
    if not isinstance(observation, dict):
        raise ValueError('Evidence must be an object')
    for field in ('EvidenceSource', 'ObservedAtUtc'):
        value = nullable_field(observation, field, str)
        if verified and (value is None or not value.strip()):
            raise ValueError(f'Verified evidence requires nonempty {field}')
    nullable_field(observation, 'OwnerOutsideTargetTenant', bool)
    for field in ('Result', 'GraphErrorCode', 'ServicePrincipalType'):
        nullable_field(observation, field, str)


def validate_application(app_id, application):
    if not isinstance(application, dict):
        raise ValueError('Catalog application must be an object')
    record_id = application.get('AppId')
    if not isinstance(record_id, str) or record_id.lower() != app_id:
        raise ValueError('Catalog AppId mismatch')
    records = application.get('Records')
    if not isinstance(records, dict):
        raise ValueError('Catalog application Records must be an object')
    for record in records.values():
        attributes = record.get('Attributes') if isinstance(record, dict) else None
        if not isinstance(attributes, dict):
            raise ValueError('Catalog record Attributes must be an object')
        nullable_field(record, 'LastSeenAt', str)
        for conflict in nullable_field(attributes, 'MetadataConflicts', list) or ():
            if (not isinstance(conflict, dict) or not isinstance(conflict.get('Field'), str)
                    or not isinstance(conflict.get('Values'), list)):
                raise ValueError('Invalid MetadataConflicts entry')
        for claim in nullable_field(attributes, 'SourceClaims', list) or ():
            if not isinstance(claim, dict):
                raise ValueError('SourceClaims entries must be objects')
            nullable_field(claim, 'Name', str)
            nullable_field(claim, 'SourceName', str)
            for grant in nullable_field(claim, 'Grants', list) or ():
                if not isinstance(grant, dict):
                    raise ValueError('Grants entries must be objects')
                nullable_field(grant, 'ResourceId', str)
                for scope in nullable_field(grant, 'Scopes', list) or ():
                    if scope is not None:
                        if not isinstance(scope, str):
                            raise ValueError('Scopes entries must be strings or null')
                        scope.encode('utf-8', errors='strict')


def validate_applications(applications, *, verified):
    for app_id, row in applications.items():
        try:
            if verified:
                validate_application(app_id, row)
            else:
                if not isinstance(row, dict):
                    raise ValueError('Non-verified application must be an object')
                validate_application(app_id, row.get('CatalogRecord'))
                nullable_field(row, 'Disposition', str)
                nullable_field(row, 'Reason', str)
                observation = nullable_field(row, 'Evidence', dict)
                if observation is not None:
                    validate_observation(observation, verified=False)
        except ValueError as exc:
            raise ValueError(f'{app_id}: {exc}') from exc


class PublicCatalogReview(OfflineCatalog):
    def snapshot(self):
        documents = []
        hashes = {}
        for name, (format_name, version) in zip(CATALOG_FILES, CATALOG_CONTRACTS):
            entry = self._read('ls-tree', self.commit, '--', name).split()
            if len(entry) != 4 or entry[:2] != [b'100644', b'blob']:
                raise ValueError(f'{name} must be a regular, non-executable file')
            content = self._read('cat-file', 'blob', self.commit + ':' + name)
            if len(content) > MAX_SNAPSHOT_BYTES:
                raise ValueError(f'{name} exceeds the native reader size limit')
            try:
                document = json.loads(content.decode('utf-8-sig'), object_pairs_hook=unique,
                                      parse_constant=reject_json_constant)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f'{name} contains invalid catalog JSON') from exc
            if (not isinstance(document, dict) or document.get('Format') != format_name
                    or type(document.get('SchemaVersion')) is not int or document['SchemaVersion'] != version
                    or not isinstance(document.get('Applications'), dict)):
                raise ValueError(f'{name} has an unsupported catalog format')
            validate_depth(document)
            documents.append(document)
            hashes[name] = hashlib.sha256(content).hexdigest()

        verified, non_verified, evidence = (document['Applications'] for document in documents)
        self.app_ids(verified, non_verified)
        if verified.keys() != evidence.keys():
            raise ValueError('Verified application IDs must exactly match verified evidence IDs')
        validate_applications(verified, verified=True)
        validate_applications(non_verified, verified=False)
        for app_id, observation in evidence.items():
            try:
                validate_observation(observation, verified=True)
            except ValueError as exc:
                raise ValueError(f'{app_id}: {exc}') from exc
        return documents, hashes


def changes(before, after):
    return {key: {'before': before.get(key), 'after': after.get(key),
                  'added': key not in before, 'removed': key not in after}
            for key in sorted(before.keys() | after.keys())
            if key not in before or key not in after
            or canonical_json(before[key]) != canonical_json(after[key])}


def review(repo, parent, candidate):
    base = PublicCatalogReview(repo, parent)
    proposal = PublicCatalogReview(repo, candidate)
    raw_commit = proposal._read('cat-file', 'commit', candidate)
    headers = raw_commit.split(b'\n\n', 1)[0].splitlines()
    if [header for header in headers if header.startswith(b'parent ')] != [b'parent ' + parent.encode()]:
        raise ValueError('Candidate must be one commit directly on the expected parent')
    catalog_paths = {name.encode() for name in CATALOG_FILES}
    other_entries = []
    for snapshot in (base, proposal):
        tree = snapshot._read('ls-tree', '-z', snapshot.commit).split(b'\0')[:-1]
        other_entries.append([entry for entry in tree if entry.split(b'\t', 1)[1] not in catalog_paths])
    if other_entries[0] != other_entries[1]:
        raise ValueError('Candidate must change only the public catalog files')
    previous, _ = base.snapshot()
    proposed, hashes = proposal.snapshot()
    files = {}
    for name, before, after in zip(CATALOG_FILES, previous, proposed):
        before_apps = before.pop('Applications')
        after_apps = after.pop('Applications')
        metadata = changes(before, after)
        applications = changes(before_apps, after_apps)
        if metadata or applications:
            files[name] = {'metadata': metadata, 'applications': applications}
    if not any(file['applications'] or file['metadata'].keys() - {'CreatedAt', 'UpdatedAt'}
               for file in files.values()):
        raise ValueError('Candidate has no semantic catalog changes')
    return canonical_json({
        'schemaVersion': 1,
        'destination': DATA_URL,
        'ref': DATA_REF,
        'expectedParent': parent,
        'candidate': candidate,
        'commitObject': raw_commit.decode('utf-8'),
        'sha256': hashes,
        'changes': files,
    })


def publication_git(repo):
    git = ['git', '--no-replace-objects', '-C', repo,
           '-c', f'http.{DATA_URL}.followRedirects=false']
    rules = subprocess.run(
        [*git, 'config', '--null', '--get-regexp', r'^(url\..*\.(insteadof|pushinsteadof)|remote\..*)$'],
        capture_output=True, timeout=30)
    if rules.returncode != 1:
        rules.check_returncode()
    url = DATA_URL.encode()
    for rule in rules.stdout.split(b'\0')[:-1]:
        key, _, prefix = rule.partition(b'\n')
        section, _, setting = key.partition(b'.')
        subsection = setting.rpartition(b'.')[0]
        if ((section == b'remote' and subsection == url)
                or (section == b'url' and url.startswith(prefix) and subsection != prefix)):
            raise ValueError('Git rewrites the reviewed publication destination')
    effective = subprocess.check_output([*git, 'ls-remote', '--get-url', DATA_URL], timeout=30, text=True)
    if effective != DATA_URL + '\n':
        raise ValueError('Git rewrites the reviewed publication destination')
    return git


def remote_tip(repo):
    git = publication_git(repo)
    output = subprocess.check_output(
        [*git, 'ls-remote', '--exit-code', '--refs', DATA_URL, DATA_REF],
        env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'}, timeout=30, text=True)
    match = re.fullmatch(r'([0-9a-f]{40})\t' + re.escape(DATA_REF) + '\n', output)
    if not match:
        raise ValueError('Could not identify the exact publication ref')
    return match[1]


def fetch_tip(repo, tip):
    subprocess.run([*publication_git(repo), 'fetch', '--quiet', '--no-tags', '--no-write-fetch-head',
                    DATA_URL, tip], check=True, capture_output=True, timeout=60,
                   env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'})


def publication_observation(repo, candidate, tip, *, fetched=False):
    """Confirm only the exact reviewed object or a tip that contains it."""
    if tip == candidate:
        return {'status': 'AlreadyPublished', 'commit': candidate}
    if not fetched:
        fetch_tip(repo, tip)
    catalog = OfflineCatalog(repo, tip)
    check = subprocess.run([*catalog.git, 'merge-base', '--is-ancestor', candidate, tip],
                           env=catalog.environment, capture_output=True, timeout=30)
    if check.returncode == 1:
        return None
    check.check_returncode()
    return {'status': 'PublishedThenAdvanced', 'commit': candidate, 'tip': tip}


class QualityRefused(ValueError):
    """Safe to display without exposing evidence or local paths."""


def publication_quality(repo, receipt):
    """Apply the regression-only policy to an independently generated review."""
    # The standalone checker itself imports the publisher for snapshot validation.
    gate = import_module('Test-TokenForgeCatalogQuality')
    parent, candidate = receipt['expectedParent'], receipt['candidate']
    try:
        commit = OfflineCatalog(repo, candidate)
        seconds = int(commit._read('show', '-s', '--format=%ct', candidate))
        day = datetime.fromtimestamp(seconds, timezone.utc).date().isoformat()
        report = gate.evaluate(repo, parent, candidate, day, QUALITY_MAX_AGE_DAYS)
        before, after = report['snapshots']
        findings = report['findings']
        if ((before['commit'], after['commit']) != (parent, candidate)
                or after['sha256'] != receipt['sha256']
                or not isinstance(findings, list) or any(type(f['inherited']) is not bool for f in findings)):
            raise ValueError('Unexpected quality report')
        blocking = Counter(f['code'] for f in findings if not f['inherited'])
        unresolved = Counter(f['code'] for f in findings if f['inherited'])
        expected = {'format': 'TokenForgeCatalogQuality', 'schemaVersion': 1,
                    'baseline': parent, 'candidate': candidate, 'asOf': day + 'T23:59:59.9999999Z',
                    'maxAgeDays': QUALITY_MAX_AGE_DAYS, 'exceptionsSha256': None, 'reviewed': [],
                    'passed': not findings, 'noNewBlockers': not blocking,
                    'blocking': blocking, 'needsReview': unresolved}
        # Compare JSON types too. In Python, True == 1 and False == 0.
        if (canonical_json({k: report[k] for k in expected}) != canonical_json(expected)
                or unresolved.keys() - {'MissingDate', 'MissingProvenance', 'Contradiction'}):
            raise ValueError('Inconsistent quality decision')
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        raise QualityRefused('Invalid catalog quality input or report') from error
    decision = {'policy': 'RegressionOnlyV1', 'asOf': report['asOf'], 'maxAgeDays': QUALITY_MAX_AGE_DAYS,
                'blocking': blocking, 'unresolvedInherited': unresolved}
    if blocking:
        raise QualityRefused('Catalog quality refused ' + json.dumps(decision, sort_keys=True))
    return decision


def publish(repo, parent, candidate, approved_sha256, *, before_push=None):
    receipt = review(repo, parent, candidate)
    digest = hashlib.sha256(receipt).hexdigest()
    if digest != approved_sha256:
        raise ValueError('Approval digest does not match the exact catalog review')
    tip = remote_tip(repo)
    if tip != parent:
        observed = publication_observation(repo, candidate, tip)
        if observed:
            return observed
        raise ValueError(f'Publication parent changed to {tip}; review a new candidate')
    decision = publication_quality(repo, json.loads(receipt))
    git = publication_git(repo)
    if before_push is not None:
        before_push(decision)
    else:
        print(json.dumps(decision, sort_keys=True), file=sys.stderr)
    try:
        subprocess.run(
            [*git, 'push', '--no-follow-tags', '--recurse-submodules=no',
             f'--force-with-lease={DATA_REF}:{parent}', DATA_URL, f'{candidate}:{DATA_REF}'],
            env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'}, check=True, timeout=60, stdout=sys.stderr)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        # A failed acknowledgement can still leave the reviewed commit published.
        pass
    tip = remote_tip(repo)
    if tip == candidate:
        return {'status': 'Published', 'commit': candidate}
    if tip != parent:
        observed = publication_observation(repo, candidate, tip)
        if observed:
            return observed
    raise ValueError(f'Publication not confirmed; observed {DATA_REF} at {tip}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--expected-parent', required=True)
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--approved-review-sha256', help='Publish using the exact independently reviewed digest')
    args = parser.parse_args()
    try:
        if args.approved_review_sha256 is None:
            sys.stdout.buffer.write(review(args.repo, args.expected_parent, args.candidate))
        else:
            result = publish(args.repo, args.expected_parent, args.candidate, args.approved_review_sha256)
            sys.stdout.buffer.write(canonical_json(result))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
