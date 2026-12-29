"""Read an exact TokenForge catalog commit without Git transport."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import contextmanager
from datetime import datetime
import hashlib
from io import BufferedReader
import json
import os
from pathlib import Path
import re
import subprocess
import uuid


GIT_TIMEOUT_SECONDS = 30


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def app_id_is_canonical(value):
    if not isinstance(value, str):
        return False
    try:
        app = uuid.UUID(value)
    except ValueError:
        return False
    return app.int != 0 and str(app) == value


class OfflineCatalog:
    def __init__(self, repo, commit, *, git_env=None):
        if not re.fullmatch(r'[0-9a-f]{40}', commit):
            raise ValueError('Use the full published catalog commit ID')
        self.commit = commit
        self.git = ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '-C', str(repo)]
        self.environment = {**(os.environ if git_env is None else git_env),
                            'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0'}
        if self._read('cat-file', '-t', commit).strip() != b'commit':
            raise ValueError('The pinned catalog object must be a Git commit')

    def _read(self, *command):
        try:
            return subprocess.check_output([*self.git, *command], env=self.environment,
                                           stderr=subprocess.DEVNULL, timeout=GIT_TIMEOUT_SECONDS)
        except subprocess.CalledProcessError as exc:
            raise ValueError('Pinned catalog objects must be available locally') from exc

    @contextmanager
    def export_reader(self, *, batch):
        """Read already validated public export paths, in the caller's order."""
        if not batch:
            yield lambda path: self._read('cat-file', 'blob', f'{self.commit}:{path}')
            return

        command = [*self.git, 'cat-file', '--batch']
        # A single I/O worker gives both pipe operations a per-request deadline,
        # including on Windows, with no in-flight read while the caller parses.
        # Keep stdin unbuffered so closing a failed pipe cannot retry a write.
        with subprocess.Popen(command, env=self.environment, stdin=subprocess.PIPE, bufsize=0,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            with BufferedReader(process.stdout) as output, ThreadPoolExecutor(max_workers=1) as worker:
                def bounded(operation, *args):
                    try:
                        return worker.submit(operation, *args).result(timeout=GIT_TIMEOUT_SECONDS)
                    except FutureTimeoutError as exc:
                        raise subprocess.TimeoutExpired(command, GIT_TIMEOUT_SECONDS) from exc
                    except BrokenPipeError as exc:
                        raise ValueError('Pinned catalog objects must be available locally') from exc

                def read(path):
                    request = f'{self.commit}:{path}'.encode('ascii')
                    if b'\n' in request or b'\x00' in request:
                        raise ValueError('Invalid pinned export path')
                    pending = memoryview(request + b'\n')
                    while pending:
                        written = process.stdin.write(pending)
                        if not written:
                            raise BrokenPipeError('Git batch request was not written')
                        pending = pending[written:]
                    # A SHA-1, " blob ", up to 19 size digits, and a newline.
                    missing = request + b' missing\n'
                    header = output.readline(max(66, len(missing)))
                    if header == missing:
                        raise ValueError('Pinned catalog objects must be available locally')
                    match = re.fullmatch(rb'[0-9a-f]{40} blob (0|[1-9][0-9]{0,18})\n', header)
                    if match is None:
                        raise ValueError('Invalid pinned catalog batch response')
                    size = int(match[1])
                    raw = bytearray()
                    while len(raw) < size:
                        block = output.read1(min(size - len(raw), 65536))
                        if not block:
                            raise ValueError('Truncated pinned catalog blob')
                        raw.extend(block)
                    if output.read(1) != b'\n':
                        raise ValueError('Invalid pinned catalog blob terminator')
                    return raw

                def finish():
                    process.stdin.close()
                    if output.read(1) or process.wait():
                        raise ValueError('Invalid pinned catalog batch exit')

                try:
                    yield lambda path: bounded(read, path)
                    bounded(finish)
                finally:
                    # Unblock any timed-out I/O before joining the worker and
                    # closing the pipes. Popen then reaps the child.
                    if process.poll() is None:
                        process.kill()

    def _read_document(self, path, with_source):
        if with_source:
            raw, source = read_blob(self, path)
            return decode(raw), source
        return decode(self._read('cat-file', 'blob', f'{self.commit}:{path}')), None

    def partition(self, verified, *, with_source=False):
        path = 'applications.json' if verified else 'applications.non-verified.json'
        expected_format = 'TokenForgeApplicationMetadata' if verified else 'TokenForgeNonVerifiedApplications'
        schema_version = 2 if verified else 1
        document, source = self._read_document(path, with_source)
        if document.get('Format') != expected_format or document.get('SchemaVersion') != schema_version:
            raise ValueError('Unsupported verified catalog format' if verified else 'Unsupported non-verified catalog format')
        return (document, source) if with_source else document

    def verified_evidence(self, *, verified=None, with_source=False):
        document, source = self._read_document('applications.verified-evidence.json', with_source)
        if document.get('Format') != 'TokenForgeVerifiedApplicationEvidence' or document.get('SchemaVersion') != 1:
            raise ValueError('Unsupported verified evidence format')
        applications = document['Applications']
        # Historical comparisons also need to inspect incomplete evidence.
        if verified is not None and (not isinstance(applications, dict) or applications.keys() != verified.keys()):
            raise ValueError('Verified evidence does not match verified partition membership')
        return (applications, source) if with_source else applications

    @staticmethod
    def app_ids(verified, excluded):
        if not isinstance(verified, dict) or not isinstance(excluded, dict):
            raise ValueError('Invalid catalog partitions')
        if verified.keys() & excluded.keys():
            raise ValueError('Published catalog partitions overlap')
        ids = verified.keys() | excluded.keys()
        if not all(app_id_is_canonical(key) for key in ids):
            raise ValueError('Noncanonical ID in published catalog partitions')
        return ids


def bound_audience_review(app, evidence):
    """Legacy receipt IDs can coexist with a review for a displaced value."""
    review = evidence.get('SignInAudienceReview')
    if not review:
        return None
    ids = evidence.get('AudienceReviewedEvidenceIds')
    if 'EvidenceIds' not in review:
        return None if ids else review
    if (not ids or review['EvidenceIds'] != ids or review.get('AppId') != app
            or review.get('Value') != evidence.get('SignInAudience')):
        raise ValueError('Audience review does not match its receipts')
    return review


def claim_ledger(verified, excluded):
    """Extract source claims from the two pinned catalog partitions."""
    OfflineCatalog.app_ids(verified, excluded)
    records = {key: row['CatalogRecord'] for key, row in excluded.items()}
    records.update(verified)
    return {key: row['Records']['Discovery///']['Attributes'].get('SourceClaims', [])
            for key, row in records.items()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def claims_for(claims, url):
    return sorted({canonical(claim) for claim in claims if claim['Location'] == url})


def claims_digest(claims):
    return hashlib.sha256(canonical([claim.decode() for claim in claims])).hexdigest() if claims else None


CATALOG_PATHS = ('applications.json', 'applications.non-verified.json', 'applications.verified-evidence.json')
WEEKLY_SCOPE_PATH = re.compile(r'scopes/chunk-[0-9]{4,6}\.json')
SUPPLEMENTAL_SCOPE_PATH = re.compile(r'observations/scopes-[0-9a-f]{12}\.json')
DISCLAIMER = 'Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.'
OBSERVATION_FIELDS = {'ClientId', 'ResourceId', 'ObservedAt', 'Scopes', 'Evidence', 'SignatureValidated'}
UTC_TIMESTAMP = re.compile(
    r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,7}))?(?:Z|\+00:00)'
)


def utc_timestamp(value):
    match = UTC_TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError('Invalid UTC timestamp')
    datetime.fromisoformat(match[1])
    return match[1] + '.' + (match[2] or '').ljust(7, '0')


def regular_files(catalog):
    files = set()
    for entry in catalog._read('ls-tree', '-r', '-z', catalog.commit).split(b'\0'):
        if entry:
            metadata, path = entry.split(b'\t', 1)
            if metadata.split()[:2] in ([b'100644', b'blob'], [b'100755', b'blob']):
                files.add(path.decode('utf-8', errors='surrogateescape'))
    return files


def read_blob(catalog, path, *, read_raw=None):
    raw = (catalog._read('cat-file', 'blob', f'{catalog.commit}:{path}')
           if read_raw is None else read_raw(path))
    return raw, {'path': path, 'sha256': hashlib.sha256(raw).hexdigest()}


def read_export(catalog, path, parse, *, read_raw=None):
    raw, source = read_blob(catalog, path, read_raw=read_raw)
    try:
        return parse(decode(raw)), source
    except (ValueError, OverflowError):
        raise ValueError(f'Invalid public export: {path}') from None


def scope_rows(document):
    if (not isinstance(document, dict) or document.keys() != {'SchemaVersion', 'Observations', 'Disclaimer'}
            or type(document['SchemaVersion']) is not int or document['SchemaVersion'] != 1
            or document['Disclaimer'] != DISCLAIMER or not isinstance(document['Observations'], list)):
        raise ValueError('Invalid scope export shape')
    for row in document['Observations']:
        if (not isinstance(row, dict) or row.keys() != OBSERVATION_FIELDS
                or not app_id_is_canonical(row['ClientId']) or not app_id_is_canonical(row['ResourceId'])
                or row['Evidence'] != 'AnonymousTenantTokenObservation'
                or type(row['SignatureValidated']) is not bool):
            raise ValueError('Invalid anonymous observation')
        timestamp = utc_timestamp(row['ObservedAt'])
        scopes = row['Scopes']
        if (not isinstance(scopes, list) or not scopes
                or not all(isinstance(scope, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,256}', scope)
                           for scope in scopes)
                or len(set(scopes)) != len(scopes)):
            raise ValueError('Invalid observation scopes')
        yield (row['ClientId'], row['ResourceId'], timestamp, tuple(sorted(scopes))), row



ISSUE_RECEIPT = Path(__file__).resolve().parents[1] / 'docs/discovery-coverage-issue-151.json'


def pinned_unresolved_cases(commit, receipt_path=ISSUE_RECEIPT):
    receipt = decode(receipt_path.read_bytes())
    if commit != receipt['postReviewCommit']:
        return {}
    return {row['appId']: {'status': 'Unresolved', 'issue': receipt['issue'], 'evidenceIds': []}
            for row in receipt['candidates'] if row['ownershipReview'] is None}
