"""Shared worker status, preflight, and durable publication journal contracts."""

from collections import Counter
from datetime import datetime
import os
import re
import sys

from tokenforge_lib.fs_safe import open_checked_file, single_file_info
from tokenforge_lib.json_io import decode_json, is_commit, is_sha256, sha256_bytes

RUN_NAME = re.compile(r'[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9_-]+')
JOURNAL_POLICY = 'PaseoMicrosoftOwnerV1'
LEGACY_TERMINAL = ('Published', 'AlreadyPublished', 'Ready')
JOB_STATUSES = ('NoWork', 'Complete', 'Partial', 'Failed', 'Error')
PARTIAL_FAILURES = ('LookupFailed', 'RegistrationUncertain')
MAX_JSON_BYTES = 8 * 1024 * 1024
INPUT_ERRORS = (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError)
CONFIRMED = ('Published', 'AlreadyPublished', 'PublishedThenAdvanced')
RESOLUTIONS = {'resolved-confirmed': 'ResolvedConfirmed', 'resolved-abandoned': 'ResolvedAbandoned'}
RUN_REASONS = ('IncompleteRun', 'InvalidRun', 'UnboundPartial', 'CorruptReceipt', 'CorruptReadback',
               'InvalidLegacyEmptyReview')
BLOCK_REASONS = RUN_REASONS + ('OwnerOutsideRegistry', 'ManagedIdentity', 'OtherPrincipalType',
                               'AudienceConflict', 'CatalogConflict')

ISSUES = {
    'FutureRun', 'StaleRun', 'JobFailed', 'RegistrationBlocked', 'PublicationFailed',
    'PublicationReconciliationRequired', 'PublicationBlocked', 'PreflightBlocked', 'PendingJournal',
    'DiskLimitExceeded', 'LowFreeSpace', 'InvalidLastStatus', 'InvalidPublication', 'RegistrationPending',
    'InvalidState', 'InvalidJournal', 'IncompleteDiskScan', 'InvalidRoot', 'InvalidPreflight',
}


def require(condition):
    if not condition:
        raise ValueError('Invalid input')


def reject_float(_):
    raise ValueError('Expected integer')


def decode_worker_json(raw, *, allow_floats=False):
    require(len(raw) <= MAX_JSON_BYTES)
    doc = decode_json(raw, parse_float=None if allow_floats else reject_float)
    require(isinstance(doc, dict))
    return doc


def read_json(parent, name):
    info = single_file_info(parent, name)
    require(info.st_size <= MAX_JSON_BYTES)
    with open_checked_file(parent, name, info) as stream:
        raw = stream.read(MAX_JSON_BYTES + 1)
    return decode_worker_json(raw), sha256_bytes(raw)


def utc(value):
    require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                         r'(?:\.[0-9]{1,6})?(?:Z|\+00:00)', value))
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def count(value):
    require(type(value) is int and 0 <= value <= sys.maxsize)
    return value


def commit(value):
    require(is_commit(value))


def authorization_candidate(auth):
    candidate = auth['candidate']
    require(auth['policy'] == JOURNAL_POLICY and auth.get('state', 'prepared') == 'prepared'
            and is_commit(candidate) and is_commit(auth['expectedParent']) and is_sha256(auth['reviewSha256']))
    return candidate


def attempt_matches(intent, pin):
    return intent == {'state': 'attempted', 'authorizationSha256': pin}


def result_matches(result, candidate, receipt):
    return result['receipt'] == receipt and result['commit'] == candidate


def preflight_report(tip, pending, acknowledged, runs, partial_runs, transactions):
    blocked = pending or bool(runs) or any(row['status'] == 'ReconciliationRequired' for row in transactions)
    report = {'status': 'Blocked' if blocked else 'Clear', 'catalogCommit': tip,
              'registrationPending': pending, 'acknowledgedRuns': acknowledged,
              'runs': runs, 'partialRuns': partial_runs, 'transactions': transactions}
    if tip is None:
        report.update(status='Blocked', reason='RemoteTipUnavailable')
    return report


def preflight_summary(doc, issues):
    status = doc['status']
    require(status in ('Clear', 'Blocked'))
    for field in ('runs', 'partialRuns', 'transactions'):
        require(isinstance(doc[field], list) and all(isinstance(row, dict) for row in doc[field]))
    registration = doc.get('registrationPending')
    if 'registrationPending' in doc:
        require(type(registration) is bool)
    acknowledged = doc.get('acknowledgedRuns', [])
    require(isinstance(acknowledged, list))
    reviewed = set()
    for row in acknowledged:
        require(isinstance(row, dict) and row.keys() == {'run', 'reviewedAt'})
        name = row['run']
        require(RUN_NAME.fullmatch(name) and name not in reviewed)
        utc(row['reviewedAt'])
        reviewed.add(name)
    for field in ('runs', 'partialRuns'):
        require(all(row.get('run') not in reviewed for row in doc[field]))
    for row in doc['partialRuns']:
        require(row['failure'] in PARTIAL_FAILURES)
    reasons = Counter()
    for row in doc['runs']:
        reason = row['reason']
        require(isinstance(reason, str))
        reasons[reason if reason in RUN_REASONS else 'Other'] += 1
    pending = 0
    transaction_reasons = Counter()
    for row in doc['transactions']:
        require(row['status'] in CONFIRMED + ('Ready', 'ReconciliationRequired'))
        if row['status'] == 'ReconciliationRequired':
            pending += 1
            if 'reason' in row:
                reason = row['reason']
                known = ('ResolutionPending', 'UnverifiableJournal', 'UnverifiedAncestry')
                transaction_reasons[reason if reason in known else 'Other'] += 1
    unavailable = doc.get('reason') == 'RemoteTipUnavailable'
    if unavailable:
        require(doc['catalogCommit'] is None)
    else:
        commit(doc['catalogCommit'])
    if status == 'Blocked':
        issues.append('PreflightBlocked')
    else:
        require(not (reasons or pending or registration or 'reason' in doc))
    return {'status': status, 'runReasons': dict(reasons), 'partialRuns': len(doc['partialRuns']),
            'pendingTransactions': pending, 'transactionReasons': dict(transaction_reasons),
            'remoteTipUnavailable': unavailable, 'registrationPending': registration,
            'acknowledgedRuns': len(reviewed)}


def transaction(work, name):
    """Classify durable local records only. Never infer remote acceptance."""
    files = os.listdir(work)
    auth, pin = read_json(work, 'authorization.json')
    candidate = authorization_candidate(auth)
    legacy = 'state' not in auth
    attempted = 'attempted.json' in files
    if attempted:
        intent, _ = read_json(work, 'attempted.json')
        require(attempt_matches(intent, pin))
    if 'result.json' not in files:
        require('resolution.json' not in files)
        return 'AttemptWithoutResult' if attempted or legacy else 'PreparedWithoutResult'

    result, _ = read_json(work, 'result.json')
    require(result_matches(result, candidate, name))
    status = result['status']
    if 'resolution.json' in files:
        audit, _ = read_json(work, 'resolution.json')
        original = audit.pop('previousResult')
        require(attempted or legacy)
        require(audit['authorizationSha256'] == pin and audit['receipt'] == name and audit['commit'] == candidate)
        require(RESOLUTIONS[audit['state']] == audit['status'])
        commit(audit['tip'])
        utc(audit['resolvedAt'])
        require(isinstance(audit['note'], str) and 1 <= len(audit['note'].strip()) <= 1000)
        require(isinstance(original, dict) and original['state'] == 'reconciliation-required'
                and original['status'] == 'ReconciliationRequired'
                and original['commit'] == candidate and original['receipt'] == name)
        if result == original:
            return 'ResolutionPending'
        require(result == audit)
        return audit['status']
    if legacy and 'state' not in result:
        require(not attempted and status in LEGACY_TERMINAL)
        return 'Ready' if status == 'Ready' else 'Confirmed'
    if result['state'] == 'prepared':
        require(not attempted and status == 'Ready')
        return 'Ready'
    require(attempted or legacy)
    if result['state'] == 'confirmed':
        require(status in CONFIRMED)
        if status == 'PublishedThenAdvanced':
            commit(result['tip'])
        return 'Confirmed'
    require(result['state'] == 'reconciliation-required' and status == 'ReconciliationRequired')
    return 'ReconciliationRequired'
