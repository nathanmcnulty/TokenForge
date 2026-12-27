"""Report local lab worker health as redacted JSON without running the worker or publisher."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_JSON_BYTES = 8 * 1024 * 1024
INPUT_ERRORS = (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError)
CONFIRMED = ('Published', 'AlreadyPublished', 'PublishedThenAdvanced')
RESOLUTIONS = {'resolved-confirmed': 'ResolvedConfirmed', 'resolved-abandoned': 'ResolvedAbandoned'}
RUN_REASONS = ('IncompleteRun', 'InvalidRun', 'UnboundPartial', 'CorruptReceipt', 'CorruptReadback',
               'InvalidLegacyEmptyReview')
BLOCK_REASONS = RUN_REASONS + ('OwnerOutsideRegistry', 'ManagedIdentity', 'OtherPrincipalType',
                               'AudienceConflict', 'CatalogConflict')


def require(condition):
    if not condition:
        raise ValueError('Invalid input')


@contextmanager
def directory(path, parent=None):
    """Keep reads relative to open directories, refusing symlinks at each step."""
    fd = None
    try:
        for part in Path(path).parts or ('.',):
            require(not part.startswith('.auth-'))
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            if fd is not None:
                os.close(fd)
            fd = parent = child
        yield fd
    finally:
        if fd is not None:
            os.close(fd)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def reject_number(_):
    raise ValueError('Expected integer')


def read_json(parent, name):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_JSON_BYTES)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, 'rb') as stream:
        require(os.path.samestat(info, os.fstat(fd)))
        raw = stream.read(MAX_JSON_BYTES + 1)
    return decode_json(raw), hashlib.sha256(raw).hexdigest()


def decode_json(raw):
    require(len(raw) <= MAX_JSON_BYTES)
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                     parse_constant=reject_number, parse_float=reject_number)
    require(isinstance(doc, dict))
    return doc


def utc(value):
    require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                         r'(?:\.[0-9]{1,6})?(?:Z|\+00:00)', value))
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def count(value):
    require(type(value) is int and 0 <= value <= sys.maxsize)
    return value


def commit(value):
    require(re.fullmatch('[0-9a-f]{40}', value))


def last_job(doc, now, max_age, issues):
    status = doc['status']
    require(status in ('NoWork', 'Complete', 'Partial', 'Failed', 'Error'))
    code = count(doc['exitCode'])
    finished = utc(doc['finishedAt'])
    age = (now - finished).total_seconds()
    registration_blocked = doc.get('registrationBlocked', False)
    require(type(registration_blocked) is bool)
    summary = {'status': status, 'exitCode': code, 'finishedAt': finished.isoformat(), 'ageSeconds': age}
    if 'lookedUp' in doc or status in ('NoWork', 'Complete', 'Partial'):
        summary['lookedUp'] = count(doc['lookedUp'])
        require(status != 'NoWork' or summary['lookedUp'] == 0)

    # Only report observations from a fully validated job.
    if age < 0:
        issues.append('FutureRun')
    elif age > max_age:
        issues.append('StaleRun')
    if code or status in ('Partial', 'Failed', 'Error'):
        issues.append('JobFailed')
    if registration_blocked:
        issues.append('RegistrationBlocked')
    return summary


def publication(doc, issues):
    require(isinstance(doc, dict))
    status = doc['status']
    require(status in CONFIRMED + ('Ready', 'Blocked', 'NoWork', 'ReconciliationRequired', 'Failed', 'Error'))
    if status in ('NoWork', 'Blocked'):
        commit(doc['catalogCommit'])
    elif status in CONFIRMED + ('Ready', 'ReconciliationRequired'):
        commit(doc['commit'])
    if 'state' in doc:
        expected = {'prepared': ('Ready',), 'confirmed': CONFIRMED,
                    'reconciliation-required': ('ReconciliationRequired',)}
        require(status in expected[doc['state']])
    result = {'status': status}
    if 'blocked' in doc or 'contradicted' in doc or status == 'NoWork':
        result['blocked'] = count(doc['blocked'])
        result['contradicted'] = count(doc['contradicted'])
        require(result['contradicted'] <= result['blocked'])
    reasons = Counter()
    require(isinstance(doc.get('reasons', {}), dict))
    for key, value in doc.get('reasons', {}).items():
        reasons[key if key in BLOCK_REASONS else 'Other'] += count(value)
    result['reasons'] = dict(reasons)
    if status in ('Failed', 'Error'):
        issues.append('PublicationFailed')
    elif status == 'ReconciliationRequired':
        issues.append('PublicationReconciliationRequired')
    elif status == 'Blocked' or result.get('blocked') or sum(reasons.values()):
        issues.append('PublicationBlocked')
    return result


def preflight(path, issues, from_stdin=False):
    if from_stdin:
        return preflight_summary(decode_json(sys.stdin.buffer.read(MAX_JSON_BYTES + 1)), issues)
    if path is None:
        return {'status': 'NotProvided'}
    with directory(path.parent) as parent:
        doc, _ = read_json(parent, path.name)
    return preflight_summary(doc, issues)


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
        require(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9_-]+', name) and name not in reviewed)
        utc(row['reviewedAt'])
        reviewed.add(name)
    for field in ('runs', 'partialRuns'):
        require(all(row.get('run') not in reviewed for row in doc[field]))
    for row in doc['partialRuns']:
        require(row['failure'] in ('LookupFailed', 'RegistrationUncertain'))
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
    candidate = auth['candidate']
    commit(candidate)
    commit(auth['expectedParent'])
    require(auth['policy'] == 'PaseoMicrosoftOwnerV1' and auth.get('state', 'prepared') == 'prepared')
    require(re.fullmatch('[0-9a-f]{64}', auth['reviewSha256']))
    legacy = 'state' not in auth
    attempted = 'attempted.json' in files
    if attempted:
        intent, _ = read_json(work, 'attempted.json')
        require(intent == {'state': 'attempted', 'authorizationSha256': pin})
    if 'result.json' not in files:
        require('resolution.json' not in files)
        return 'AttemptWithoutResult' if attempted or legacy else 'PreparedWithoutResult'

    result, _ = read_json(work, 'result.json')
    require(result['receipt'] == name and result['commit'] == candidate)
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
        require(not attempted and status in ('Published', 'AlreadyPublished', 'Ready'))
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


def journal_report(parent, issues):
    states = Counter()
    for name in os.listdir(parent):
        if name.startswith('review-'):
            try:
                with directory(name, parent) as work:
                    states[transaction(work, name)] += 1
            except INPUT_ERRORS:
                states['UnverifiableJournal'] += 1
    pending = sum(states[key] for key in ('ReconciliationRequired', 'ResolutionPending', 'AttemptWithoutResult',
                                          'PreparedWithoutResult', 'UnverifiableJournal'))
    if pending:
        issues.append('PendingJournal')
    return {'reviews': sum(states.values()), 'pending': pending, 'states': dict(states)}


def allocated_bytes(parent):
    total = os.fstat(parent).st_blocks * 512
    with os.scandir(parent) as entries:
        for entry in entries:
            if entry.name.startswith('.auth-'):
                continue
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                with directory(entry.name, parent) as child:
                    total += allocated_bytes(child)
            elif stat.S_ISREG(info.st_mode):
                total += info.st_blocks * 512
    return total


def disk_report(root, max_bytes, min_free, issues):
    sizes = {}
    free = []
    for name in ('logs', 'state', 'publication'):
        with directory(name, root) as folder:
            fs = os.fstatvfs(folder)
            free.append(fs.f_bavail * fs.f_frsize)
            sizes[name] = allocated_bytes(folder)
    used = sum(sizes.values())
    if max_bytes is not None and used > max_bytes:
        issues.append('DiskLimitExceeded')
    if min_free is not None and min(free) < min_free:
        issues.append('LowFreeSpace')
    return {'directoryBytes': sizes, 'usedBytes': used, 'availableBytes': min(free),
            'maxBytes': max_bytes, 'minFreeBytes': min_free}


def inspect_root(root, args, now, report, issues):
    try:
        with directory('logs', root) as logs:
            doc, _ = read_json(logs, 'last-status.json')
    except INPUT_ERRORS:
        issues.append('InvalidLastStatus')
    else:
        try:
            report['lastJob'] = last_job(doc, now, args.max_age_seconds, issues)
        except INPUT_ERRORS:
            issues.append('InvalidLastStatus')
        try:
            report['catalogPublication'] = publication(doc['catalogPublication'], issues)
        except INPUT_ERRORS:
            issues.append('InvalidPublication')
    try:
        with directory('state', root) as state:
            report['registrationPending'] = 'registration-pending.json' in os.listdir(state)
            if report['registrationPending']:
                issues.append('RegistrationPending')
    except INPUT_ERRORS:
        issues.append('InvalidState')
    try:
        with directory('publication', root) as parent:
            report['journal'] = journal_report(parent, issues)
    except INPUT_ERRORS:
        issues.append('InvalidJournal')
    try:
        report['disk'] = disk_report(root, args.max_bytes, args.min_free_bytes, issues)
    except INPUT_ERRORS:
        issues.append('IncompleteDiskScan')


class HealthParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse would otherwise repeat potentially private argument values.
        self.exit(1, 'Invalid arguments. See --help.\n')


def main():
    parser = HealthParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--root', type=Path, required=True, help='Worker directory with logs, state and publication')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--preflight-stdin', action='store_true', help='Read fresh preflight JSON from stdin')
    source.add_argument('--preflight-json', type=Path, help='Previously captured publisher preflight JSON')
    parser.add_argument('--now', type=utc, help='UTC reference timestamp for snapshot checks')
    parser.add_argument('--max-age-seconds', type=int, default=7200)
    parser.add_argument('--max-bytes', type=int)
    parser.add_argument('--min-free-bytes', type=int)
    args = parser.parse_args()
    if any(n is not None and n < 0 for n in (args.max_age_seconds, args.max_bytes, args.min_free_bytes)):
        parser.error('Thresholds must be nonnegative')
    issues = []
    now = args.now or datetime.now(timezone.utc)
    report = {'now': now.isoformat(), 'maxAgeSeconds': args.max_age_seconds,
              'lastJob': None, 'catalogPublication': None, 'journal': None, 'registrationPending': None,
              'preflight': None, 'disk': None}
    try:
        with directory(args.root) as root:
            inspect_root(root, args, now, report, issues)
    except INPUT_ERRORS:
        issues.append('InvalidRoot')
    try:
        report['preflight'] = preflight(args.preflight_json, issues, args.preflight_stdin)
    except INPUT_ERRORS:
        issues.append('InvalidPreflight')
    report.update(status='Attention' if issues else 'Healthy', issues=issues)
    print(json.dumps(report, sort_keys=True))
    return 2 if issues else 0


if __name__ == '__main__':
    sys.exit(main())
