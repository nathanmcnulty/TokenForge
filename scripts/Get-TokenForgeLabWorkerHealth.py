"""Report local lab worker health as redacted JSON without running the worker or publisher."""

from collections import Counter
from datetime import datetime, timezone
from functools import partial
import json
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tokenforge_lib.fs_safe import open_dir_nofollow
from tokenforge_lib.json_io import RedactedArgumentParser
from tokenforge_lib.lab_state import (
    BLOCK_REASONS, CONFIRMED, INPUT_ERRORS, JOB_STATUSES, MAX_JSON_BYTES, commit, count,
    decode_worker_json, preflight_summary, read_json, require, transaction, utc,
)

directory = partial(open_dir_nofollow, forbidden_prefix='.auth-')


def last_job(doc, now, max_age, issues):
    status = doc['status']
    require(status in JOB_STATUSES)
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
        return preflight_summary(decode_worker_json(sys.stdin.buffer.read(MAX_JSON_BYTES + 1)), issues)
    if path is None:
        return {'status': 'NotProvided'}
    with directory(path.parent) as parent:
        doc, _ = read_json(parent, path.name)
    return preflight_summary(doc, issues)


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


class HealthParser(RedactedArgumentParser):
    error_status = 1
    error_message = 'Invalid arguments. See --help.\n'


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
