#!/usr/bin/env python3
"""Capture one publisher preflight and write a private, redacted cron status."""

from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
from tokenforge_lib.fs_safe import atomic_replace_json, open_checked_file, open_dir_nofollow, single_file_info
from tokenforge_lib.json_io import RedactedArgumentParser
from tokenforge_lib.lab_state import (
    INPUT_ERRORS, ISSUES, JOB_STATUSES, count, decode_worker_json, preflight_summary, require, utc,
)

PUBLISHER = SCRIPTS / 'Invoke-TokenForgeLabCatalogPublication.py'
REPORTER = SCRIPTS / 'Get-TokenForgeLabWorkerHealth.py'
FORMAT = 'TokenForgeLabHealthMonitorV1'


def capture(command, timeout, data=None):
    # The publisher imports sibling modules and refuses inherited Git overrides.
    env = {'PATH': os.environ.get('PATH', os.defpath), 'LC_ALL': 'C'}
    with subprocess.Popen([sys.executable, '-E', '-B', '-S', *command], env=env,
                          stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True) as child:
        try:
            raw, _ = child.communicate(data, timeout=timeout)
        except BaseException:
            # Git may still hold the pipe after the publisher exits.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        return child.returncode, raw


def fresh_preflight(args):
    try:
        code, raw = capture([PUBLISHER, '--preflight', '--repo', args.repo, '--config', args.config,
                             '--state', args.root / 'state', '--journal', args.root / 'publication'],
                            args.timeout_seconds)
    except subprocess.TimeoutExpired:
        return None, None, 'PreflightTimeout'
    except OSError:
        return None, None, 'PreflightFailed'
    try:
        summary = preflight_summary(decode_worker_json(raw), [])
    except INPUT_ERRORS:
        return None, None, 'InvalidPreflight' if code in (0, 2) else 'PreflightFailed'
    if code != (0 if summary['status'] == 'Clear' else 2):
        return None, None, 'PreflightExitMismatch'
    return raw, summary, None


def project(raw, code, expected):
    """Accept only a consistent reporter result. Never relay arbitrary child output."""
    doc = decode_worker_json(raw, allow_floats=True)
    issues = doc['issues']
    require(isinstance(issues, list) and all(issue in ISSUES for issue in issues))
    require(len(issues) == len(set(issues)))
    require(doc['status'] == ('Attention' if issues else 'Healthy'))
    require(code == (2 if issues else 0))
    require(doc['preflight'] == (expected or {'status': 'NotProvided'}))
    result = {}
    job = doc['lastJob']
    if job is not None:
        status = job['status']
        require(status in JOB_STATUSES)
        exit_code = count(job['exitCode'])
        require('JobFailed' in issues or (status in ('NoWork', 'Complete') and exit_code == 0))
        result['lastJob'] = {'status': status, 'exitCode': exit_code,
                             'finishedAt': utc(job['finishedAt']).isoformat()}
    else:
        require('InvalidLastStatus' in issues or 'InvalidRoot' in issues)
    if doc['disk'] is not None:
        result['disk'] = {key: count(doc['disk'][key]) for key in ('usedBytes', 'availableBytes')}
    if doc['journal'] is not None:
        result['pendingReviews'] = count(doc['journal']['pending'])
    require(issues or (doc['disk'] and doc['journal'] and doc['catalogPublication']
                              and doc['registrationPending'] is False and not result['pendingReviews']))
    return issues, result


def observe(args):
    # Refuse a broken installation before preflight without running reporter code here.
    try:
        compile(REPORTER.read_bytes(), str(REPORTER), 'exec')
    except (SyntaxError, OSError):
        return status(['ReportFailed'])
    raw, summary, error = fresh_preflight(args)
    issues = [error] if error else []
    if summary and summary['status'] == 'Blocked':
        issues.append('PreflightBlocked')
    command = [REPORTER, '--root', args.root, '--max-age-seconds', str(args.max_age_seconds)]
    for key in ('max_bytes', 'min_free_bytes'):
        value = getattr(args, key)
        if value is not None:
            command.extend(['--' + key.replace('_', '-'), str(value)])
    if raw is not None:
        command.append('--preflight-stdin')
    details = {'preflight': summary}
    try:
        code, report = capture(command, args.timeout_seconds, raw)
        findings, fields = project(report, code, summary)
        issues.extend(issue for issue in findings if issue not in issues)
        details.update(fields)
    except subprocess.TimeoutExpired:
        issues.append('ReportTimeout')
    except INPUT_ERRORS:
        issues.append('ReportFailed')
    if args.min_system_free_bytes is not None:
        try:
            free = shutil.disk_usage('/').free
            details['systemAvailableBytes'] = free
            if free < args.min_system_free_bytes:
                issues.append('LowSystemFreeSpace')
        except OSError:
            issues.append('SystemDiskUnavailable')
    return status(issues, **details)


def status(issues, **details):
    return dict(format=FORMAT, checkedAt=datetime.now(timezone.utc).isoformat(),
                status='Attention' if issues else 'Healthy', issues=issues, **details)


def check_previous(parent, name):
    try:
        old = single_file_info(parent, name)
    except FileNotFoundError:
        return
    if old.st_uid != os.getuid() or old.st_size > 65536:
        raise ValueError
    with open_checked_file(parent, name, old) as stream:
        previous = json.loads(stream.read(65537))
        if not isinstance(previous, dict) or previous.get('format') != FORMAT:
            raise ValueError


def run(args):
    # Keep output handling independent of the reporter so even a missing
    # installation can replace the preceding observation with a failure.
    path = args.output.absolute()
    if not path.name or '..' in path.parts or path.parent.resolve(strict=True) != path.parent:
        raise ValueError
    if path == args.config.resolve() or any(path.is_relative_to(p.resolve()) for p in (args.root, args.repo)):
        raise ValueError
    with open_dir_nofollow(path.parent) as parent:
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_previous(parent, path.name)
        atomic_replace_json(parent, path.name, status(['MonitorIncomplete']))
        result = observe(args)
        atomic_replace_json(parent, path.name, result)
        return result


class MonitorParser(RedactedArgumentParser):
    error_status = 1
    error_message = None

    def error(self, message):
        print(json.dumps(status(['InvalidArguments']), separators=(',', ':')))
        super().error(message)


def main():
    os.umask(0o077)
    parser = MonitorParser(description=__doc__, allow_abbrev=False)
    for key in ('root', 'repo', 'config', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--timeout-seconds', type=int, default=90)
    parser.add_argument('--max-age-seconds', type=int, default=7200)
    parser.add_argument('--max-bytes', type=int)
    parser.add_argument('--min-free-bytes', type=int)
    parser.add_argument('--min-system-free-bytes', type=int, help='Minimum available bytes on /')
    args = parser.parse_args()
    thresholds = (args.max_age_seconds, args.max_bytes, args.min_free_bytes, args.min_system_free_bytes)
    if args.timeout_seconds <= 0 or any(value is not None and value < 0 for value in thresholds):
        parser.error('Invalid threshold')
    try:
        result = run(args)
    except (OSError, ValueError, OverflowError, RuntimeError):
        result = status(['MonitorFailed'])
        print(json.dumps(result, separators=(',', ':')))
        return 1
    print(json.dumps(result, separators=(',', ':'), sort_keys=True))
    return 2 if result['issues'] else 0


if __name__ == '__main__':
    sys.exit(main())
