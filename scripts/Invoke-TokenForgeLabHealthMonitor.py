#!/usr/bin/env python3
"""Capture one publisher preflight and write a private, redacted cron status."""

import argparse
from datetime import datetime, timezone
import fcntl
from importlib import import_module
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import uuid

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
PUBLISHER = SCRIPTS / 'Invoke-TokenForgeLabCatalogPublication.py'
REPORTER = SCRIPTS / 'Get-TokenForgeLabWorkerHealth.py'
FORMAT = 'TokenForgeLabHealthMonitorV1'
ISSUES = {
    'FutureRun', 'StaleRun', 'JobFailed', 'RegistrationBlocked', 'PublicationFailed',
    'PublicationReconciliationRequired', 'PublicationBlocked', 'PreflightBlocked', 'PendingJournal',
    'DiskLimitExceeded', 'LowFreeSpace', 'InvalidLastStatus', 'InvalidPublication', 'RegistrationPending',
    'InvalidState', 'InvalidJournal', 'IncompleteDiskScan', 'InvalidRoot', 'InvalidPreflight',
}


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


def fresh_preflight(args, health):
    try:
        code, raw = capture([PUBLISHER, '--preflight', '--repo', args.repo, '--config', args.config,
                             '--state', args.root / 'state', '--journal', args.root / 'publication'],
                            args.timeout_seconds)
    except subprocess.TimeoutExpired:
        return None, None, 'PreflightTimeout'
    except OSError:
        return None, None, 'PreflightFailed'
    try:
        summary = health.preflight_summary(health.decode_json(raw), [])
    except health.INPUT_ERRORS:
        return None, None, 'InvalidPreflight' if code in (0, 2) else 'PreflightFailed'
    if code != (0 if summary['status'] == 'Clear' else 2):
        return None, None, 'PreflightExitMismatch'
    return raw, summary, None


def project(raw, code, expected, health):
    """Accept only a consistent reporter result. Never relay arbitrary child output."""
    health.require(len(raw) <= health.MAX_JSON_BYTES)
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=health.unique_object,
                     parse_constant=health.reject_number)
    issues = doc['issues']
    health.require(isinstance(issues, list) and all(issue in ISSUES for issue in issues))
    health.require(len(issues) == len(set(issues)))
    health.require(doc['status'] == ('Attention' if issues else 'Healthy'))
    health.require(code == (2 if issues else 0))
    health.require(doc['preflight'] == (expected or {'status': 'NotProvided'}))
    result = {}
    job = doc['lastJob']
    if job is not None:
        status = job['status']
        health.require(status in ('NoWork', 'Complete', 'Partial', 'Failed', 'Error'))
        exit_code = health.count(job['exitCode'])
        health.require('JobFailed' in issues or (status in ('NoWork', 'Complete') and exit_code == 0))
        result['lastJob'] = {'status': status, 'exitCode': exit_code,
                             'finishedAt': health.utc(job['finishedAt']).isoformat()}
    else:
        health.require('InvalidLastStatus' in issues or 'InvalidRoot' in issues)
    if doc['disk'] is not None:
        result['disk'] = {key: health.count(doc['disk'][key]) for key in ('usedBytes', 'availableBytes')}
    if doc['journal'] is not None:
        result['pendingReviews'] = health.count(doc['journal']['pending'])
    health.require(issues or (doc['disk'] and doc['journal'] and doc['catalogPublication']
                              and doc['registrationPending'] is False and not result['pendingReviews']))
    return issues, result


def observe(args):
    try:
        health = import_module(REPORTER.stem)
    except (ImportError, SyntaxError, OSError):
        return status(['ReportFailed'])
    raw, summary, error = fresh_preflight(args, health)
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
        findings, fields = project(report, code, summary, health)
        issues.extend(issue for issue in findings if issue not in issues)
        details.update(fields)
    except subprocess.TimeoutExpired:
        issues.append('ReportTimeout')
    except health.INPUT_ERRORS:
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


def replace(parent, name, result):
    data = (json.dumps(result, separators=(',', ':'), sort_keys=True) + '\n').encode()
    scratch = '.health-' + uuid.uuid4().hex
    fd = os.open(scratch, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(fd, 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        os.replace(scratch, name, src_dir_fd=parent, dst_dir_fd=parent)
    except BaseException:
        os.unlink(scratch, dir_fd=parent)
        raise
    os.fsync(parent)


def check_previous(parent, name):
    try:
        old = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(old.st_mode) or old.st_nlink != 1 or old.st_uid != os.getuid():
        raise ValueError
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, 'rb') as stream:
        if not os.path.samestat(old, os.fstat(fd)) or old.st_size > 65536:
            raise ValueError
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
    parent = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_previous(parent, path.name)
        replace(parent, path.name, status(['MonitorIncomplete']))
        result = observe(args)
        replace(parent, path.name, result)
        return result
    finally:
        os.close(parent)


class MonitorParser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps(status(['InvalidArguments']), separators=(',', ':')))
        self.exit(1)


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
