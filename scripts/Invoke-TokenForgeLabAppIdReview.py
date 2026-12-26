#!/usr/bin/env python3
"""Read the public #151 queue and collect bounded private lab readback evidence."""

import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

sys.dont_write_bytecode = True
from tokenforge_offline_catalog import OfflineCatalog, app_id_is_canonical, decode


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


review = load_tool('Review-TokenForgeAppIdBatch')
publisher = load_tool('Publish-TokenForgePublicCatalog')
ISSUE = 151
ISSUE_OWNER_ID = 6653432
CONFIG_FIELDS = {'tenantId', 'clientId', 'principalName', 'modulePath', 'portalModulePath',
                 'dependencyLockPath', 'passkeyPath',
                 'redirectUri', 'issueNodeId', 'issuer'}
OPTIONAL_FIELDS = {'principalId', 'passkeyModulePath', 'registrationLimit', 'registrationClientId'}
OUTCOMES = {'MicrosoftOwner', 'Missing', 'ManagedIdentity', 'OtherPrincipalType',
            'OwnerUnavailable', 'OwnerOutsideRegistry', 'CreationRefused'}
AUDIENCES = {'AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount',
             'PersonalMicrosoftAccount'}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def private_path(path, *, directory=False):
    mode = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if mode.st_uid != os.getuid() or mode.st_mode & 0o077 or not kind(mode.st_mode):
        raise ValueError('Expected an owned private directory or regular file')
    if not directory and mode.st_nlink != 1:
        raise ValueError('Linked private files are refused')
    return path


def load_config(path):
    with private_path(path).open('rb') as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Configuration exceeds 16 KiB')
    config = decode(raw)
    if not isinstance(config, dict) or config.keys() - OPTIONAL_FIELDS != CONFIG_FIELDS:
        raise ValueError('Unexpected configuration fields')
    if (not all(app_id_is_canonical(config[key]) for key in ('tenantId', 'clientId'))
            or ('principalId' in config and not app_id_is_canonical(config['principalId']))
            or not re.fullmatch(r'[^@\s]{1,160}@[^@\s]{1,159}', config['principalName'])
            or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,100}', config['issuer'])
            or not re.fullmatch(r'[A-Za-z0-9_=-]{1,128}', config['issueNodeId'])
            or config['redirectUri'] != 'https://login.microsoftonline.com/common/oauth2/nativeclient'):
        raise ValueError('Invalid identity or callback configuration')
    registration_limit = config.get('registrationLimit', 0)
    if (type(registration_limit) is not int or not 0 <= registration_limit <= 10
            or (registration_limit and ('principalId' not in config
                or not app_id_is_canonical(config.get('registrationClientId'))
                or config['registrationClientId'] == config['clientId']))):
        raise ValueError('Registration requires a bounded limit, pinned principal and separate client')
    for key in ('modulePath', 'portalModulePath', 'dependencyLockPath', 'passkeyPath'):
        if not Path(config[key]).is_absolute():
            raise ValueError('Use absolute installation and passkey paths')
    return config


def read_queue(node_id):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    url = f'https://api.github.com/repos/nathanmcnulty/TokenForge/issues/{ISSUE}'
    request = Request(url, headers={'User-Agent': 'TokenForge-lab-readback', 'Accept': 'application/vnd.github+json'})
    with opener.open(request, timeout=15) as response:
        raw = response.read(262145)
    if len(raw) > 262144:
        raise ValueError('Issue snapshot exceeds 256 KiB')
    row = decode(raw)
    if (row.get('node_id') != node_id or row.get('state') != 'open' or 'pull_request' in row
            or (row.get('user') or {}).get('id') != ISSUE_OWNER_ID):
        raise ValueError('The pinned review issue is unavailable')
    return {'issue': {key: row[key] for key in ('number', 'html_url', 'updated_at', 'body', 'node_id')}}


def current_catalog(repo):
    parent = publisher.remote_tip(repo)
    subprocess.run([*publisher.publication_git(repo), 'fetch', '--quiet', '--no-tags', '--no-write-fetch-head',
                    publisher.DATA_URL, parent], check=True, timeout=60, capture_output=True,
                   env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'})
    catalog = OfflineCatalog(repo, parent)
    verified, excluded = (catalog.partition(value)['Applications'] for value in (True, False))
    catalog.app_ids(verified, excluded)
    return parent, verified.keys()


def select_batch(queue, verified, last_check, now, limit):
    due = []
    for app_id in sorted(queue.keys() - verified):
        previous = last_check.get(app_id)
        if previous is None or previous <= now:
            due.append((previous or '', app_id))
    return [app_id for _, app_id in sorted(due)[:limit]]


def validate_rows(result, selected):
    if not isinstance(result, dict) or result.keys() != {'rows', 'failure'} or not isinstance(result['rows'], list):
        raise ValueError('Invalid lookup response')
    rows, failure = result['rows'], result['failure']
    if (failure is not None and failure not in ('LookupFailed', 'RegistrationUncertain') or len(rows) > len(selected)
            or (failure is None) != (len(rows) == len(selected))):
        raise ValueError('Inconsistent lookup completion')
    for row, expected in zip(rows, selected):
        if (not isinstance(row, dict) or row.keys() != {'appId', 'outcome', 'audience'}
                or row['appId'] != expected or row['outcome'] not in OUTCOMES
                or (row['audience'] is not None and
                    (row['outcome'] != 'MicrosoftOwner' or row['audience'] not in AUDIENCES))):
            raise ValueError('Unexpected AppId or lookup evidence fields')
    return rows


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, document, *, replace=False, exclusive=False):
    data = publisher.canonical_json(document)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            # The registration interlock must never replace an existing marker.
            os.link(temporary, path)
        else:
            # Run directories have a single writer under the worker lock.
            if not replace and os.path.lexists(path):
                raise FileExistsError(path)
            os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    sync_directory(path.parent)
    return hashlib.sha256(data).hexdigest()


def failure_phase(error):
    if not isinstance(error, subprocess.CalledProcessError) or not isinstance(error.stderr, bytes):
        return None
    match = re.fullmatch(
        rb'Lab AppId verification stopped during '
        rb'(Configuration|PasskeyAuthentication|GraphAuthorization|IdentityBinding|LabReadback)'
        rb'\. Details suppressed\.\r?\n(?:AADSTS[0-9]{4,9}\r?\n)?', error.stderr)
    return match[1].decode('ascii') if match else None


def readback(state, config, selected, registration_ids=()):
    with tempfile.TemporaryDirectory(prefix='.auth-', dir=state) as work:
        request = Path(work) / 'request.json'
        write_json(request, {'config': config, 'appIds': selected, 'registrationIds': list(registration_ids)})
        script = Path(__file__).with_name('Read-TokenForgeLabAppIdBatch.ps1')
        try:
            result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', str(script),
                                     '-RequestPath', str(request)], check=True, capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=540)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
            rows = []
            for index in range(len(selected)):
                path = Path(work) / f'row-{index}.json'
                if not path.exists():
                    break
                with private_path(path).open('rb') as stream:
                    raw = stream.read(1025)
                if len(raw) > 1024:
                    raise ValueError('Oversized lookup checkpoint')
                rows.append(decode(raw))
            if not rows:
                raise
            failure = None
            if len(rows) < len(selected):
                failure = 'RegistrationUncertain' if selected[len(rows)] in registration_ids else 'LookupFailed'
            recovered = {'rows': rows, 'failure': failure}
            validate_rows(recovered, selected)
            return recovered
        return decode(result.stdout)


def draft_records(rows, pin, day):
    records = []
    for index, row in enumerate(rows):
        binding = {'appId': row['appId'], 'observedOn': day, 'receiptSha256': pin,
                   'recordLocator': f'readback.json#/rows/{index}'}
        if row['outcome'] == 'MicrosoftOwner':
            records.append(dict(binding, outcome='MicrosoftOwner', source='ServicePrincipalOwner',
                                receiptId=f'{pin}-{index}-owner'))
            if row['audience'] is not None:
                records.append(dict(binding, outcome='Audience', source='DeclaredAudience', audience=row['audience'],
                                    receiptId=f'{pin}-{index}-audience'))
        elif row['outcome'] == 'ManagedIdentity':
            records.append(dict(binding, outcome='ManagedIdentity', source='ServicePrincipalType',
                                receiptId=f'{pin}-{index}-type'))
        elif row['outcome'] == 'CreationRefused':
            records.append(dict(binding, outcome='Inconclusive', source='CreationRefusal',
                                receiptId=f'{pin}-{index}-creation'))
    return records


@contextmanager
def worker_lock(state):
    lock_fd = os.open(state / '.worker.lock', os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(lock_fd, 'r+b') as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise ValueError('Invalid worker lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def cleanup_auth(state):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).timestamp()
    for path in state.glob('.auth-*'):
        info = path.lstat()
        if (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077 and info.st_mtime < cutoff):
            shutil.rmtree(path)


def run(args):
    config = load_config(args.config)
    state = private_path(args.state_dir, directory=True)
    with worker_lock(state):
        cleanup_auth(state)
        snapshot = read_queue(config['issueNodeId'])
        queue, _, _ = review.read_snapshot(snapshot, ISSUE)
        catalog_pin, verified = current_catalog(args.repo)
        db = state / 'lookups.sqlite'
        try:
            os.close(os.open(db, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        private_path(db)
        principal_name = config['principalName'].casefold()
        principal = config.get('principalId') or principal_name
        identity = hashlib.sha256('/'.join((config['tenantId'], principal, config['clientId'])).encode()).hexdigest()
        name_identity = hashlib.sha256('/'.join((config['tenantId'], principal_name, config['clientId'])).encode()).hexdigest()
        now = datetime.now(timezone.utc).replace(microsecond=0)
        with closing(sqlite3.connect(db)) as connection, connection:
            connection.execute('CREATE TABLE IF NOT EXISTS lookups (identity TEXT, app_id TEXT, '
                               'next_check TEXT NOT NULL, PRIMARY KEY (identity, app_id))')
            last = dict(connection.execute('SELECT app_id, MAX(next_check) FROM lookups '
                                           'WHERE identity IN (?, ?) GROUP BY app_id', (identity, name_identity)))
            pending = state / 'registration-pending.json'
            registration_blocked = config.get('registrationLimit', 0) and (pending.exists() or pending.is_symlink())
            selected = select_batch(queue, verified, last, now.isoformat(), args.limit)
            if not selected:
                result = {'status': 'NoWork', 'lookedUp': 0}
                if registration_blocked:
                    result['registrationBlocked'] = True
                return result
            registration_ids = [app for app in selected
                                if queue[app]['source'] in ('sign-in', 'sign-in and provisioning')]
            # Offer the bounded slots least-recently-used first, independently of lookup cooldowns.
            connection.execute('CREATE TABLE IF NOT EXISTS registration_slots (identity TEXT, app_id TEXT, '
                               'offered_at TEXT NOT NULL, PRIMARY KEY (identity, app_id))')
            offered = dict(connection.execute('SELECT app_id, offered_at FROM registration_slots '
                                              'WHERE identity = ?', (identity,)))
            registration_ids.sort(key=lambda app: offered.get(app, ''))
            registration_ids = registration_ids[:config.get('registrationLimit', 0)]
            if registration_blocked:
                registration_ids = []
            if registration_ids:
                # Exclusive creation also stops further writes after an interrupted attempt.
                write_json(pending, {'appIds': registration_ids, 'catalogCommit': catalog_pin, 'startedAt': now.isoformat()},
                           exclusive=True)
                try:
                    result = readback(state, config, selected, registration_ids)
                except subprocess.CalledProcessError as exc:
                    if failure_phase(exc) in ('Configuration', 'PasskeyAuthentication', 'GraphAuthorization',
                                              'IdentityBinding'):
                        pending.unlink(missing_ok=True)
                        sync_directory(state)
                    raise
            else:
                result = readback(state, config, selected)
            rows = validate_rows(result, selected)
            output = Path(tempfile.mkdtemp(prefix=now.strftime('%Y%m%dT%H%M%SZ-'), dir=state))
            sync_directory(state)
            issue_pin = write_json(output / 'issue.json', snapshot)
            checked = datetime.now(timezone.utc).replace(microsecond=0)
            pin = write_json(output / 'readback.json', {'checkedAt': checked.isoformat(),
                             'catalogCommit': catalog_pin, 'issue': ISSUE, 'issueSha256': issue_pin,
                             'selectedAppIds': selected, 'completedCount': len(rows), **result})
            records = draft_records(rows, pin, checked.date().isoformat())
            write_json(output / 'reviewed-draft.json', {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                       'issue': ISSUE, 'issuer': config['issuer'], 'records': records})
            checks = [
                (identity, row['appId'],
                 (checked + timedelta(days=30 if row['outcome'] in ('MicrosoftOwner', 'ManagedIdentity') else 7)).isoformat())
                for row in rows]
            if result['failure']:
                # The next selected ID failed. IDs after it were never attempted.
                checks.append((identity, selected[len(rows)], (checked + timedelta(hours=6)).isoformat()))
            connection.executemany('INSERT OR REPLACE INTO lookups VALUES (?, ?, ?)', checks)
            connection.executemany('INSERT OR REPLACE INTO registration_slots VALUES (?, ?, ?)',
                                   [(identity, row['appId'], checked.isoformat()) for row in rows
                                    if row['appId'] in registration_ids])
            summary = {'status': 'Partial' if result['failure'] else 'Complete', 'lookedUp': len(rows),
                       'selected': len(selected), 'reviewRecords': len(records), 'run': output.name}
            if registration_blocked or result['failure'] == 'RegistrationUncertain':
                summary['registrationBlocked'] = True
        # The connection context has committed both cooldowns and registration history.
        if registration_ids and result['failure'] != 'RegistrationUncertain':
            pending.unlink(missing_ok=True)
            sync_directory(state)
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--limit', type=int, choices=range(1, 11), default=5)
    args = parser.parse_args()
    os.umask(0o077)
    if any(name.startswith('GIT_') and name != 'GIT_PAGER' for name in os.environ):
        parser.exit(1, 'Run the worker without inherited Git overrides\n')
    try:
        report = run(args)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        phase = failure_phase(exc)
        detail = f' during {phase}' if phase else ''
        parser.exit(1, f'Lab AppId review stopped{detail} ({type(exc).__name__})\n')
    print(json.dumps(report, sort_keys=True))
    return 2 if report['status'] == 'Partial' else 0


if __name__ == '__main__':
    sys.exit(main())
