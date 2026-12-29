"""Schedule bounded AppId lookups and persist evidence and registration cooldowns."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import tempfile

from tokenforge_lib import catalog_publication as publisher, lab_appid_readback as readback_tool, lab_files
from tokenforge_lib.appid_review_inputs import read_snapshot
from tokenforge_offline_catalog import OfflineCatalog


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


def cleanup_auth(state):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).timestamp()
    for path in state.glob('.auth-*'):
        info = path.lstat()
        if (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077 and info.st_mtime < cutoff):
            shutil.rmtree(path)


def lookup(state, config, selected, registration_ids, pending, catalog_pin, now):
    if not registration_ids:
        return readback_tool.readback(state, config, selected)
    # Exclusive creation also stops further writes after an interrupted attempt.
    lab_files.write_json(pending, {'appIds': registration_ids, 'catalogCommit': catalog_pin,
                                  'startedAt': now.isoformat()}, exclusive=True)
    try:
        return readback_tool.readback(state, config, selected, registration_ids)
    except subprocess.CalledProcessError as exc:
        if readback_tool.failure_phase(exc) in ('Configuration', 'PasskeyAuthentication',
                                               'GraphAuthorization', 'IdentityBinding'):
            pending.unlink(missing_ok=True)
            lab_files.sync_directory(state)
        raise


def save_readback(state, snapshot, issuer, catalog_pin, selected, result, now):
    rows = readback_tool.validate_rows(result, selected)
    output = Path(tempfile.mkdtemp(prefix=now.strftime('%Y%m%dT%H%M%SZ-'), dir=state))
    lab_files.sync_directory(state)
    issue_pin = lab_files.write_json(output / 'issue.json', snapshot)
    checked = datetime.now(timezone.utc).replace(microsecond=0)
    pin = lab_files.write_json(output / 'readback.json', {
        'checkedAt': checked.isoformat(), 'catalogCommit': catalog_pin, 'issue': readback_tool.ISSUE,
        'issueSha256': issue_pin, 'selectedAppIds': selected, 'completedCount': len(rows), **result,
    })
    records = readback_tool.draft_records(rows, pin, checked.date().isoformat())
    lab_files.write_json(output / 'reviewed-draft.json', {
        'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
        'issue': readback_tool.ISSUE, 'issuer': issuer, 'records': records,
    })
    return output.name, checked, rows, len(records)


def save_cooldowns(connection, identity, rows, checked, registration_ids, failed_app):
    checks = [
        (identity, row['appId'],
         (checked + timedelta(days=30 if row['outcome'] in ('MicrosoftOwner', 'ManagedIdentity') else 7)).isoformat())
        for row in rows]
    if failed_app is not None:
        # The next selected ID failed. IDs after it were never attempted.
        checks.append((identity, failed_app, (checked + timedelta(hours=6)).isoformat()))
    connection.executemany('INSERT OR REPLACE INTO lookups VALUES (?, ?, ?)', checks)
    connection.executemany('INSERT OR REPLACE INTO registration_slots VALUES (?, ?, ?)',
                           [(identity, row['appId'], checked.isoformat()) for row in rows
                            if row['appId'] in registration_ids])


def run(args):
    config = lab_files.load_config(args.config)
    state = lab_files.private_path(args.state_dir, directory=True)
    with lab_files.worker_lock(state):
        cleanup_auth(state)
        snapshot = readback_tool.read_queue(config['issueNodeId'])
        queue, _, _ = read_snapshot(snapshot, readback_tool.ISSUE)
        catalog_pin, verified = current_catalog(args.repo)
        db = state / 'lookups.sqlite'
        try:
            os.close(os.open(db, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        lab_files.private_path(db)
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
            result = lookup(state, config, selected, registration_ids, pending, catalog_pin, now)
            run_name, checked, rows, record_count = save_readback(
                state, snapshot, config['issuer'], catalog_pin, selected, result, now)
            failed_app = selected[len(rows)] if result['failure'] else None
            save_cooldowns(connection, identity, rows, checked, registration_ids, failed_app)
            summary = {'status': 'Partial' if result['failure'] else 'Complete', 'lookedUp': len(rows),
                       'selected': len(selected), 'reviewRecords': record_count, 'run': run_name}
            if registration_blocked or result['failure'] == 'RegistrationUncertain':
                summary['registrationBlocked'] = True
        # The connection context has committed both cooldowns and registration history.
        if registration_ids and result['failure'] != 'RegistrationUncertain':
            pending.unlink(missing_ok=True)
            lab_files.sync_directory(state)
        return summary
