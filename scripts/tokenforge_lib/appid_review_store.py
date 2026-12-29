"""Record AppId review jobs and acknowledgements in the local SQLite store."""

from collections import Counter
from datetime import datetime

from tokenforge_lib.appid_review_cases import assess, current_pending, differences, draft_update, next_queue
from tokenforge_lib.appid_review_inputs import (
    descriptor, json_text, merge_reviewed, read_bytes, read_catalog, read_input, read_job,
    read_public_handoff, read_reviewed, read_snapshot, verify_signature,
)
from tokenforge_lib.json_io import sha256_bytes as digest
from tokenforge_offline_catalog import decode, ISSUE_RECEIPT, OfflineCatalog


def initialize(connection):
    connection.execute('''CREATE TABLE IF NOT EXISTS review_runs (
        sequence INTEGER PRIMARY KEY,
        input_digest TEXT NOT NULL UNIQUE,
        report TEXT NOT NULL
    )''')
    connection.execute('''CREATE TABLE IF NOT EXISTS accepted_jobs (
        digest TEXT PRIMARY KEY,
        sequence INTEGER NOT NULL
    )''')
    connection.execute('''CREATE TABLE IF NOT EXISTS review_acknowledgements (
        fingerprint TEXT PRIMARY KEY
    )''')


def load_report(connection, sequence=None):
    if sequence is None:
        row = connection.execute('SELECT report FROM review_runs ORDER BY sequence DESC LIMIT 1').fetchone()
    else:
        row = connection.execute('SELECT report FROM review_runs WHERE sequence = ?', (sequence,)).fetchone()
    return decode(row[0]) if row else None


def run_job(connection, repo, job_path, allowed_signers):
    job, job_hash = read_job(job_path)
    accepted = connection.execute('SELECT sequence FROM accepted_jobs WHERE digest = ?', (job_hash,)).fetchone()
    if accepted:
        return {'status': 'unchanged', 'run': accepted[0], 'changes': 0}
    result = record_job(connection, repo, job_path, job, allowed_signers)
    connection.execute('INSERT INTO accepted_jobs (digest, sequence) VALUES (?, ?)', (job_hash, result['run']))
    return result


def record_job(connection, repo, job_path, job, allowed_signers):
    snapshot, snapshot_hash = descriptor(job_path, job, 'snapshot')
    observations, updated, body_hash = read_snapshot(snapshot, job['issue'])
    incoming = {}
    if 'reviewed' in job:
        document_bytes, _ = descriptor(job_path, job, 'reviewed', read_bytes)
        signature, _ = descriptor(job_path, job, 'signature', read_bytes)
        document = decode(document_bytes)
        incoming = read_reviewed(document, job['issue'])
        verify_signature(document_bytes, signature, document['issuer'], allowed_signers)

    previous = load_report(connection)
    if previous:
        if previous['issue'] != job['issue']:
            raise ValueError('State database belongs to another issue')
        last_updated = datetime.strptime(previous['issueUpdatedAt'], '%Y-%m-%dT%H:%M:%SZ')
        if updated < last_updated or (updated == last_updated and body_hash != previous['issueBodySha256']):
            raise ValueError('Snapshot is stale or disagrees with the saved snapshot at the same timestamp')

    bindings = merge_reviewed(previous['reviewedEvidence'] if previous else {}, incoming)
    commit = job['catalogCommit']
    if previous and previous['catalogCommit'] != commit:
        catalog = OfflineCatalog(repo, commit)
        try:
            catalog._read('merge-base', '--is-ancestor', previous['catalogCommit'], commit)
        except ValueError as error:
            raise ValueError('Catalog revision must descend from the previous review pin') from error

    historical = set()
    seed, seed_hash = read_input(ISSUE_RECEIPT)
    if seed['issue'] == job['issue']:
        historical = {row['appId'] for row in seed['candidates'] if row['ownershipReview'] is None}
    catalog_data, proven_sources, pinned_claims = read_catalog(
        repo, commit, job_path.parent / job['captures'])
    public = previous['publicEvidence'] if previous else {}
    if 'publicHandoff' in job:
        handoff, _ = descriptor(job_path, job, 'publicHandoff')
        for app, evidence in read_public_handoff(handoff, commit, proven_sources, pinned_claims).items():
            public[app] = public.get(app, {}) | evidence
    identity = digest(json_text([job['issue'], updated.isoformat(), body_hash, commit, sorted(bindings),
                                 {app: sorted(evidence) for app, evidence in public.items()}]).encode())
    existing = connection.execute('SELECT sequence FROM review_runs WHERE input_digest = ?', (identity,)).fetchone()
    if existing:
        return {'status': 'unchanged', 'run': existing[0], 'changes': 0, 'attention': 0}
    cases = assess(observations, bindings, historical, catalog_data, public)
    changes = differences(previous['cases'] if previous else {}, cases)
    pending, new_items = next_queue(previous or {}, cases, changes, identity, acknowledgements(connection))
    counts = dict(Counter(case['reviewState'] for case in cases.values()))
    updated_at = updated.strftime('%Y-%m-%dT%H:%M:%SZ')
    report = {
        'format': 'TokenForgeAppIdReviewReport',
        'schemaVersion': 1,
        'issue': job['issue'],
        'issueUpdatedAt': updated_at,
        'issueBodySha256': body_hash,
        'snapshotSha256': snapshot_hash,
        'catalogCommit': commit,
        'captures': {name: {key: stamp[key] for key in ('revision', 'sha256', 'url')}
                     for name, stamp in proven_sources.items()},
        'historicalReceiptSha256': seed_hash if historical else None,
        'counts': counts,
        'cases': cases,
        'reviewedEvidence': bindings,
        'publicEvidence': public,
        'changes': changes,
        'pending': pending,
        'draftIssueComment': draft_update(updated_at, commit, counts, new_items),
    }
    cursor = connection.execute('INSERT INTO review_runs (input_digest, report) VALUES (?, ?)',
                                (identity, json_text(report)))
    return {'status': 'reviewed', 'run': cursor.lastrowid, 'counts': counts, 'changes': len(changes), 'attention': len(new_items)}


def acknowledgements(connection):
    return {row[0] for row in connection.execute('SELECT fingerprint FROM review_acknowledgements')}


def read_queue(connection, report):
    items = list(current_pending(report, acknowledgements(connection)).values())
    return {'issue': report['issue'], 'catalogCommit': report['catalogCommit'], 'attention': items}


def acknowledge(connection, app, fingerprint):
    with connection:
        connection.execute('BEGIN IMMEDIATE')
        report = load_report(connection)
        item = current_pending(report or {}).get(app)
        if item is None or item['fingerprint'] != fingerprint:
            raise ValueError('No current review item matches this AppId and fingerprint')
        connection.execute('INSERT OR IGNORE INTO review_acknowledgements VALUES (?)', (fingerprint,))
    return {'status': 'acknowledged', 'appId': app, 'fingerprint': fingerprint}
