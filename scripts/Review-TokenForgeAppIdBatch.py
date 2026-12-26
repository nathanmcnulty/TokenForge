#!/usr/bin/env python3
"""Review a pinned issue batch against local, retained AppId evidence."""

import argparse
from collections import Counter
from datetime import date, datetime
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import sys

from tokenforge_offline_catalog import (
    OfflineCatalog, app_id_is_canonical, canonical, claim_ledger, claims_digest, decode,
)
from tokenforge_public_membership import capture_ids


delta = import_module('Diff-TokenForgePublicCatalog')
SOURCES = delta.SOURCE_NAMES
CANDIDATE = re.compile(
    r'- `([0-9a-f-]{36})` \| (sign-in and provisioning|sign-in|provisioning) \| '
    r'(audience unknown|multi-tenant|multi-tenant and personal|personal only) \| (publisher unknown|verified publisher)'
)
RECEIPT_SOURCES = {
    'MicrosoftOwner': {'SignInOwner', 'ServicePrincipalOwner', 'AuthoritativeMicrosoftRecord'},
    'NonMicrosoftOwner': {'SignInOwner', 'ServicePrincipalOwner', 'AuthoritativeOwnerRecord'},
    'ManagedIdentity': {'ServicePrincipalType'},
    'Inconclusive': {'CreationRefusal', 'OwnerUnavailable'},
    'Audience': {'DeclaredAudience'},
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_text(data):
    return json.dumps(data, indent=2, sort_keys=True)


def read_bytes(path, expected=None):
    with path.open('rb') as stream:
        raw = stream.read(8_388_609)
    if len(raw) > 8_388_608:
        raise ValueError(f'{path.name} exceeds the JSON input size limit')
    checksum = digest(raw)
    if expected is not None and checksum != expected:
        raise ValueError(f'{path.name} fails its pinned SHA-256')
    return raw, checksum


def read_input(path, expected=None):
    raw, checksum = read_bytes(path, expected)
    return decode(raw), checksum


def read_snapshot(snapshot, issue_number):
    issue = snapshot['issue']
    number = issue.get('issue_number', issue.get('number'))
    url = issue.get('html_url', issue.get('url'))
    if number != issue_number or url != f'https://github.com/nathanmcnulty/TokenForge/issues/{issue_number}':
        raise ValueError('Snapshot issue does not match the job')
    updated = datetime.strptime(issue['updated_at'], '%Y-%m-%dT%H:%M:%SZ')
    body = issue['body']
    header, *lines = body.splitlines()
    if header != '<!-- tokenforge-signin-review:v3 -->':
        raise ValueError('Unexpected issue body marker')
    rows = {}
    for line in lines:
        match = CANDIDATE.fullmatch(line)
        if not match or not app_id_is_canonical(match[1]) or match[1] in rows:
            raise ValueError('Invalid or duplicate issue candidate')
        app_id, source, audience, publisher = match.groups()
        rows[app_id] = {'source': source, 'audienceHint': audience, 'publisherHint': publisher}
    return rows, updated, digest(body.encode())


def read_reviewed(document, issue):
    if (set(document) != {'format', 'schemaVersion', 'issue', 'issuer', 'records'}
            or document['format'] != 'TokenForgeReviewedAppIdEvidence'
            or document['schemaVersion'] != 1 or document['issue'] != issue
            or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,100}', document['issuer'])):
        raise ValueError('Unsupported reviewed evidence document or mismatched issue')
    records = {}
    for entry in document['records']:
        fields = {'appId', 'observedOn', 'outcome', 'source', 'receiptSha256', 'receiptId', 'recordLocator'}
        optional = {'supersedes'} | ({'audience'} if entry['outcome'] == 'Audience' else set())
        if not fields <= entry.keys() or entry.keys() - fields - optional:
            raise ValueError('Unexpected reviewed evidence fields')
        if not app_id_is_canonical(entry['appId']):
            raise ValueError('Invalid reviewed evidence AppId')
        if not all(re.fullmatch(r'[A-Za-z0-9_.:/#-]{1,160}', entry[field])
                   for field in ('receiptId', 'recordLocator')):
            raise ValueError('Invalid reviewed receipt identity or record locator')
        if date.fromisoformat(entry['observedOn']).isoformat() != entry['observedOn']:
            raise ValueError('Invalid evidence date')
        if entry['source'] not in RECEIPT_SOURCES.get(entry['outcome'], set()):
            raise ValueError('Unsupported evidence source for disposition')
        if not re.fullmatch(r'[0-9a-f]{64}', entry['receiptSha256']):
            raise ValueError('Reviewed evidence requires an underlying receipt SHA-256')
        if 'supersedes' in entry and not re.fullmatch(r'[0-9a-f]{64}', entry['supersedes']):
            raise ValueError('Invalid correction reference')
        if entry['outcome'] == 'Audience' and entry.get('audience') not in {
                'AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount', 'PersonalMicrosoftAccount'}:
            raise ValueError('Expected a recognized authoritative audience')
        entry = dict(entry, issuer=document['issuer'])
        key = digest(json_text(entry).encode())
        if key in records:
            raise ValueError('Duplicate reviewed evidence')
        records[key] = entry
    return records


def merge_reviewed(previous, incoming):
    records = previous | incoming
    identities = {(entry['issuer'], entry['receiptId']) for entry in records.values()}
    if len(identities) != len(records):
        raise ValueError('An issuer reused a reviewed receipt ID for different evidence')
    for entry in incoming.values():
        target = entry.get('supersedes')
        if target is not None:
            prior = records.get(target)
            if (not prior or prior['appId'] != entry['appId'] or prior['issuer'] != entry['issuer']
                    or prior['observedOn'] >= entry['observedOn']
                    or (prior['outcome'] == 'Audience') != (entry['outcome'] == 'Audience')):
                raise ValueError('Correction must reference earlier evidence from the same issuer, AppId and dimension')
    return records


def verify_signature(document_bytes, signature_bytes, issuer, allowed_signers):
    if allowed_signers is None or not allowed_signers.is_file():
        raise ValueError('A local SSH allowed-signers file is required for reviewed evidence')
    with TemporaryDirectory() as directory:
        signature = Path(directory) / 'review.sig'
        signature.write_bytes(signature_bytes)
        result = subprocess.run(
            ['ssh-keygen', '-Y', 'verify', '-f', str(allowed_signers), '-I', issuer,
             '-n', 'tokenforge-appid-review', '-s', str(signature)],
            input=document_bytes, capture_output=True, timeout=10, check=False
        )
    if result.returncode != 0:
        raise ValueError('Reviewed evidence signature verification failed')


def read_catalog(repo, commit, captures):
    catalog = OfflineCatalog(repo, commit)
    verified = catalog.partition(True)['Applications']
    nonverified = catalog.partition(False)
    excluded = nonverified['Applications']
    claims = claim_ledger(verified, excluded)
    ledger = catalog.verified_evidence()
    if verified.keys() != ledger.keys():
        raise ValueError('Verified catalog and evidence keys disagree')
    membership = {}
    provenance = delta.pinned_sources(nonverified)
    delta.validate_additions(provenance['microsoftApps'], claims)
    for name, stamp in provenance.items():
        members = capture_ids(name, captures / (name + '.json'), stamp['sha256'])
        catalog_ids = {app_id for app_id, rows in claims.items()
                       if any(claim['Location'] == stamp['url'] for claim in rows)}
        additions = stamp['additions'].keys()
        if (len(members) != stamp['currentIdCount'] or members & additions
                or members | additions != catalog_ids):
            raise ValueError(f'{name} capture membership disagrees with the catalog source claims')
        membership[name] = members
    return (verified, excluded, ledger, membership), provenance, claims


def evidence_needed(observation, state, historical):
    if state not in ('Unresolved', 'Conflict'):
        return []
    if state == 'Conflict':
        return ['Reconcile the contradictory exact-AppId records with a reviewed source correction.']
    needed = ['A dated record identifying the application owner for this exact AppId and authoritative ownership corroboration.']
    if observation['source'] in ('sign-in', 'sign-in and provisioning'):
        needed.append('Sign-in evidence can bind the event application AppId to the application owner.')
    if observation['source'] in ('provisioning', 'sign-in and provisioning'):
        needed.append('A service-principal record can bind the provisioning target AppId to its principal type and owner.')
    if historical:
        needed.append('An exact AppId binding to the earlier managed-identity result can resolve that disposition.')
    if observation['audienceHint'].startswith('multi-tenant'):
        needed.append('Confirm tenancy separately with authoritative signInAudience or equivalent evidence.')
    return needed


def assess(observations, bindings, historical, catalog_data, public):
    verified, excluded, ledger, membership = catalog_data
    by_app = {}
    superseded = {entry['supersedes'] for entry in bindings.values() if 'supersedes' in entry}
    for key, evidence in bindings.items():
        by_app.setdefault(evidence['appId'], {})[key] = evidence
    cases = {}
    for app_id in sorted(observations.keys() | public.keys()):
        observation = observations.get(app_id, {'source': 'public', 'audienceHint': 'audience unknown',
                                                'publisherHint': 'publisher unknown'})
        receipts = by_app.get(app_id, {})
        active = {key: entry for key, entry in receipts.items() if key not in superseded}
        conclusions = {row['outcome'] for row in active.values()} - {'Inconclusive', 'Audience'}
        audiences = sorted({row['audience'] for row in active.values() if row['outcome'] == 'Audience'})
        if app_id in verified:
            catalog_disposition = 'Verified'
            catalog_evidence = ledger[app_id]
            conclusions.add('MicrosoftOwner')
        elif app_id in excluded:
            catalog_disposition = excluded[app_id]['Disposition']
            catalog_evidence = excluded[app_id].get('Evidence')
        else:
            catalog_disposition = catalog_evidence = None
        state = 'Conflict' if len(conclusions) > 1 else next(iter(conclusions), 'Unresolved')
        cases[app_id] = {
            **observation,
            'catalogDisposition': catalog_disposition,
            'catalogEvidence': catalog_evidence,
            'historicalUnresolved': app_id in historical,
            'reviewState': state,
            'reviewedEvidenceIds': sorted(receipts),
            'activeEvidenceIds': sorted(active),
            'declaredAudiences': audiences,
            'publicEvidenceIds': sorted(public.get(app_id, {})),
            'publicMatches': sorted(name for name, ids in membership.items() if app_id in ids),
            'evidenceNeeded': evidence_needed(observation, state, app_id in historical),
        }
    return cases


def differences(before, after):
    changes = []
    for app_id in sorted(before.keys() | after.keys()):
        old, new = before.get(app_id), after.get(app_id)
        if new is None:
            changes.append({'appId': app_id, 'reasons': ['RemovedFromSnapshot']})
        elif old is None:
            reason = 'AlreadyReviewed' if new['reviewState'] not in ('Unresolved', 'Conflict') else 'NewCase'
            changes.append({'appId': app_id, 'reasons': [reason]})
        else:
            fields = {
                'reviewState': 'ReviewState', 'reviewedEvidenceIds': 'ReviewedEvidence',
                'declaredAudiences': 'DeclaredAudience', 'publicEvidenceIds': 'PublicClaim',
                'catalogDisposition': 'CatalogDisposition', 'catalogEvidence': 'CatalogEvidence',
                'publicMatches': 'PublicMembership', 'source': 'ObservationSource',
                'audienceHint': 'AudienceHint', 'publisherHint': 'PublisherHint',
            }
            reasons = [reason for key, reason in fields.items() if old[key] != new[key]]
            if reasons:
                changes.append({'appId': app_id, 'reasons': reasons})
    return changes


def retained_queue_reasons(item, case):
    obsolete = set()
    if case['reviewState'] != 'Unresolved':
        obsolete.add('NewCase')
    if (case['catalogDisposition'] == 'Verified' and case['reviewState'] == 'MicrosoftOwner'
            and item.get('catalogDisposition') != 'Verified'):
        obsolete.update(('ReviewState', 'ReviewedEvidence'))
    return [reason for reason in item.get('reasons', []) if reason not in obsolete]


def queue_item(app, case, reasons, previous, identity):
    if not reasons:
        return None
    fields = ('reviewState', 'catalogDisposition', 'catalogEvidence', 'activeEvidenceIds',
              'publicEvidenceIds', 'publicMatches', 'declaredAudiences', 'evidenceNeeded')
    item = {'appId': app, 'reasons': list(dict.fromkeys(reasons)), **{key: case[key] for key in fields}}
    if previous and item == {key: value for key, value in previous.items() if key != 'fingerprint'}:
        return previous
    item['fingerprint'] = digest(json_text([identity, item]).encode())
    return item


def current_pending(report, acknowledged=()):
    # Older reports may contain a pending snapshot that predates the current case.
    pending = {}
    for app, previous in sorted(report.get('pending', {}).items()):
        case = report['cases'].get(app)
        if case is None:
            continue
        item = queue_item(app, case, retained_queue_reasons(previous, case), previous, previous['fingerprint'])
        if item is None or item['fingerprint'] in acknowledged:
            continue
        # A schema upgrade alone does not reopen an acknowledged item.
        if previous['fingerprint'] in acknowledged and all(
                item.get(key) == value for key, value in previous.items() if key != 'fingerprint'):
            continue
        pending[app] = item
    return pending


def next_queue(previous, cases, changes, identity, acknowledged):
    previous_items = current_pending(previous, acknowledged)
    old_cases = previous.get('cases', {})
    changed = {change['appId']: change['reasons'] for change in changes}
    pending = {}
    new_items = []
    for app in sorted(changed.keys() | previous_items.keys()):
        case = cases.get(app)
        if case is None:
            continue
        old = old_cases.get(app, {})
        previous_item = previous_items.get(app)
        retained = retained_queue_reasons(previous_item or {}, case)
        reasons = []
        published = case['catalogDisposition'] == 'Verified'
        state = case['reviewState']
        if previous and not old and state == 'Unresolved':
            reasons.append('NewCase')
        if state != old.get('reviewState', 'Unresolved'):
            if not published or state == 'Conflict' or old.get('reviewState') == 'Conflict':
                reasons.append('ReviewState')
        if case['declaredAudiences'] != old.get('declaredAudiences', []):
            reasons.append('DeclaredAudience')
        if (case['publicEvidenceIds'] != old.get('publicEvidenceIds', [])
                or (old and 'PublicMembership' in changed.get(app, ()))):
            reasons.append('PublicClaim')
        old_evidence = old.get('activeEvidenceIds', [])
        active_evidence = case['activeEvidenceIds']
        corrected = state == 'Unresolved' and set(old_evidence).difference(active_evidence)
        if not reasons and old_evidence != active_evidence and (retained or corrected):
            reasons.append('ReviewedEvidence')
        item = queue_item(app, case, retained + reasons, previous_item, identity)
        if item is not None:
            pending[app] = item
            if item != previous_item:
                new_items.append(item)
    return pending, new_items


def read_public_handoff(document, commit, proven_sources, pinned_claims):
    review = document['review']
    if (document['format'] != 'TokenForgePublicCatalogDelta' or document['schemaVersion'] != 1
            or document['baselineCommit'] != commit or document['complete'] is not True
            or document['sources'].keys() != SOURCES or review['coverageGaps'] != {}
            or any(row['status'] not in {'Compared', 'Unchanged', 'RevisionChangedSameContent'}
                   for row in document['sources'].values())
            or review['reviewItemCount'] != len(review['reviewItems'])
            or not isinstance(review['nextState']['cases'], dict)):
        raise ValueError('Expected a complete public review handoff for the pinned catalog')
    existing = {
        (row['appId'], source, row['previousClaimsSha256'], row['currentClaimsSha256'])
        for source, stamp in document['sources'].items() if stamp['status'] == 'Compared'
        for row in stamp['provenanceChanges']
    }
    additions = {}
    for row in document['newApplications']:
        if row['disposition'] != 'Pending':
            continue
        sources = row['sources']
        claim_digests = row.get('currentClaimsSha256', {})
        if 'currentClaimsSha256' in row and (
                not isinstance(claim_digests, dict) or claim_digests.keys() != set(sources)
                or any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
                       for value in claim_digests.values())):
            raise ValueError('Invalid new application currentClaimsSha256')
        for source in sources:
            addition = (row['appId'], source)
            if addition in additions:
                raise ValueError('Duplicate new application source in the replay inventory')
            additions[addition] = claim_digests.get(source)
    cases = {}
    for item in review['reviewItems']:
        app = item['appId']
        if not app_id_is_canonical(app) or app in cases or item['disposition'] != 'Pending':
            raise ValueError('Invalid public review AppId or disposition')
        evidence = {}
        for row in item['evidence']:
            source = row['source']
            pin = delta.claim_pin(proven_sources[source], app)
            values = [row[key] for key in ('url', 'previousClaims', 'currentClaims')]
            key = digest(canonical(values))
            if (source not in SOURCES or row['evidenceId'] != key or key in evidence
                    or not isinstance(row['previousClaims'], list) or not isinstance(row['currentClaims'], list)
                    or row['previousClaims'] == row['currentClaims']
                    or row['url'] != proven_sources[source]['url']
                    or row['previousCaptureSha256'] != pin['sha256']
                    or row['previousRevision'] != pin['revision']
                    or not re.fullmatch(r'[a-f0-9]{64}', row['captureSha256'])
                    or not re.fullmatch(r'[a-f0-9]{40}', row['revision'])
                    or key not in review['nextState']['cases'][app]['evidenceIds']
                    or document['sources'][source]['status'] != 'Compared'
                    or row['revision'] != document['sources'][source]['revision']
                    or row['captureSha256'] != document['sources'][source]['verifiedCaptureSha256']):
                raise ValueError('Invalid public review claim')
            before, after = (delta.claims_for(claims, row['url']) for claims in values[1:])
            if (len(before) != len(values[1]) or len(after) != len(values[2]) or before == after
                    or before != delta.claims_for(pinned_claims.get(app, ()), row['url'])
                    or (app in pinned_claims and
                        (app, source, claims_digest(before), claims_digest(after)) not in existing)
                    or (app not in pinned_claims and (app, source) not in additions)):
                raise ValueError('Public review claim disagrees with the exact AppId in the replay inventory')
            addition_digest = additions.get((app, source))
            if app not in pinned_claims and addition_digest is not None and addition_digest != claims_digest(after):
                raise ValueError('Public review claim disagrees with new application currentClaimsSha256')
            evidence[key] = {field: row[field] for field in (
                'source', 'revision', 'captureSha256', 'previousClaims', 'currentClaims'
            )}
        if not evidence:
            raise ValueError('Empty public review item')
        cases[app] = evidence
    return cases


def draft_update(updated, commit, counts, actionable):
    if not actionable:
        return None
    lines = [f'Local exact-AppId review of the issue snapshot updated at `{updated}`.',
             f'Catalog revision `{commit}`.', '',
             ', '.join(f'{count} {state}' for state, count in sorted(counts.items())) + '.', '',
             'Review changes in this batch', '']
    lines.extend(f"- `{row['appId']}` ({', '.join(row['reasons'])})" for row in actionable)
    return '\n'.join(lines) + '\n'


def descriptor(job_path, job, name, reader=read_input):
    value = job[name]
    if set(value) != {'file', 'sha256'} or not re.fullmatch(r'[0-9a-f]{64}', value['sha256']):
        raise ValueError(f'{name} requires a file and pinned SHA-256')
    return reader(job_path.parent / value['file'], value['sha256'])


def read_job(path):
    job, job_hash = read_input(path)
    required = {'format', 'issue', 'snapshot', 'catalogCommit', 'captures'}
    if (not required <= job.keys() or job.keys() - required - {'reviewed', 'signature', 'publicHandoff'}
            or ('reviewed' in job) != ('signature' in job)
            or job['format'] != 'TokenForgeAppIdReviewJob'
            or type(job['issue']) is not int or job['issue'] <= 0
            or not re.fullmatch(r'[0-9a-f]{40}', job['catalogCommit'])):
        raise ValueError('Unsupported review job')
    return job, job_hash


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
    historical_receipt = Path(__file__).resolve().parents[1] / 'docs/discovery-coverage-issue-151.json'
    seed, seed_hash = read_input(historical_receipt)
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


def public_fallback_batch(report, run, limit):
    if (report.get('format') != 'TokenForgeAppIdReviewReport'
            or type(report.get('schemaVersion')) is not int or report['schemaVersion'] != 1):
        raise ValueError('Public fallback selection requires a version 1 AppId review report')
    for field, pattern in (('snapshotSha256', r'[0-9a-f]{64}'), ('catalogCommit', r'[0-9a-f]{40}')):
        value = report.get(field)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError(f'Public fallback selection requires a valid report {field} pin')
    if report['issue'] != 151:
        raise ValueError('Public fallback selection requires an issue #151 review run')
    eligible = [
        app_id for app_id, case in sorted(report['cases'].items())
        if case['source'] == 'provisioning'
        and case['catalogDisposition'] is None and not case['reviewedEvidenceIds']
    ]
    return {
        'format': 'TokenForgePublicFallbackBatch',
        'schemaVersion': 1,
        'issue': report['issue'],
        'run': run,
        'snapshotSha256': report['snapshotSha256'],
        'catalogCommit': report['catalogCommit'],
        'limit': limit,
        'eligibleCount': len(eligible),
        'appIds': eligible[:limit],
    }


def acknowledge(connection, app, fingerprint):
    with connection:
        connection.execute('BEGIN IMMEDIATE')
        report = load_report(connection)
        item = current_pending(report or {}).get(app)
        if item is None or item['fingerprint'] != fingerprint:
            raise ValueError('No current review item matches this AppId and fingerprint')
        connection.execute('INSERT OR IGNORE INTO review_acknowledgements VALUES (?)', (fingerprint,))
    return {'status': 'acknowledged', 'appId': app, 'fingerprint': fingerprint}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True, help='Local SQLite database, one per issue')
    parser.add_argument('--allowed-signers', type=Path, help='Trusted SSH allowed-signers file outside the inbox')
    parser.add_argument('--repo', type=Path, default=Path.cwd(), help='Local repository with pinned Git objects')
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument('--job', type=Path, help='Read an atomically delivered job manifest and record the result')
    operation.add_argument('--inbox', type=Path, help='Process ready *.job.json manifests in filename order')
    operation.add_argument('--report', nargs='?', type=int, const=0, metavar='RUN', help='Print the latest or numbered report')
    operation.add_argument('--queue', action='store_true', help='Print current unacknowledged decisions')
    operation.add_argument('--ack', nargs=2, metavar=('APP_ID', 'FINGERPRINT'), help='Acknowledge one current decision')
    parser.add_argument('--public-fallback-limit', type=int, metavar='N',
                        help='With --report RUN, print up to N unreviewed issue #151 AppIds for local public review')
    args = parser.parse_args()
    if args.public_fallback_limit is not None and (
            args.public_fallback_limit <= 0 or args.report is None or args.report <= 0):
        parser.error('--public-fallback-limit requires a positive limit and an explicit positive --report RUN')
    results = []
    inbox_job = None
    try:
        if args.job or args.inbox:
            if args.inbox and not args.inbox.is_dir():
                raise ValueError('Review inbox is unavailable')
            paths = [args.job] if args.job else sorted(args.inbox.glob('*.job.json'))
            with sqlite3.connect(args.state, timeout=30, isolation_level='IMMEDIATE') as connection:
                for path in paths:
                    if args.inbox:
                        inbox_job = path
                    with connection:
                        connection.execute('BEGIN IMMEDIATE')
                        initialize(connection)
                        outcome = run_job(connection, args.repo, path, args.allowed_signers)
                    if args.job or outcome['status'] != 'unchanged':
                        results.append(outcome)
                    inbox_job = None
            result = results[0] if args.job else {'accepted': results}
        elif args.ack:
            with sqlite3.connect(args.state.resolve().as_uri() + '?mode=rw', uri=True, timeout=30) as connection:
                result = acknowledge(connection, *args.ack)
        else:
            with sqlite3.connect(args.state.resolve().as_uri() + '?mode=ro', uri=True) as connection:
                result = load_report(connection, args.report or None)
                if result is None:
                    raise ValueError('Review report is unavailable')
                if args.queue:
                    result = read_queue(connection, result)
                elif args.public_fallback_limit is not None:
                    result = public_fallback_batch(result, args.report, args.public_fallback_limit)
        print(json_text(result))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired, sqlite3.Error) as error:
        if args.inbox and results:
            print(json_text({'accepted': results}))
        if inbox_job is None:
            print(f'Review failed: {error}', file=sys.stderr)
        else:
            print(f'Review failed for inbox job {str(inbox_job)!r}: {error}. '
                  'To continue, correct the problem or move this manifest out of the inbox, then retry.',
                  file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
