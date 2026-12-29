"""Assess AppId ownership cases and track actionable changes."""

import re

from tokenforge_lib.appid_review_inputs import json_text
from tokenforge_lib.json_io import sha256_bytes as digest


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


def draft_update(updated, commit, counts, actionable):
    if not actionable:
        return None
    lines = [f'Local exact-AppId review of the issue snapshot updated at `{updated}`.',
             f'Catalog revision `{commit}`.', '',
             ', '.join(f'{count} {state}' for state, count in sorted(counts.items())) + '.', '',
             'Review changes in this batch', '']
    lines.extend(f"- `{row['appId']}` ({', '.join(row['reasons'])})" for row in actionable)
    return '\n'.join(lines) + '\n'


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
