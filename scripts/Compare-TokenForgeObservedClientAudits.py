#!/usr/bin/env python3
"""Compare two reviewed, hash-pinned TokenForge client audits offline."""

import argparse
from datetime import date
import hashlib
from importlib import import_module
import json
from pathlib import Path
import re

from tokenforge_offline_catalog import DISCLAIMER, app_id_is_canonical, canonical, decode, scope_rows


audit_tool = import_module('Measure-TokenForgeObservedClientAudit')
FIELDS = audit_tool.FIELDS
MAX_AUDIT_BYTES = 64 * 1024 * 1024
SHA256 = re.compile(r'[0-9a-f]{64}')
COMMIT = re.compile(r'[0-9a-f]{40}')
PAIR_EVIDENCE = ('publishedPermissionClaims', 'tenantConsentEvidence', 'tokenScopeObservations')


def load_audit(path, digest):
    if not SHA256.fullmatch(digest) or not path.is_file():
        raise ValueError('Use a regular audit file and its lowercase SHA-256')
    with path.open('rb') as stream:
        raw = stream.read(MAX_AUDIT_BYTES + 1)
    if len(raw) > MAX_AUDIT_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('Audit exceeds the limit or differs from its pin')
    return decode(raw)


def read_evidence_date(claim):
    source = claim['source']
    day = source.get('evidenceDate')
    if day is not None and (not isinstance(day, str) or date.fromisoformat(day).isoformat() != day):
        raise ValueError('Invalid dated configuration evidence')
    if 'evidenceDateKind' in source and (day is None or source['evidenceDateKind'] not in ('observation', 'publication')):
        raise ValueError('Invalid configuration evidence date kind')
    return day


def validate_grant_observation(row, pair, capture_pins):
    replay = audit_tool.grant_replay
    fields = {'ObservedAt', 'Activity', 'ScopesBefore', 'ScopesAfter', 'AddedScopes', 'RemovedScopes'}
    common = {key: row[key] for key in fields}
    source_field = 'source' if 'source' in row else 'sources'
    if row.keys() != fields | {source_field}:
        raise ValueError('Invalid minimized grant observation')
    supplied = [row['source']] if source_field == 'source' else row['sources']
    if (not isinstance(supplied, list) or not supplied or any(
            not isinstance(source, dict) or source.keys() != {'kind', 'sha256'}
            or source['kind'] != 'operatorReviewedTenantGrantAudit' or source['sha256'] not in capture_pins
            for source in supplied) or len({source['sha256'] for source in supplied}) != len(supplied)):
        raise ValueError('Grant observation capture provenance is missing or invalid')
    _, normalized = replay.normalize_event(
        {key: list(value) if isinstance(value, tuple) else value for key, value in common.items()
         if key not in {'AddedScopes', 'RemovedScopes'}}
        | {'ClientAppId': pair[0], 'ResourceAppId': pair[1], 'GrantId': None, 'Result': 'success'},
        2, (*replay.ACTIVITIES, replay.REMOVE))
    if canonical(common) != canonical({key: normalized[key] for key in fields}):
        raise ValueError('Grant observation does not match its normalized scope evidence')


def audit_index(audit):
    version = audit['schemaVersion']
    if (audit['format'] != 'TokenForgeObservedClientAudit' or type(audit['schemaVersion']) is not int
            or version not in (1, 2) or not COMMIT.fullmatch(audit['catalog']['commit'])
            or audit['disclaimer'] != DISCLAIMER or not isinstance(audit['clients'], list)
            or not isinstance(audit['pairs'], list)):
        raise ValueError('Unsupported observed client audit')

    verified = audit['catalog']['verifiedIds']
    if (not isinstance(verified, list) or not all(map(app_id_is_canonical, verified))
            or len(verified) != len(set(verified)) or len(verified) != audit['catalog']['verifiedIdCount']):
        raise ValueError('Invalid verified ID inventory')
    verified = set(verified)

    clients = {}
    for row in audit['clients']:
        app_id = row['AppId']
        if app_id not in verified or app_id in clients:
            raise ValueError('Invalid or duplicate audited client')
        metadata = row['after']
        if metadata.keys() != set(FIELDS):
            raise ValueError('Missing or unrecognized configuration field')
        for field in FIELDS:
            claims = metadata[field]['claims']
            if not isinstance(claims, list):
                raise ValueError('Invalid configuration claims')
            for claim in claims:
                read_evidence_date(claim)
            values = {canonical(claim['value']) for claim in claims}
            status = 'unknown' if not values else 'observed' if len(values) == 1 else 'conflicting'
            if metadata[field]['status'] != status or len(claims) != len(set(map(canonical, claims))):
                raise ValueError('Inconsistent configuration status or duplicate claim')
        clients[app_id] = metadata

    pairs = {}
    observation_count = 0
    grant_only_count = 0
    capture_pins = ({source['sha256'] for source in audit['additionalSources']
                     if source.get('kind') == 'operatorReviewedTenantGrantAudit'
                     and SHA256.fullmatch(source.get('sha256', ''))} if version == 2 else set())
    for row in audit['pairs']:
        key = row['AppId'], row['ResourceId']
        if key[0] not in clients or key[1] not in verified or key in pairs:
            raise ValueError('Invalid or duplicate audited client/resource pair')
        consent = row['tenantConsentEvidence']
        if (not isinstance(consent['observations'], list)
                or consent['status'] != ('observed' if consent['observations'] else 'unknown')):
            raise ValueError('Invalid tenant consent evidence')
        tokens = row['tokenScopeObservations']
        if not isinstance(tokens, list) or (not tokens and (version == 1 or not consent['observations'])) or (
                not all(obs['ClientId'] == key[0] and obs['ResourceId'] == key[1] for obs in tokens)):
            raise ValueError('Invalid pair token observations')
        if version == 2:
            for event in consent['observations']:
                validate_grant_observation(event, key, capture_pins)
        grant_only_count += not tokens
        observation_count += len(tokens)
        if not isinstance(row['publishedPermissionClaims'], list):
            raise ValueError('Invalid published permission claims')
        token_rows = [{name: value for name, value in token.items() if name != 'SourcePath'} for token in tokens]
        identities = list(scope_rows({'SchemaVersion': 1, 'Observations': token_rows, 'Disclaimer': DISCLAIMER}))
        if len({identity for identity, _ in identities}) != len(identities):
            raise ValueError('Duplicate token observation in audit')
        pairs[key] = {
            'publishedPermissionClaims': set(map(canonical, row['publishedPermissionClaims'])),
            'tenantConsentEvidence': set(map(canonical, consent['observations'])),
            # The same observation can move to another export or use another UTC spelling.
            'tokenScopeObservations': {(identity, token['SignatureValidated']) for identity, token in identities},
        }

    totals = audit['coverage']
    if ((len(clients), len(pairs), observation_count) != (totals['clients'], totals['pairs'], totals['observations'])
            or set(clients) != {app for app, _ in pairs}
            or (version == 2 and (type(totals.get('grantOnlyPairs')) is not int
                                 or totals['grantOnlyPairs'] != grant_only_count))):
        raise ValueError('Audited cohort does not match coverage totals')
    return clients, pairs


def latest_date(claims, kind=None):
    return max((day for claim in claims if (kind is None or claim['source'].get('evidenceDateKind') == kind)
                and (day := read_evidence_date(claim)) is not None), default=None)


def source_identity(claim):
    source = claim['source']
    return source.get('url') or source.get('path') or source.get('sha256')


def compare_field(old, new):
    prior_claims = {canonical(claim): claim for claim in old['claims']}
    current_claims = {canonical(claim): claim for claim in new['claims']}
    if prior_claims.keys() == current_claims.keys():
        return None
    old_values = {canonical(claim['value']) for claim in prior_claims.values()}
    new_values = {canonical(claim['value']) for claim in current_claims.values()}
    added = [current_claims[key] for key in sorted(current_claims.keys() - prior_claims.keys())]
    removed = [prior_claims[key] for key in sorted(prior_claims.keys() - current_claims.keys())]
    old_date, new_date = latest_date(old['claims']), latest_date(new['claims'])
    old_observed = latest_date(old['claims'], 'observation')
    new_observed = latest_date(new['claims'], 'observation')

    if not old_values and new_values:
        change = 'newlyDocumented'
    elif old_values and not new_values:
        change = 'becameUnknown'
    elif old_values != new_values:
        change = 'valuesChanged'
    else:
        change = 'unchanged'

    old_sources = {(canonical(claim['value']), source_identity(claim)) for claim in old['claims']}
    corroborated = {value for claim in added if (value := canonical(claim['value'])) in old_values
                    and source_identity(claim) is not None and (value, source_identity(claim)) not in old_sources}
    return {
        'valueChange': change,
        'baselineStatus': old['status'], 'currentStatus': new['status'],
        'baselineLatestEvidenceDate': old_date, 'currentLatestEvidenceDate': new_date,
        'newerDatedEvidence': old_date is not None and new_date is not None and new_date > old_date,
        'baselineLatestObservationDate': old_observed, 'currentLatestObservationDate': new_observed,
        'baselineLatestPublicationDate': latest_date(old['claims'], 'publication'),
        'currentLatestPublicationDate': latest_date(new['claims'], 'publication'),
        'observationDateAdvanced': new_observed is not None and (old_observed is None or new_observed > old_observed),
        'valuesWithNewSources': [decode(value) for value in sorted(corroborated)],
        'addedClaims': added, 'removedClaims': removed,
    }


def review_queue(clients, as_of, stale_days):
    rows = []
    priorities = {'conflict': 0, 'staleObservation': 1, 'unknown': 2, 'observationDateUnknown': 3}
    for app, values in clients.items():
        for field, metadata in values.items():
            observed = latest_date(metadata['claims'], 'observation')
            age = (as_of - date.fromisoformat(observed)).days if as_of is not None and observed else None
            if metadata['status'] == 'conflicting':
                reason = 'conflict'
            elif metadata['status'] == 'unknown':
                reason = 'unknown'
            elif observed is None:
                reason = 'observationDateUnknown'
            elif age is not None and age >= stale_days:
                reason = 'staleObservation'
            else:
                continue
            rows.append({'appId': app, 'field': field, 'reason': reason, 'latestObservationDate': observed,
                         'ageDays': age})
    return sorted(rows, key=lambda row: (priorities[row['reason']], -(row['ageDays'] or 0), row['appId'], row['field']))


def summarize(baseline, current, baseline_digest, current_digest, as_of=None, stale_days=365):
    return summarize_indexed(baseline, current, audit_index(baseline), audit_index(current),
                             baseline_digest, current_digest, as_of, stale_days)


def summarize_indexed(baseline, current, baseline_index, current_index,
                      baseline_digest, current_digest, as_of, stale_days):
    old, old_pairs = baseline_index
    new, new_pairs = current_index
    shared = sorted(old.keys() & new.keys())
    changed = {field: [] for field in FIELDS}
    fields = {}
    for field in FIELDS:
        gaps = [app for app in sorted(new) if new[app][field]['status'] == 'unknown']
        for app in shared:
            delta = compare_field(old[app][field], new[app][field])
            if delta is not None:
                changed[field].append({'appId': app, **delta})
        changes = changed[field]
        fields[field] = {
            state: sum(delta['valueChange'] == state for delta in changes)
            for state in ('newlyDocumented', 'valuesChanged', 'becameUnknown')
        }
        fields[field].update({
            'newClaimsForUnchangedValues': sum(delta['valueChange'] == 'unchanged' and bool(delta['addedClaims'])
                                              for delta in changes),
            'existingValuesWithNewSources': sum(bool(delta['valuesWithNewSources']) for delta in changes),
            'newerDatedEvidence': sum(delta['newerDatedEvidence'] for delta in changes),
            'observationDateAdvanced': sum(delta['observationDateAdvanced'] for delta in changes),
            'currentUnknownAppIds': gaps,
            'currentConflictingAppIds': [app for app in sorted(new) if new[app][field]['status'] == 'conflicting'],
        })

    def pair_ids(keys):
        return [{'appId': app, 'resourceId': resource} for app, resource in sorted(keys)]

    pair_changes = {}
    pair_coverage = {}
    old_pairs_only = old_pairs.keys() - new_pairs.keys()
    new_pairs_only = new_pairs.keys() - old_pairs.keys()
    shared_pairs = sorted(old_pairs.keys() & new_pairs.keys())
    for category in PAIR_EVIDENCE:
        counts = []
        for pair in shared_pairs:
            old_rows, new_rows = old_pairs[pair][category], new_pairs[pair][category]
            if old_rows != new_rows:
                app, resource = pair
                counts.append({'appId': app, 'resourceId': resource, 'addedRows': len(new_rows - old_rows),
                               'removedRows': len(old_rows - new_rows)})
        pair_changes[category] = counts
        pair_coverage[category] = {
            'baselinePairsWithEvidence': sum(bool(row[category]) for row in old_pairs.values()),
            'currentPairsWithEvidence': sum(bool(row[category]) for row in new_pairs.values()),
            'enteredPairsWithEvidence': sum(bool(new_pairs[pair][category]) for pair in new_pairs_only),
            'exitedPairsWithEvidence': sum(bool(old_pairs[pair][category]) for pair in old_pairs_only),
        }

    return {
        'format': 'TokenForgeObservedClientAuditComparison', 'schemaVersion': 1,
        'baseline': {'catalogCommit': baseline['catalog']['commit'], 'auditSha256': baseline_digest},
        'current': {'catalogCommit': current['catalog']['commit'], 'auditSha256': current_digest},
        'cohort': {'sharedClients': len(shared), 'enteredClients': sorted(new.keys() - old.keys()),
                   'exitedClients': sorted(old.keys() - new.keys()),
                   'enteredPairs': pair_ids(new_pairs_only), 'exitedPairs': pair_ids(old_pairs_only)},
        'configurationCoverage': fields, 'configurationChanges': changed,
        'pairEvidenceCoverage': pair_coverage, 'pairEvidenceChanges': pair_changes, 'disclaimer': DISCLAIMER,
        'cohortCoverage': {'verifiedIds': current['catalog']['verifiedIdCount'], 'clients': len(new),
                           'pairs': len(new_pairs), 'observations': current['coverage']['observations']},
        'reviewQueue': {'asOf': as_of.isoformat() if as_of else None, 'staleAfterDays': stale_days,
                        'items': review_queue(new, as_of, stale_days)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ('baseline', 'current'):
        parser.add_argument(f'--{side}', type=Path, required=True)
        parser.add_argument(f'--{side}-sha256', required=True)
    parser.add_argument('--as-of', type=date.fromisoformat, help='UTC date for review ages, YYYY-MM-DD')
    parser.add_argument('--stale-after-days', type=int, default=365)
    args = parser.parse_args()
    if args.stale_after_days < 1:
        parser.error('--stale-after-days must be at least one')
    try:
        report = summarize(load_audit(args.baseline, args.baseline_sha256),
                           load_audit(args.current, args.current_sha256),
                           args.baseline_sha256, args.current_sha256, args.as_of, args.stale_after_days)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
