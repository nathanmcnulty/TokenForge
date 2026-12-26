#!/usr/bin/env python3
"""Compare retained public source observations to a published catalog, offline."""

import argparse
from collections import defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import signal
import subprocess
import sys

from tokenforge_offline_catalog import (
    ISSUE_RECEIPT, OfflineCatalog, app_id_is_canonical, canonical, claim_ledger, claims_digest,
    decode, pinned_unresolved_cases,
)


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def hex_id(value, length):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{%d}' % length, value)


def utc(value):
    if not isinstance(value, str):
        return False
    try:
        date = datetime.fromisoformat(value)
        return date.utcoffset() is not None and date.utcoffset().total_seconds() == 0
    except ValueError:
        return False


def claims_for(claims, url):
    # Preserve the publisher's nullable resource bucket separately from named resources.
    normalized = set()
    for claim in claims:
        if claim['Location'] != url:
            continue
        if 'Grants' in claim:
            grants = defaultdict(set)
            for grant in claim['Grants']:
                if (not isinstance(grant, dict) or grant.keys() != {'ResourceId', 'Scopes'}
                        or (grant['ResourceId'] is not None and not isinstance(grant['ResourceId'], str))
                        or not isinstance(grant['Scopes'], list)
                        or not all(isinstance(scope, str) for scope in grant['Scopes'])):
                    raise ValueError('Invalid grant claim')
                grants[grant['ResourceId']].update(grant['Scopes'])
            claim = dict(claim, Grants=[{'ResourceId': key, 'Scopes': sorted(grants[key])}
                                        for key in sorted(grants, key=canonical)])
        normalized.add(canonical(claim))
    return sorted(normalized)


def field_values(claims):
    fields = defaultdict(set)
    for claim in claims:
        for field, value in claim.items():
            if field in {'SourceName', 'Location', 'Evidence'}:
                continue
            if field == 'Grants':
                for grant in value:
                    resource = {'ResourceId': grant['ResourceId']}
                    scopes = [{'ResourceId': grant['ResourceId'], 'Scope': scope} for scope in grant['Scopes']]
                    fields[field].update(canonical(entry) for entry in scopes or [resource])
                continue
            else:
                values = value if isinstance(value, list) else [value]
            fields[field].update(canonical(entry) for entry in values)
    return fields


def ordered_values(values):
    return [decode(value) for value in sorted(values)]


CONFLICT_FIELDS = ('IsResourceCandidate', 'OwnerTenantId')


def field_changes(prior, sources, ledger, projected, changed_apps, conflict_evidence=None):
    def provenance(name, current):
        old, observed = claim_pin(prior[name], app_id), sources[name]
        return {'source': name, 'url': prior[name]['url'],
                'revision': observed['revision'] if current else old['revision'],
                'captureSha256': (observed.get('verifiedCaptureSha256', old['sha256'])
                                  if current else old['sha256'])}

    def competing(snapshot, source, field, changed, current):
        claims = []
        for name, fields in snapshot.items():
            values = fields.get(field, set())
            if name == source:
                values = values - changed
            if values:
                claims.append({**provenance(name, current), 'values': ordered_values(values)})
        return claims

    rows = []
    for app_id in sorted(changed_apps):
        retained = ledger.get(app_id, ())
        before = {name: field_values(claim for claim in retained if claim['Location'] == prior[name]['url'])
                  for name in sorted(prior)}
        after = {name: field_values(map(decode, projected[name].get(app_id, ())))
                 if name in projected else fields for name, fields in before.items()}
        if conflict_evidence is not None:
            conflict_evidence[app_id] = {
                field: {'previous': competing(before, None, field, set(), False),
                        'current': competing(after, None, field, set(), True)}
                for field in CONFLICT_FIELDS
            }
        for name in sorted(projected):
            for field in before[name].keys() | after[name].keys():
                old = before[name].get(field, set())
                new = after[name].get(field, set())
                if old != new:
                    removed, added = old - new, new - old
                    pin = claim_pin(prior[name], app_id)
                    rows.append({'appId': app_id, 'field': field,
                                 **provenance(name, True),
                                 'previousRevision': pin['revision'],
                                 'previousCaptureSha256': pin['sha256'],
                                 'addedValues': ordered_values(added),
                                 'removedValues': ordered_values(removed),
                                 'competingClaims': {'previous': competing(before, name, field, removed, False),
                                                     'current': competing(after, name, field, added, True)}})
    return sorted(rows, key=lambda row: (row['appId'], row['field'], row['source']))


SOURCE_NAMES = {'roadtools', 'microsoftApps', 'resources'}
COMPLETE_STATUSES = {'Unchanged', 'RevisionChangedSameContent', 'Compared'}
REVIEW_FORMAT = 'TokenForgePublicCatalogReviewState'


def coverage_gaps(sources):
    return {name: row['status'] for name, row in sources.items()
            if row['status'] not in COMPLETE_STATUSES}


def claim_pin(stamp, app_id):
    return stamp.get('additions', {}).get(app_id, stamp)


def pinned_sources(baseline):
    prior = {row['source']: dict(row, additions={}) for row in baseline['Upstream']}
    if len(prior) != len(baseline['Upstream']) or set(prior) != SOURCE_NAMES:
        raise ValueError('Baseline source stamps are incomplete or duplicated')
    for old in prior.values():
        if not hex_id(old.get('revision'), 40) or not hex_id(old.get('sha256'), 64):
            raise ValueError('Invalid published source stamp')
    # Policy v1 originally kept these pins only on pending rows. New catalogs
    # index them separately so a promotion cannot lose the source attribution.
    stamp = prior['microsoftApps']
    pins = baseline.get('PublicAdditions', {})
    if not isinstance(pins, dict):
        raise ValueError('Invalid public additions index')
    if 'PublicAdditions' not in baseline:
        for app_id, row in baseline.get('Applications', {}).items():
            evidence = row.get('Evidence') or {}
            if evidence.get('EvidenceSource') != 'PublishedEntraDocs' or 'PublicSourceRevision' not in evidence:
                continue
            if evidence['PublicCaptureSha256'] != stamp['sha256']:
                claims = row['CatalogRecord']['Records']['Discovery///']['Attributes']['SourceClaims']
                pins[app_id] = {'baseSha256': stamp['sha256'], 'revision': evidence['PublicSourceRevision'],
                                'sha256': evidence['PublicCaptureSha256'],
                                'claimsSha256': claims_digest(claims_for(claims, stamp['url']))}
    for app_id, pin in pins.items():
        if (not app_id_is_canonical(app_id) or not isinstance(pin, dict)
                or not hex_id(pin.get('baseSha256'), 64) or not hex_id(pin.get('claimsSha256'), 64)
                or not hex_id(pin.get('revision'), 40) or not hex_id(pin.get('sha256'), 64)):
            raise ValueError('Invalid additive provenance')
        if pin['baseSha256'] != stamp['sha256']:
            continue  # Full reconciliation replaced this baseline.
        if pin['revision'] == stamp['revision'] or pin['sha256'] == stamp['sha256']:
            raise ValueError('Additive provenance conflicts with the baseline')
        stamp['additions'][app_id] = pin
    return prior


def validate_additions(stamp, ledger):
    for app_id, pin in stamp['additions'].items():
        claims = ledger.get(app_id, ())
        if (len(claims) != 1 or claims_digest(claims_for(claims, stamp['url'])) != pin['claimsSha256']
                or claims[0].get('Evidence') != 'PublishedEntraDocs'
                or claims[0].get('Location') != stamp['url'] or claims[0].get('SourceName') != stamp['url']
                or not isinstance(claims[0].get('Name'), str)
                or type(claims[0].get('IsResourceCandidate')) is not bool):
            raise ValueError('Invalid additive EntraDocs claim')


def read_projection(projected, name, url):
    if (not isinstance(projected, dict)
            or projected.keys() != {'inputRecordCount', 'quarantinedRecordCount', 'projectionComplete', 'applications'}
            or type(projected['inputRecordCount']) is not int
            or type(projected['quarantinedRecordCount']) is not int
            or not 0 <= projected['quarantinedRecordCount'] <= projected['inputRecordCount']
            or (name != 'microsoftApps' and projected['quarantinedRecordCount'] != 0)
            or type(projected['projectionComplete']) is not bool
            or not isinstance(projected['applications'], dict)
            or (projected['inputRecordCount'] == projected['quarantinedRecordCount']
                and projected['applications'])):
        raise ValueError('Invalid projection accounting')
    current = {}
    for app_id, claims in projected['applications'].items():
        if (not app_id_is_canonical(app_id) or not isinstance(claims, list) or not claims
                or any(not isinstance(claim, dict) or claim.get('Location') != url for claim in claims)):
            raise ValueError('Invalid projected AppId or claims')
        current[app_id] = claims_for(claims, url)
    return current


def has_entra_docs_claim(claims):
    return any(decode(claim).get('Evidence') == 'PublishedEntraDocs' for claim in claims)


def comparison_status(old, revision, capture_hash):
    # Both replay and private intake must account for additions outside the full stamp.
    if capture_hash and any(pin['revision'] == revision and pin['sha256'] != capture_hash
                            for pin in old['additions'].values()):
        return 'StampConflict'
    if revision == old['revision']:
        if capture_hash not in (None, old['sha256']):
            return 'StampConflict'
        if not old['additions']:
            return 'Unchanged'
    if not capture_hash:
        return 'NeedsCapture'
    if capture_hash == old['sha256'] and not old['additions']:
        return 'RevisionChangedSameContent'
    return 'Compared'


def compare(baseline, observations, load_ledger, project, review_evidence=None, conflict_evidence=None):
    prior = pinned_sources(baseline)
    if not isinstance(observations, dict) or set(observations) - set(prior):
        raise ValueError('Unknown source observation')
    ledger = None
    sources = {}
    additions = {}
    projections = {}
    changed_apps = set()
    for name, old in sorted(prior.items()):
        item = {'previousRevision': old['revision'], 'url': old['url']}
        sources[name] = item
        stamp = observations.get(name)
        if not isinstance(stamp, dict) or stamp.get('status') == 'Unavailable':
            item['status'] = 'Unavailable'
            continue
        if (set(stamp) - {'revision', 'committedAt', 'checkedAt', 'sha256'}
                or not hex_id(stamp.get('revision'), 40)
                or not utc(stamp.get('checkedAt'))
                or (stamp.get('committedAt') is not None and not utc(stamp['committedAt']))
                or ('sha256' in stamp and not hex_id(stamp['sha256'], 64))):
            item['status'] = 'InvalidStamp'
            continue
        item.update(revision=stamp['revision'], checkedAt=stamp['checkedAt'], committedAt=stamp.get('committedAt'))
        capture_hash = stamp.get('sha256')
        status = comparison_status(old, stamp['revision'], capture_hash)
        if status not in ('Compared', 'RevisionChangedSameContent'):
            item['status'] = status
            continue
        try:
            projected = project(name, capture_hash)
            current = read_projection(projected, name, old['url'])
        except subprocess.TimeoutExpired:
            item['status'] = 'Interrupted'
            continue
        except FileNotFoundError:
            item['status'] = 'NeedsCapture'
            continue
        except (subprocess.SubprocessError, ValueError, KeyError, TypeError, OSError):
            item['status'] = 'InvalidCapture'
            continue
        if not projected['projectionComplete'] or (projected['inputRecordCount'] and not current):
            item.update(status='IncompleteProjection', verifiedCaptureSha256=capture_hash)
            continue
        if status == 'RevisionChangedSameContent':
            item.update(status=status, verifiedCaptureSha256=capture_hash)
            continue
        if ledger is None:
            ledger = load_ledger()
            validate_additions(prior['microsoftApps'], ledger)
        previous = {key: claims_for(claims, old['url']) for key, claims in ledger.items()}
        previous = {key: claims for key, claims in previous.items() if claims}
        # A quarantined EntraDocs row may be the prior record of an apparently absent AppId.
        if projected['quarantinedRecordCount'] and any(
                has_entra_docs_claim(claims) and not has_entra_docs_claim(current.get(key, ()))
                for key, claims in previous.items()):
            item.update(status='IncompleteProjection', verifiedCaptureSha256=capture_hash)
            continue
        projections[name] = current
        changes = []
        for app_id in sorted(set(current) | set(previous)):
            before, after = previous.get(app_id), current.get(app_id)
            if app_id not in ledger:
                additions.setdefault(app_id, []).append(name)
            elif before != after:
                changes.append({'appId': app_id,
                                'previousClaimsSha256': claims_digest(before),
                                'currentClaimsSha256': claims_digest(after)})
            if before == after:
                continue
            changed_apps.add(app_id)
            if review_evidence is not None:
                pin = claim_pin(old, app_id)
                evidence = {
                    'source': name, 'url': old['url'],
                    'previousRevision': pin['revision'], 'previousCaptureSha256': pin['sha256'],
                    'revision': stamp['revision'], 'captureSha256': capture_hash,
                    'checkedAt': stamp['checkedAt'],
                    'reason': ('NewAppId' if app_id not in ledger else
                               'SourceClaimAdded' if before is None else
                               'SourceClaimRemoved' if after is None else 'SourceClaimChanged'),
                    'previousClaims': [decode(claim) for claim in before or ()],
                    'currentClaims': [decode(claim) for claim in after or ()],
                }
                review_evidence.setdefault(app_id, []).append(evidence)
        item.update(status='Compared', verifiedCaptureSha256=capture_hash, provenanceChanges=changes)
    gaps = coverage_gaps(sources)
    new_apps = [{'appId': key, 'sources': names, 'disposition': 'Pending'}
                for key, names in sorted(additions.items())]
    if conflict_evidence is not None and not gaps:
        for row in new_apps:
            row['currentClaimsSha256'] = {
                name: claims_digest(projections[name][row['appId']]) for name in row['sources']
            }
    return {'complete': not gaps, 'sources': sources, 'coverageGaps': gaps,
            'fieldChanges': None if gaps else field_changes(
                prior, sources, ledger, projections, changed_apps, conflict_evidence),
            'newApplications': new_apps}


def load_review_state(path, baseline_commit):
    if path is None:
        cases = pinned_unresolved_cases(baseline_commit, ISSUE_RECEIPT)
        return {'format': REVIEW_FORMAT, 'schemaVersion': 1, 'cases': cases}

    with path.open('rb') as stream:
        raw = stream.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError('Review state exceeds 16 MiB')
    state = decode(raw)
    if (not isinstance(state, dict) or set(state) != {'format', 'schemaVersion', 'cases'}
            or state['format'] != REVIEW_FORMAT or type(state['schemaVersion']) is not int
            or state['schemaVersion'] != 1 or not isinstance(state['cases'], dict)):
        raise ValueError('Invalid review state')
    for app_id, case in state['cases'].items():
        if (not app_id_is_canonical(app_id) or not isinstance(case, dict)
                or set(case) != {'status', 'issue', 'evidenceIds'}
                or case['status'] not in ('Pending', 'Unresolved')
                or (case['issue'] is not None and (type(case['issue']) is not int or case['issue'] < 1))
                or not isinstance(case['evidenceIds'], list)
                or not all(hex_id(value, 64) for value in case['evidenceIds'])
                or case['evidenceIds'] != sorted(set(case['evidenceIds']))):
            raise ValueError('Invalid review case')
    return state


def review_handoff(receipt, state, observed):
    gaps = receipt['coverageGaps']
    if gaps:
        return {'coverageGaps': gaps, 'reviewItemCount': None, 'reviewItems': None, 'nextState': None}

    items = []
    cases = state['cases']
    for app_id, evidence in sorted(observed.items()):
        prior = cases.get(app_id)
        seen = set(prior['evidenceIds']) if prior else set()
        new = []
        for row in evidence:
            # Capture and check timestamps are provenance. Only different claim evidence opens work.
            evidence_id = digest([row[key] for key in ('url', 'previousClaims', 'currentClaims')])
            if evidence_id not in seen:
                new.append({**row, 'evidenceId': evidence_id})
                seen.add(evidence_id)
        if not new:
            continue
        action = 'Open' if prior is None else 'Reopen' if prior['status'] == 'Unresolved' else 'Update'
        issue = prior['issue'] if prior else None
        items.append({'appId': app_id, 'issue': issue, 'action': action,
                      'disposition': 'Pending', 'evidence': new})
        cases[app_id] = {'status': 'Pending', 'issue': issue, 'evidenceIds': sorted(seen)}
    return {'coverageGaps': {}, 'reviewItemCount': len(items), 'reviewItems': items, 'nextState': state}


def interrupt_replay(_signum, _frame):
    raise KeyboardInterrupt


def backlog_claim_changes(receipt, observed):
    if not receipt['complete']:
        return None
    return [{'appId': app_id, **row} for app_id, rows in sorted(observed.items()) for row in rows]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-repo', type=Path, required=True)
    parser.add_argument('--baseline-commit', required=True)
    parser.add_argument('--observations', type=Path, required=True)
    parser.add_argument('--captures', type=Path)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--review', action='store_true', help='Emit an offline ownership-review handoff')
    parser.add_argument('--review-state', type=Path, help='Prior nextState JSON or operator-maintained review state')
    parser.add_argument('--backlog-evidence', action='store_true',
                        help='Include full claim transitions for private analyst intake')
    args = parser.parse_args()
    catalog = OfflineCatalog(args.baseline_repo, args.baseline_commit)
    nonverified = catalog.partition(False)

    def load_ledger():
        return claim_ledger(catalog.partition(True)['Applications'], nonverified['Applications'])

    def project(name, sha256):
        if args.captures is None or not (capture := args.captures / (name + '.json')).is_file():
            raise FileNotFoundError(name)
        if args.native is None:
            raise ValueError('Changed captures require an approved local runtime')
        script = Path(__file__).with_name('Read-TokenForgeCatalogSourceClaims.ps1')
        result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', str(script),
                                 '-Name', name, '-CapturePath', str(capture), '-Sha256', sha256,
                                 '-NativeExecutablePath', str(args.native)], capture_output=True, check=True, timeout=180)
        return decode(result.stdout)

    with args.observations.open('rb') as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Observation document exceeds 16 KiB')
    observations = decode(raw)
    review = args.review or args.review_state is not None
    state = load_review_state(args.review_state, catalog.commit) if review else None
    if review or args.backlog_evidence:
        evidence = {}
        conflicts = {} if args.backlog_evidence else None
        previous_handler = signal.signal(signal.SIGTERM, interrupt_replay)
        try:
            receipt = compare(nonverified, observations, load_ledger, project, evidence, conflicts)
        except KeyboardInterrupt:
            receipt = {'complete': False, 'newApplications': [],
                       'fieldChanges': None,
                       'coverageGaps': {row['source']: 'Interrupted' for row in nonverified['Upstream']},
                       'sources': {row['source']: {'status': 'Interrupted', 'url': row['url'],
                                                  'previousRevision': row['revision']}
                                   for row in nonverified['Upstream']}}
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
        if review:
            receipt['review'] = review_handoff(receipt, state, evidence)
        if args.backlog_evidence:
            receipt['claimChanges'] = backlog_claim_changes(receipt, evidence)
            receipt['conflictEvidence'] = conflicts if receipt['complete'] else None
    else:
        receipt = compare(nonverified, observations, load_ledger, project)
    print(json.dumps({'format': 'TokenForgePublicCatalogDelta', 'schemaVersion': 1,
                      'baselineCommit': args.baseline_commit, 'revisionLabelsVerified': False, 'observationsSha256': hashlib.sha256(raw).hexdigest(),
                      **receipt}, sort_keys=True, indent=2))
    return 0 if receipt['complete'] else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f'Catalog delta refused: {exc}')
