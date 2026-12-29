"""Apply reviewed AppId evidence to public catalog candidates."""

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone

from tokenforge_catalog_candidate import candidate_commit, compact_json
from tokenforge_lib import catalog_diff
from tokenforge_lib.appid_review_inputs import RECEIPT_SOURCES
from tokenforge_lib.json_io import sha256_bytes
from tokenforge_offline_catalog import bound_audience_review, claim_ledger


def stamp(value):
    return value.isoformat().replace('+00:00', 'Z')


def parse_time(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)


def promote(app_id, previous, receipts, when):
    newest = max(receipts.values(), key=lambda entry: (entry['observedOn'], entry['source']))
    observed = stamp(parse_time(newest['observedOn'] + 'T00:00:00Z'))
    if previous is None:
        record = {'AppId': app_id, 'FirstSeenAt': observed, 'LastSeenAt': observed, 'Records': {
            'Discovery///': {'Kind': 'Discovery', 'TenantFingerprint': None, 'PrincipalFingerprint': None,
                             'ResourceId': None, 'FirstSeenAt': observed, 'LastSeenAt': observed,
                             'CurrentVersionFirstSeenAt': observed, 'PresentInLatestRun': False,
                             'Attributes': {'AppId': app_id, 'SourceClaims': [], 'MetadataConflicts': []},
                             'Sources': [], 'PreviousVersions': []}}}
    else:
        record = deepcopy(previous['CatalogRecord'])
    discovery = record['Records']['Discovery///']
    attrs = discovery['Attributes']
    if previous is not None and attrs.get('Ownership') != 'VerifiedMicrosoftOwner':
        version = {field: discovery[field] for field in ('Attributes', 'Sources', 'ContentSha256', 'LastSeenAt')}
        version['Attributes'] = attrs.copy()
        version['FirstSeenAt'] = discovery['CurrentVersionFirstSeenAt']
        discovery['PreviousVersions'].append(version)
        current = max(when, parse_time(discovery['LastSeenAt']))
        discovery.update(CurrentVersionFirstSeenAt=stamp(current), LastSeenAt=stamp(current))
        record['LastSeenAt'] = stamp(max(current, parse_time(record['LastSeenAt'])))
    if attrs.get('Ownership') != 'VerifiedMicrosoftOwner':
        attrs['Ownership'] = 'VerifiedMicrosoftOwner'
        discovery['ContentSha256'] = sha256_bytes(compact_json({
            'Attributes': attrs, 'Sources': discovery['Sources']}))
    evidence = {'EvidenceSource': newest['source'], 'ObservedAtUtc': newest['observedOn'],
                'Result': 'MicrosoftOwner', 'GraphErrorCode': None,
                'OwnerOutsideTargetTenant': None, 'ServicePrincipalType': None,
                'ReviewedEvidenceIds': sorted(receipts)}
    if previous is not None:
        previous_evidence = previous.get('Evidence') or {}
        if previous_evidence.get('SignInAudience') and previous_evidence.get('AudienceReviewedEvidenceIds'):
            evidence.update(SignInAudience=previous_evidence['SignInAudience'],
                            AudienceReviewedEvidenceIds=previous_evidence['AudienceReviewedEvidenceIds'])
            for key in ('SignInAudienceReview', 'SignInAudienceReviewHistory'):
                if key in previous_evidence:
                    evidence[key] = previous_evidence[key]
    return record, evidence


def preserve_additions(nonverified, promoting):
    """Index all legacy pins before the first promoted row loses its evidence."""
    if 'PublicAdditions' in nonverified:
        return None
    pending = nonverified['Applications']
    if not any((pending[app].get('Evidence') or {}).get('PublicSourceRevision')
               for app in promoting if app in pending):
        return None
    stamp = catalog_diff.pinned_sources(nonverified)['microsoftApps']
    pins = stamp['additions']
    if pins.keys() & set(promoting):
        catalog_diff.validate_additions(stamp, claim_ledger({}, pending))
        nonverified['PublicAdditions'] = pins
        return pins
    return None


def apply_case(app_id, case, bindings, verified, excluded, ledger, when):
    active = {key: bindings[key] for key in case['activeEvidenceIds']}
    if any(entry['appId'] != app_id for entry in active.values()):
        raise ValueError(f'Review evidence AppId mismatch for {app_id}')
    state = case['reviewState']
    if state not in ('MicrosoftOwner', 'Unresolved'):
        return set(), state
    owners = {key: entry for key, entry in active.items()
              if entry['outcome'] == 'MicrosoftOwner'
              and entry['source'] in RECEIPT_SOURCES['MicrosoftOwner']}
    audiences = {key: entry['audience'] for key, entry in active.items()
                 if entry['outcome'] == 'Audience' and entry['source'] == 'DeclaredAudience'}
    if len(set(audiences.values())) > 1:
        return set(), 'Conflicting DeclaredAudience evidence'

    changed = set()
    if state == 'MicrosoftOwner' and owners and app_id not in verified:
        previous = excluded.pop(app_id, None)
        verified[app_id], ledger[app_id] = promote(app_id, previous, owners, when)
        changed.update((0, 2))
        if previous is not None:
            changed.add(1)
    if audiences and (app_id in verified or app_id in excluded):
        audience = next(iter(audiences.values()))
        if app_id in verified:
            evidence = ledger[app_id]
            index = 2
        else:
            evidence = excluded[app_id].get('Evidence') or {}
            index = 1
        audience_ids = sorted(audiences)
        prior = bound_audience_review(app_id, evidence)
        review = dict(AppId=app_id, Value=audience, EvidenceIds=audience_ids,
                      ObservedOn=max(active[key]['observedOn'] for key in audience_ids))
        if prior != review:
            if prior:
                evidence.setdefault('SignInAudienceReviewHistory', []).append(
                    {'Value': evidence['SignInAudience'], 'Review': prior})
            evidence.update(SignInAudience=audience, AudienceReviewedEvidenceIds=audience_ids,
                            SignInAudienceReview=review)
            if index == 1:
                excluded[app_id]['Evidence'] = evidence
            changed.add(index)
    if changed:
        return changed, None
    if app_id in verified or (audiences and app_id in excluded):
        return changed, 'Already matches eligible reviewed findings'
    if any(entry['outcome'] == 'Inconclusive' for entry in active.values()):
        return changed, 'Inconclusive ownership evidence'
    if audiences:
        return changed, 'DeclaredAudience requires an existing entry or eligible promotion'
    return changed, f'{state}: no accepted MicrosoftOwner or applicable DeclaredAudience evidence'


def finish_candidate(base, documents, changed, dispositions_before, when, message):
    verified, excluded, _ = [doc['Applications'] for doc in documents]
    summary = documents[1].get('Summary')
    if summary is not None and 0 in changed:
        after = Counter(row['Disposition'] for row in excluded.values())
        counts = {'verifiedIds': len(verified), 'totalIds': len(verified) + len(excluded)}
        counts.update({key: after[key] for key in dispositions_before.keys() | after.keys()})
        if any(summary.get(key) != value for key, value in counts.items()):
            summary.update(counts)
            changed.add(1)
    for index in changed:
        doc = documents[index]
        if 'UpdatedAt' in doc and parse_time(doc['UpdatedAt']) < when:
            doc['UpdatedAt'] = stamp(when)

    return candidate_commit(base, documents, changed, when, message)
