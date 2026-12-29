"""Track pinned metadata cases, decisions and eligible audience claims."""

from tokenforge_lib import metadata_claims
from tokenforge_offline_catalog import canonical
from tokenforge_lib.review_files import ReviewInputError, SHA256, digest, plain_date, validate_header

CASE_STATES = {'open', 'acknowledged', 'needsFollowup', 'cleared', 'outsideCurrentCohort'}
CASE_REASONS = ('conflict', 'staleObservation', 'unknown', 'observationDateUnknown')


def case_manifest(comparison, current, historical):
    metadata = {row['AppId']: row['after'] for row in current['clients']}
    old = {row['caseId']: row for row in historical}
    rows = []
    for item in comparison['reviewQueue']['items']:
        app, field = item['appId'], item['field']
        identity = f'{app}/{field}'
        claims = metadata[app][field]
        binding = digest(canonical({'caseId': identity, 'reason': item['reason'], 'metadata': claims}))
        previous = old.pop(identity, None)
        same = (previous is not None and previous['evidenceSha256'] == binding
                and previous['state'] not in ('cleared', 'outsideCurrentCohort'))
        rows.append({'caseId': identity, 'evidenceSha256': binding, **item, 'metadata': claims,
                     'state': previous['state'] if same else 'open',
                     'history': previous['history'] if previous else []})
    for previous in old.values():
        state = 'cleared' if previous['appId'] in metadata else 'outsideCurrentCohort'
        rows.append({**previous, 'state': state})
    return rows


def state_counts(rows):
    return {state: sum(row['state'] == state for row in rows) for state in sorted(CASE_STATES)}


def eligible_audience_claims(case, as_of, after=None):
    if (case['field'] != 'SignInAudience' or case['reason'] != 'conflict'
            or case['state'] in ('cleared', 'outsideCurrentCohort')):
        return {}
    observed = [claim for claim in case['metadata']['claims']
                if claim['source'].get('evidenceDateKind') == 'observation']
    if not observed:
        return {}
    latest = max(plain_date(claim['source']['evidenceDate']) for claim in observed)
    if latest > as_of or (after is not None and latest <= after):
        return {}
    latest_claims = [claim for claim in observed if claim['source']['evidenceDate'] == latest.isoformat()]
    if len({claim['value'] for claim in latest_claims}) != 1:
        return {}
    return {digest(canonical(claim)): claim for claim in latest_claims
            if claim['value'] in metadata_claims.AUDIENCES
            and claim['source']['kind'] == 'approvedDirectoryReadback'
            and claim['source'].get('locator') == 'signInAudience'
            and claim['source'].get('recordKind') in ('applicationRegistration', 'applicationBackedServicePrincipal')
            and isinstance(claim['source'].get('sha256'), str) and SHA256.fullmatch(claim['source']['sha256'])}


def apply_review_decisions(cases, decisions, bundle_pin, as_of):
    validate_header(decisions, 'TokenForgeCatalogReviewDecisions', {'bundleSha256', 'decidedOn', 'decisions'})
    decided_on = plain_date(decisions['decidedOn'])
    if (decisions['bundleSha256'] != bundle_pin or not isinstance(decisions['decisions'], list)
            or decided_on < as_of):
        raise ReviewInputError('Decisions must target the exact input bundle')
    by_id = {row['caseId']: dict(row) for row in cases}
    seen = set()
    for decision in decisions['decisions']:
        if not isinstance(decision, dict) or decision.keys() != {'caseId', 'evidenceSha256', 'state', 'reason'}:
            raise ReviewInputError('Invalid review decision')
        identity = decision['caseId']
        case = by_id.get(identity)
        if (identity in seen or case is None or case['state'] in ('cleared', 'outsideCurrentCohort')
                or decision['evidenceSha256'] != case['evidenceSha256']
                or decision['state'] not in ('acknowledged', 'needsFollowup', 'open')
                or not isinstance(decision['reason'], str) or not 0 < len(decision['reason'].strip()) <= 512):
            raise ReviewInputError('Review decision is stale, duplicated or malformed')
        if case['history'] and decided_on < plain_date(case['history'][-1]['decidedOn']):
            raise ReviewInputError('A decision cannot predate the last review of the case')
        seen.add(identity)
        case['state'] = decision['state']
        case['history'] = [*case['history'], {**decision, 'decidedOn': decisions['decidedOn'],
                           'bundleSha256': bundle_pin}]
    return list(by_id.values())
