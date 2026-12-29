"""Compute case progress, metadata history and metrics from verified rounds."""

from datetime import date

from tokenforge_lib import audit_comparison, metadata_claims
from tokenforge_catalog_metadata import app_metadata, discovery_attributes
from tokenforge_offline_catalog import OfflineCatalog


class CaseProgress:
    """Track the current evidence streak from reproduced cases only."""

    limit = 25

    def __init__(self):
        self.cases = {}
        self.streaks = {}

    def prepared(self, cases, as_of):
        counts = dict.fromkeys(('new', 'unchanged', 'changed', 'reentered', 'reopened',
                                'resolved', 'leftCohort', 'returnedClear'), 0)
        streaks = {}
        for row in cases:
            identity = row['caseId']
            state, binding = row['state'], row['evidenceSha256']
            prior_state, prior_binding = self.cases.get(identity, (None, None))
            if state == 'outsideCurrentCohort':
                counts['leftCohort'] += prior_state != state
            elif state == 'cleared':
                counts['resolved'] += identity in self.streaks
                counts['returnedClear'] += prior_state == 'outsideCurrentCohort'
            else:
                first, observations = as_of, 1
                if prior_state is None:
                    counts['new'] += 1
                elif identity not in self.streaks:
                    counts['reentered'] += 1
                    counts['reopened'] += 1
                elif prior_binding != binding:
                    counts['changed'] += 1
                    counts['reopened'] += prior_state != 'open'
                else:
                    counts['unchanged'] += 1
                    first, observations = self.streaks[identity]
                    observations += 1
                streaks[identity] = first, observations
            self.cases[identity] = state, binding
        self.streaks = streaks
        return {'kind': 'prepared', 'evidenceTransitions': counts}

    def reviewed(self, decisions):
        movements = {}
        reaffirmed = 0
        for row in decisions['decisions']:
            identity = row['caseId']
            prior_state, binding = self.cases[identity]
            state = row['state']
            if prior_state == state:
                reaffirmed += 1
            else:
                destinations = movements.setdefault(prior_state, {})
                destinations[state] = destinations.get(state, 0) + 1
            self.cases[identity] = state, binding
        return {'kind': 'decision', 'decidedOn': decisions['decidedOn'],
                'reviewerStateTransitions': movements, 'reaffirmed': reaffirmed}

    def unresolved(self, as_of):
        ranked = sorted(self.streaks, key=lambda identity: (
            self.streaks[identity][0], -self.streaks[identity][1], identity))
        rows = []
        for identity in ranked[:self.limit]:
            first, observations = self.streaks[identity]
            state, binding = self.cases[identity]
            rows.append({'caseId': identity, 'evidenceSha256': binding, 'state': state,
                         'observedSince': first.isoformat(), 'observedDays': (as_of - first).days,
                         'preparedRounds': observations})
        return {'total': len(ranked), 'limit': self.limit, 'cases': rows}


def metadata_evidence(repo, audit, app, git_env):
    if app not in audit['catalog']['verifiedIds']:
        return None, {}
    for client in audit['clients']:
        if client['AppId'] == app:
            return 'reviewAudit', client['after']
    catalog = OfflineCatalog(repo, audit['catalog']['commit'], git_env=git_env)
    clients = catalog.partition(True)['Applications']
    (row, fields), = app_metadata(catalog, discovery_attributes(clients, (app,)), {})
    return row['metadataBasis'], fields


class MetadataHistory:
    def __init__(self, app, field):
        self.app = app
        self.fields = (field,) if field else metadata_claims.FIELDS
        self.evidence_pin = None
        self.basis = None
        self.evidence = {}
        self.statuses = {}

    def prepared(self, repo, audit, pin, git_env):
        basis, evidence = metadata_evidence(repo, audit, self.app, git_env)
        fields = {field: evidence[field] for field in self.fields} if basis else {}
        transitions = None
        if self.evidence_pin is not None:
            changes = {}
            for field in self.evidence.keys() & fields.keys():
                delta = audit_comparison.compare_field(self.evidence[field], fields[field])
                if delta is not None:
                    kind = delta['valueChange']
                    changes[field] = 'claimSetOnly' if kind == 'unchanged' else kind
            transitions = {
                'previousPreparedBundleSha256': self.evidence_pin,
                'cohort': ('entered' if basis else 'left') if bool(basis) != bool(self.basis) else 'unchanged',
                'basisChanged': bool(self.basis and basis and self.basis != basis),
                'fields': changes,
            }
        self.evidence_pin, self.basis, self.evidence = pin, basis, fields
        self.statuses = {field: {
            'status': metadata['status'],
            'latestObservationDate': audit_comparison.latest_date(metadata['claims'], 'observation'),
            'latestPublicationDate': audit_comparison.latest_date(metadata['claims'], 'publication'),
        } for field, metadata in fields.items()}
        return transitions

    def snapshot(self, cases):
        return {
            'cohort': 'verified' if self.basis else 'absent',
            'metadataBasis': self.basis,
            'metadataFields': self.statuses,
            'evidenceBundleSha256': self.evidence_pin,
            'reviewerStates': {row['field']: row['state'] for row in cases
                               if row['appId'] == self.app and row['field'] in self.fields},
        }


def dated_age_bucket(day, as_of, stale_days):
    age = (as_of - date.fromisoformat(day)).days
    if age < 0:
        return 'future'
    return 'stale' if age >= stale_days else 'withinThreshold'


def prepared_review_metrics(audit, comparison, as_of):
    stale_days = comparison['reviewQueue']['staleAfterDays']
    coverage, cohort = audit['coverage'], comparison['cohort']
    fields = {}
    for field in metadata_claims.FIELDS:
        observation = dict.fromkeys(('withinThreshold', 'stale', 'future', 'publicationOnly',
                                     'unclassifiedDate', 'undatedEvidence', 'noEvidence'), 0)
        publication = dict.fromkeys(('withinThreshold', 'stale', 'future', 'noPublicationDate'), 0)
        for client in audit['clients']:
            claims = client['after'][field]['claims']
            observed = audit_comparison.latest_date(claims, 'observation')
            published = audit_comparison.latest_date(claims, 'publication')
            if observed:
                bucket = dated_age_bucket(observed, as_of, stale_days)
            elif published:
                bucket = 'publicationOnly'
            elif audit_comparison.latest_date(claims):
                bucket = 'unclassifiedDate'
            else:
                bucket = 'undatedEvidence' if claims else 'noEvidence'
            observation[bucket] += 1
            publication[dated_age_bucket(published, as_of, stale_days) if published else 'noPublicationDate'] += 1

        compared = comparison['configurationCoverage'][field]
        changes = comparison['configurationChanges'][field]
        fields[field] = {
            'statusCounts': coverage['fields'][field]['after'],
            'sharedClientTransitions': {
                'newlyDocumented': compared['newlyDocumented'],
                'lostEvidence': compared['becameUnknown'],
                'valuesChanged': compared['valuesChanged'],
                'enteredConflict': sum(row['baselineStatus'] != 'conflicting'
                                       and row['currentStatus'] == 'conflicting' for row in changes),
                'resolvedConflict': sum(row['baselineStatus'] == 'conflicting'
                                        and row['currentStatus'] == 'observed' for row in changes),
                'conflictEvidenceLost': sum(row['baselineStatus'] == 'conflicting'
                                            and row['currentStatus'] == 'unknown' for row in changes),
            },
            'latestObservationAge': observation,
            'latestPublicationAge': publication,
        }
    return {
        'kind': 'prepared', 'staleAfterDays': stale_days, 'auditedApps': coverage['clients'],
        'baselineAuditSha256': comparison['baseline']['auditSha256'],
        'comparisonCohort': {'shared': cohort['sharedClients'], 'entered': len(cohort['enteredClients']),
                             'left': len(cohort['exitedClients'])},
        'fields': fields,
    }


def decision_review_metrics(cases, decisions):
    states = {row['caseId']: row['state'] for row in cases}
    movements = {}
    reaffirmed = 0
    for row in decisions['decisions']:
        old, new = states[row['caseId']], row['state']
        if old == new:
            reaffirmed += 1
        else:
            destinations = movements.setdefault(old, {})
            destinations[new] = destinations.get(new, 0) + 1
    return {'kind': 'decision', 'decidedOn': decisions['decidedOn'],
            'reviewerActions': len(decisions['decisions']), 'reviewerStateTransitions': movements,
            'reaffirmed': reaffirmed}


def exact_case_round(case, prior, decisions, targeted, pins):
    state = case['state'] if case is not None else None
    binding = case['evidenceSha256'] if case is not None else None
    prior_state = prior['state'] if prior is not None else None
    prior_binding = prior['evidenceSha256'] if prior is not None else None
    result = dict(pins, present=case is not None, state=state, evidenceSha256=binding)
    if decisions is not None:
        return dict(result, kind='decision', decidedOn=decisions['decidedOn'],
                    targeted=targeted, reaffirmed=targeted and state == prior_state)
    changed = prior_binding is not None and binding is not None and binding != prior_binding
    return dict(result, kind='prepared', evidenceChanged=changed,
                reopened=state == 'open' and (
                    prior_state in ('cleared', 'outsideCurrentCohort')
                    or (changed and prior_state != 'open')))
