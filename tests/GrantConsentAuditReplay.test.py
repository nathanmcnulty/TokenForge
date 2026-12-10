import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'Replay-TokenForgeGrantConsentAudit.py'
CLIENT = '00000000-0000-4000-8000-000000000001'
RESOURCE = '00000000-0000-4000-8000-000000000002'
GRANT = 'Add delegated permission grant'
CONSENT = 'Consent to application'
REMOVE = 'Remove delegated permission grant'


def event(**overrides):
    return {
        'Activity': GRANT, 'ObservedAt': '2026-12-01T08:00:00Z', 'Result': 'success',
        'ClientAppId': CLIENT, 'ResourceAppId': RESOURCE,
        'GrantedScopes': ['Tasks.Read', 'tasks.read'], **overrides,
    }


def change(**overrides):
    row = event()
    del row['GrantedScopes']
    return {**row, 'Activity': REMOVE, 'GrantId': 'synthetic-grant-1',
            'ScopesBefore': None, 'ScopesAfter': None, **overrides}


def document(*events, version=1):
    return {'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': version, 'Events': events}


def grant(grant_id='synthetic-grant-1', **overrides):
    return {'GrantId': grant_id, 'ClientAppId': CLIENT, 'ResourceAppId': RESOURCE,
            'Scopes': ['Mail.Read'], **overrides}


def snapshot(*grants, **overrides):
    return {'Format': 'TokenForgeCurrentGrantSnapshot', 'SchemaVersion': 1,
            'ObservedAt': '2026-12-02T08:00:00Z', 'Coverage': 'partial',
            'Grants': grants, **overrides}


class GrantConsentAuditReplayTests(unittest.TestCase):
    def invoke(self, data, current=None, *, attest=True):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'private.json'
            raw = data if isinstance(data, bytes) else json.dumps(data).encode()
            source.write_bytes(raw)
            command = [sys.executable, '-B', str(SCRIPT), str(source)]
            if current is not None:
                current_path = Path(directory) / 'snapshot.json'
                snapshot_raw = current if isinstance(current, bytes) else json.dumps(current).encode()
                current_path.write_bytes(snapshot_raw)
                command += ['--snapshot', str(current_path)]
                if attest:
                    command.append('--same-tenant')
            result = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual(source.read_bytes(), raw)
            if current is not None:
                self.assertEqual(current_path.read_bytes(), snapshot_raw)
            return result

    def reconcile(self, rows, current):
        data = document(*rows, version=2)
        report = self.invoke(data, current)
        self.assertEqual(report.returncode, 0, report.stderr)
        output = json.loads(report.stdout)
        self.assertEqual(output['AuditReplay'], json.loads(self.invoke(data).stdout))
        self.assertEqual(output['CurrentSnapshot']['Coverage'], current['Coverage'])
        self.assertEqual(output['TenantContract'], 'OperatorAttestedSameTenant')
        return output

    def test_reconciliation_matches_only_exact_grant_identity(self):
        rows = [
            change(ScopesAfter=['Mail.Read', 'Tasks.Read']),
            change(GrantId='synthetic-grant-2', ScopesAfter=['Mail.Read']),
            change(GrantId='synthetic-grant-3', ScopesAfter=[]),
            change(GrantId=None, ScopesAfter=['Mail.Read']),
        ]
        grants = [
            grant(Scopes=['Tasks.Read', 'Mail.Read']),
            grant('synthetic-grant-2', Scopes=['mail.read']),
            grant('synthetic-grant-3', Scopes=[]),
            grant('synthetic-grant-4'),
            grant(None),
        ]
        output = self.reconcile(rows, snapshot(*grants))
        self.assertEqual(
            [(row['GrantId'], row['Status']) for row in output['Comparisons']],
            [('synthetic-grant-1', 'ScopesMatch'), ('synthetic-grant-2', 'ScopesDiffer'),
             ('synthetic-grant-3', 'ScopesMatch'), ('synthetic-grant-4', 'NoObservedHistory')],
        )
        self.assertEqual(output, self.reconcile(list(reversed(rows)), snapshot(*reversed(grants))))

    def test_uncertain_reconciliation(self):
        known = change(ScopesAfter=['Mail.Read'])
        for rows, current, expected in (
            ([known], snapshot(grant(ResourceAppId=CLIENT)), 'ConflictingIdentity'),
            ([known, change(ResourceAppId=CLIENT)], snapshot(grant()), 'ConflictingIdentity'),
            ([known], snapshot(grant(), grant(ResourceAppId=CLIENT)), 'ConflictingIdentity'),
            ([known, change(ResourceAppId=None)], snapshot(grant()), 'UnresolvedIdentity'),
            ([known], snapshot(grant(ClientAppId=None)), 'UnresolvedIdentity'),
            ([known, change(ScopesAfter=[])], snapshot(grant()), 'ConflictingScopeEvidence'),
            ([known], snapshot(grant(), grant(Scopes=[])), 'ConflictingScopeEvidence'),
            ([known, change(ObservedAt='2026-12-01T08:00:01Z')], snapshot(grant()), 'UnknownScopes'),
            ([known], snapshot(grant(Scopes=None)), 'UnknownScopes'),
            ([known], snapshot(grant(), ObservedAt='2026-12-01T07:59:59Z'), 'SnapshotNotLaterThanAudit'),
            ([known], snapshot(grant(), ObservedAt='2026-12-01T08:00:00.0+00:00'), 'SnapshotNotLaterThanAudit'),
            ([known, known], snapshot(grant(), grant()), 'ScopesMatch'),
            ([change(Result='failure'), change(Result='unknown')], snapshot(grant()), 'NoObservedHistory'),
            ([], snapshot(grant()), 'NoObservedHistory'),
        ):
            with self.subTest(rows=rows, current=current):
                output = self.reconcile(rows, current)
                self.assertEqual([row['Status'] for row in output['Comparisons']], [expected])

    def test_nonlisting_stays_distinct_from_empty_scopes(self):
        rows = [change(ScopesAfter=[])]
        for coverage in ('complete', 'partial', 'unknown'):
            with self.subTest(coverage=coverage):
                output = self.reconcile(rows, snapshot(Coverage=coverage))
                self.assertEqual(output['Comparisons'][0]['Status'], 'NotListedInSnapshot')
                self.assertEqual(output['CurrentSnapshot']['Grants'], [])
                self.assertEqual(output['AuditReplay']['Observations'][0]['ScopesAfter'], [])

    def test_rejects_invalid_snapshot_or_missing_tenant_attestation(self):
        for data, current, attest in (
            (document(version=1), snapshot(), True),
            (document(version=2), snapshot(), False),
            (document(version=2), snapshot(Coverage='all'), True),
            (document(version=2), snapshot(ObservedAt=None), True),
            (document(version=2), snapshot(grant(Scopes='')), True),
            (document(version=2), snapshot(grant(PrincipalId='private@example.test')), True),
            (document(version=2), b'{"Grants":[],"Grants":[]}', True),
            (document(version=2), b' ' * (1024 * 1024 + 1), True),
        ):
            with self.subTest(current_type=type(current), attest=attest):
                report = self.invoke(data, current, attest=attest)
                self.assertEqual(report.returncode, 1)
                self.assertEqual(report.stdout, b'')
                self.assertNotIn(b'private@example.test', report.stderr)

    def test_reviewed_events_and_stable_replay(self):
        rows = [
            event(),
            event(ObservedAt='2026-12-01T08:00:00.0+00:00',
                  GrantedScopes=['tasks.read', 'Tasks.Read']),
            event(Activity=CONSENT, ObservedAt='2026-12-01T08:00:00.0000001Z'),
            event(Activity=CONSENT, ResourceAppId=None),
            event(Result='failure'),
            event(Result='unknown'),
        ]
        report = self.invoke(document(*rows))
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertEqual(report.stdout, self.invoke(document(*reversed(rows))).stdout)
        output = json.loads(report.stdout)
        self.assertEqual(output['Evidence'], 'OperatorReviewedTenantGrantAudit')
        self.assertEqual(output['SourceWindowCoverage'], 'Unknown')
        self.assertEqual(output['CountsByActivity'], {
            GRANT: {'Resolved': 1, 'Duplicate': 1, 'NotSuccessful': 1, 'UnknownResult': 1},
            CONSENT: {'Resolved': 1, 'Unresolved': 1},
        })
        first, second = output['Observations']
        self.assertEqual(first, {
            'Activity': GRANT, 'ObservedAt': '2026-12-01T08:00:00.0000000Z',
            'ClientAppId': CLIENT, 'ResourceAppId': RESOURCE,
            'GrantedScopes': ['Tasks.Read', 'tasks.read'],
        })
        self.assertEqual(second['ObservedAt'], '2026-12-01T08:00:00.0000001Z')
        self.assertEqual(second['Activity'], CONSENT)

    def test_v2_case_sensitive_changes_and_distinct_grants(self):
        rows = [
            change(ScopesBefore=['Tasks.Read', 'Mail.Read'], ScopesAfter=['tasks.read', 'Mail.Read']),
            change(GrantId='synthetic-grant-2', ScopesBefore=['Other.Read'], ScopesAfter=[]),
            change(Activity=GRANT, ScopesBefore=[], ScopesAfter=['Files.Read']),
            change(Activity=CONSENT, ScopesBefore=['Mail.Read'], ScopesAfter=['Mail.Read']),
            change(ScopesBefore=['Mail.Read', 'Tasks.Read'], ScopesAfter=['Mail.Read', 'tasks.read']),
        ]
        report = self.invoke(document(*rows, version=2))
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertEqual(report.stdout, self.invoke(document(*reversed(rows), version=2)).stdout)
        output = json.loads(report.stdout)
        self.assertEqual(output['SchemaVersion'], 2)
        self.assertEqual(output['CountsByActivity'], {
            GRANT: {'Resolved': 1}, CONSENT: {'Resolved': 1}, REMOVE: {'Resolved': 3},
        })
        added, consent, first, repeated, second = output['Observations']
        self.assertEqual(added['AddedScopes'], ['Files.Read'])
        self.assertEqual(added['RemovedScopes'], [])
        self.assertEqual(consent['AddedScopes'], [])
        self.assertEqual(consent['RemovedScopes'], [])
        self.assertEqual(first, {
            'Activity': REMOVE, 'ObservedAt': '2026-12-01T08:00:00.0000000Z',
            'ClientAppId': CLIENT, 'ResourceAppId': RESOURCE, 'GrantId': 'synthetic-grant-1',
            'ScopesBefore': ['Mail.Read', 'Tasks.Read'], 'ScopesAfter': ['Mail.Read', 'tasks.read'],
            'AddedScopes': ['tasks.read'], 'RemovedScopes': ['Tasks.Read'],
        })
        self.assertEqual(repeated, first)
        self.assertEqual(second['GrantId'], 'synthetic-grant-2')
        self.assertEqual(second['ScopesAfter'], [])
        self.assertEqual(second['RemovedScopes'], ['Other.Read'])

    def test_v2_unknown_scopes_missing_endpoints_and_unsuccessful_events(self):
        rows = [
            change(GrantId=None, ScopesAfter=[]),
            change(Activity=CONSENT, ScopesAfter=['Files.Read']),
            change(ObservedAt='2026-12-02T08:00:00Z', ScopesBefore=['Mail.Read']),
            change(ClientAppId=None, ScopesBefore=['Tasks.Read'], ScopesAfter=[]),
            change(Result='failure'), change(Result='timeout'), change(Result='unknown'),
        ]
        report = self.invoke(document(*rows, version=2))
        self.assertEqual(report.returncode, 0, report.stderr)
        output = json.loads(report.stdout)
        self.assertEqual(output['CountsByActivity'][REMOVE], {
            'Resolved': 2, 'Unresolved': 1, 'NotSuccessful': 2, 'UnknownResult': 1,
        })
        consent, removal, later = output['Observations']
        self.assertEqual(consent['ScopesAfter'], ['Files.Read'])
        self.assertEqual(removal['ScopesAfter'], [])
        self.assertIsNone(removal['GrantId'])
        self.assertIsNone(removal['ScopesBefore'])
        self.assertEqual(later['ScopesBefore'], ['Mail.Read'])
        self.assertIsNone(later['ScopesAfter'])
        for observation in output['Observations']:
            self.assertIsNone(observation['AddedScopes'])
            self.assertIsNone(observation['RemovedScopes'])

    def test_schema_specific_fields_and_activities(self):
        for version, row in (
            (1, event(Activity=REMOVE)),
            (1, event(GrantedScopes=[])),
            (1, change()),
            (2, event()),
            (2, change(ScopesBefore=['Mail.Read', 'Mail.Read'])),
            (2, change(ScopesAfter='')),
            (2, change(GrantId='private@example.test')),
            (2, change(ActorId='private@example.test')),
            (2, change(ObservedAt=None)),
        ):
            with self.subTest(version=version, row=row):
                report = self.invoke(document(row, version=version))
                self.assertEqual(report.returncode, 1)
                self.assertEqual(report.stdout, b'')
                self.assertNotIn(b'private@example.test', report.stderr)

    def test_empty_and_unresolved(self):
        for rows in ([], [event(ClientAppId=None, GrantedScopes=None)]):
            with self.subTest(rows=rows):
                output = self.invoke(document(*rows))
                self.assertEqual(output.returncode, 0, output.stderr)
                self.assertEqual(json.loads(output.stdout)['Observations'], [])

    def test_rejects_malformed_or_non_minimized_input_without_partial_output(self):
        for invalid in (
            event(InitiatedBy='private@example.test'),
            event(ClientAppId='00000000-0000-0000-0000-000000000000'),
            event(ResourceAppId=[]),
            event(GrantedScopes=['Tasks.Read', 'Tasks.Read']),
            event(GrantedScopes=['Tasks.Read Mail.Read']),
            event(ObservedAt='2026-02-30T00:00:00Z'),
            event(ObservedAt='2026-12-01T08:00:00-01:00'),
            event(Activity='Add app role assignment to service principal'),
        ):
            with self.subTest(invalid=invalid):
                output = self.invoke(document(event(), invalid))
                self.assertEqual(output.returncode, 1)
                self.assertEqual(output.stdout, b'')
                self.assertNotIn(b'private@example.test', output.stderr)

    def test_rejects_bad_envelopes(self):
        for invalid in (b'{"Events":[],"Events":[]}', b'\xff', b' ' * (1024 * 1024 + 1),
                        document(*([event()] * 5001)), document() | {'SchemaVersion': True}):
            output = self.invoke(invalid)
            self.assertEqual(output.returncode, 1)
            self.assertEqual(output.stdout, b'')


if __name__ == '__main__':
    unittest.main()
