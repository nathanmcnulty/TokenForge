"""Test reviewed catalog audit comparisons through the offline CLI."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/Compare-TokenForgeObservedClientAudits.py'
DISCLAIMER = 'Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.'
APP = '00000000-0000-4000-8000-000000000001'
OTHER = '00000000-0000-4000-8000-000000000002'
RESOURCE = '00000000-0000-4000-8000-000000000003'
FIELDS = ('Name', 'Ownership', 'SignInAudience', 'PublicClient', 'RedirectUris', 'IdentifierUris')


def observation(app):
    return {'ClientId': app, 'ResourceId': RESOURCE, 'ObservedAt': '2026-10-05T08:00:00Z',
            'Scopes': ['Sample.Read', 'Sample.Write'], 'Evidence': 'AnonymousTenantTokenObservation',
            'SignatureValidated': False, 'SourcePath': 'scopes/chunk-0000.json'}


def report(app, commit='a' * 40):
    return {
        'format': 'TokenForgeObservedClientAudit', 'schemaVersion': 1, 'disclaimer': DISCLAIMER,
        'catalog': {'commit': commit, 'verifiedIds': [app, RESOURCE], 'verifiedIdCount': 2},
        'clients': [{'AppId': app, 'after': {field: {'status': 'unknown', 'claims': []} for field in FIELDS}}],
        'pairs': [{'AppId': app, 'ResourceId': RESOURCE, 'publishedPermissionClaims': [],
                   'tenantConsentEvidence': {'status': 'unknown', 'observations': []},
                   'tokenScopeObservations': [observation(app)]}],
        'coverage': {'clients': 1, 'pairs': 1, 'observations': 1},
    }


def config(audit, field, *claims):
    values = {json.dumps(claim['value'], sort_keys=True) for claim in claims}
    status = 'unknown' if not values else 'observed' if len(values) == 1 else 'conflicting'
    audit['clients'][0]['after'][field] = {'status': status, 'claims': list(claims)}


def claim(value, day, url):
    return {'value': value, 'source': {'evidenceDate': day, 'url': url}}


class AuditComparisonTests(unittest.TestCase):
    def run_compare(self, baseline, current, *options, bad_hash=False, succeeds=True):
        with tempfile.TemporaryDirectory() as directory:
            args = []
            for side, audit in [('baseline', baseline), ('current', current)]:
                path = Path(directory) / (side + '.json')
                raw = json.dumps(audit).encode()
                path.write_bytes(raw)
                digest = '0' * 64 if bad_hash else hashlib.sha256(raw).hexdigest()
                args.extend((f'--{side}', path, f'--{side}-sha256', digest))
            result = subprocess.run([sys.executable, '-B', SCRIPT, *args, *options],
                                    capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0 if succeeds else 1, result.stderr.decode())
        if succeeds:
            return json.loads(result.stdout)
        self.assertEqual(result.stdout, b'')

    def test_corroboration_freshness_and_scope_categories(self):
        before = report(APP)
        audience = claim('AzureADMultipleOrgs', '2020-02-24', 'https://old.example/app')
        config(before, 'SignInAudience', audience)
        config(before, 'PublicClient', claim(False, '2024-01-01', 'https://old.example/app'))
        after = deepcopy(before)
        config(after, 'SignInAudience', audience,
               claim('AzureADMultipleOrgs', '2026-12-02', 'https://new.example/readback'))
        config(after, 'IdentifierUris', claim([], '2026-12-02', 'https://new.example/readback'))
        config(after, 'PublicClient')
        row = after['pairs'][0]
        row['tokenScopeObservations'][0].update(ObservedAt='2026-10-05T08:00:00.0000000+00:00',
                                               Scopes=['Sample.Write', 'Sample.Read'],
                                               SourcePath='observations/scopes-123456789abc.json')
        row['publishedPermissionClaims'] = [{'scopes': ['Declared.Read'], 'source': {'kind': 'test'}}]
        row['tenantConsentEvidence'] = {'status': 'observed', 'observations': [{'ScopesAfter': ['Granted.Read']}]}
        output = self.run_compare(before, after)
        fields = output['configurationCoverage']
        self.assertEqual(fields['SignInAudience']['newerDatedEvidence'], 1)
        self.assertEqual(fields['SignInAudience']['existingValuesWithNewSources'], 1)
        date_change, = output['configurationChanges']['SignInAudience']
        self.assertEqual(date_change['baselineLatestEvidenceDate'], '2020-02-24')
        self.assertEqual(date_change['currentLatestEvidenceDate'], '2026-12-02')
        self.assertEqual(date_change['valuesWithNewSources'], ['AzureADMultipleOrgs'])
        self.assertEqual(fields['IdentifierUris']['newlyDocumented'], 1)
        self.assertEqual(fields['IdentifierUris']['currentUnknownAppIds'], [])
        self.assertEqual(fields['PublicClient']['becameUnknown'], 1)
        self.assertEqual(fields['PublicClient']['currentUnknownAppIds'], [APP])
        changes = output['pairEvidenceChanges']
        self.assertEqual(changes['tokenScopeObservations'], [])
        self.assertEqual(changes['publishedPermissionClaims'][0]['addedRows'], 1)
        self.assertEqual(changes['tenantConsentEvidence'][0]['addedRows'], 1)

    def test_same_source_refresh_and_conflicting_audience(self):
        before = report(APP)
        original = claim('AzureADMultipleOrgs', '2020-02-24', 'https://old.example/app')
        config(before, 'SignInAudience', original)
        after = deepcopy(before)
        config(after, 'SignInAudience', original,
               claim('AzureADMultipleOrgs', '2026-12-02', 'https://old.example/app'),
               claim('AzureADandPersonalMicrosoftAccount', '2026-12-02', 'https://new.example/app'))
        after['pairs'][0]['tokenScopeObservations'][0]['SignatureValidated'] = True
        result = self.run_compare(before, after)
        field = result['configurationCoverage']['SignInAudience']
        self.assertEqual(field['valuesChanged'], 1)
        self.assertEqual(field['existingValuesWithNewSources'], 0)
        self.assertEqual(field['currentConflictingAppIds'], [APP])
        signature_change, = result['pairEvidenceChanges']['tokenScopeObservations']
        self.assertEqual((signature_change['addedRows'], signature_change['removedRows']), (1, 1))

    def test_different_catalog_commit_and_cohort(self):
        before = report(APP)
        after = report(OTHER, 'b' * 40)
        config(after, 'SignInAudience', claim('AzureADMyOrg', '2026-12-01', 'https://new.example/app'))
        result = self.run_compare(before, after)
        self.assertEqual(result['baseline']['catalogCommit'], 'a' * 40)
        self.assertEqual(result['current']['catalogCommit'], 'b' * 40)
        self.assertEqual(result['cohort']['enteredClients'], [OTHER])
        self.assertEqual(result['cohort']['exitedClients'], [APP])
        self.assertEqual(result['configurationCoverage']['SignInAudience']['newlyDocumented'], 0)
        self.assertEqual(result['pairEvidenceCoverage']['tokenScopeObservations']['enteredPairsWithEvidence'], 1)
        self.assertEqual(result['pairEvidenceCoverage']['tokenScopeObservations']['exitedPairsWithEvidence'], 1)

    def test_tamper_and_inconsistent_cohort_fail_before_output(self):
        before = report(APP)
        self.run_compare(before, before, bad_hash=True, succeeds=False)
        after = deepcopy(before)
        after['pairs'][0]['tokenScopeObservations'][0]['ClientId'] = OTHER
        self.run_compare(before, after, succeeds=False)

    def test_republication_keeps_historical_observation_stale(self):
        before = report(APP)
        observed = claim('AzureADMultipleOrgs', '2020-01-01', 'https://old.example/app')
        observed['source']['evidenceDateKind'] = 'observation'
        config(before, 'SignInAudience', observed)
        after = deepcopy(before)
        publication = claim('AzureADMultipleOrgs', '2026-12-02', 'https://new.example/app')
        publication['source']['evidenceDateKind'] = 'publication'
        config(after, 'SignInAudience', observed, publication)
        result = self.run_compare(before, after, '--as-of', '2026-12-12')
        delta, = result['configurationChanges']['SignInAudience']
        self.assertEqual(delta['currentLatestPublicationDate'], '2026-12-02')
        self.assertEqual(delta['currentLatestObservationDate'], '2020-01-01')
        self.assertFalse(delta['observationDateAdvanced'])
        first = result['reviewQueue']['items'][0]
        self.assertEqual((first['field'], first['reason']), ('SignInAudience', 'staleObservation'))
        after = deepcopy(before)
        after['clients'][0]['after']['Name']['status'] = 'observed'
        self.run_compare(before, after, succeeds=False)


if __name__ == '__main__':
    unittest.main()
