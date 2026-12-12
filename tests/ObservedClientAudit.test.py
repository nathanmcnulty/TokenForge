"""Verify reproducible, attributed cohort evidence with synthetic local inputs."""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


FIXTURE = runpy.run_path(str(Path(__file__).with_name('VerifiedCoverage.test.py')))
CLIENT, RESOURCE, EXCLUDED, WHEN = (FIXTURE[key] for key in ('CLIENT', 'RESOURCE', 'EXCLUDED', 'WHEN'))
SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/Measure-TokenForgeObservedClientAudit.py'


class ObservedClientAuditTests(unittest.TestCase):
    git = FIXTURE['VerifiedCoverageTests'].git
    write = FIXTURE['VerifiedCoverageTests'].write
    write_evidence = FIXTURE['VerifiedCoverageTests'].write_evidence
    commit = FIXTURE['VerifiedCoverageTests'].commit

    def setUp(self):
        FIXTURE['VerifiedCoverageTests'].setUp(self)
        path = self.repo / 'applications.json'
        snapshot = json.loads(path.read_bytes())
        snapshot['Applications'][CLIENT]['Records'] = {'Discovery///': {'Attributes': {
            'Ownership': 'Unverified',
            'SourceClaims': [{
                'Name': 'Catalog label', 'Location': 'https://example.org/catalog',
                'Evidence': 'PublishedFixture', 'PublicClient': False,
                'RedirectUris': ['https://example.org/callback'],
                'Grants': [{'ResourceId': RESOURCE, 'Scopes': ['Declared.Read']}],
            }],
        }}}
        self.write('applications.json', snapshot)
        self.commit()

    def capture(self, text=None):
        path = self.repo / 'capture.html'
        path.write_text(text or f'''
            <table><tr><th>Application ID</th><th>Application name</th></tr>
            <tr><td>{CLIENT}</td><td>Official &amp; name</td></tr>
            <tr><td>{EXCLUDED}</td><td>Outside the cohort</td></tr></table>
        ''', encoding='utf-8')
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def run_audit(self, *options, success=True):
        result = subprocess.run(
            [sys.executable, '-B', SCRIPT, '--catalog-repo', self.repo,
             '--catalog-commit', self.pin, *options], capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr.decode())
        if not success:
            self.assertEqual(result.stdout, b'')
        return result.stdout

    def test_enrichment_preserves_sources_conflicts_and_observed_rows(self):
        capture, digest = self.capture()
        args = ('--microsoft-first-party-table', capture, '--microsoft-table-sha256', digest)
        raw = self.run_audit(*args)
        self.assertEqual(raw, self.run_audit(*args))
        audit = json.loads(raw)
        client, = audit['clients']
        self.assertEqual(client['AppId'], CLIENT)
        self.assertEqual(client['after']['Name']['status'], 'conflicting')
        self.assertEqual({claim['value'] for claim in client['after']['Name']['claims']},
                         {'Catalog label', 'Official & name'})
        self.assertEqual(client['after']['SignInAudience']['status'], 'unknown')
        self.assertIs(client['after']['PublicClient']['claims'][0]['value'], False)
        self.assertEqual(audit['coverage']['fields']['Ownership']['clientsNewlyKnown'], 1)
        pair, = audit['pairs']
        self.assertEqual(pair['publishedPermissionClaims'][0]['scopes'], ['Declared.Read'])
        self.assertEqual(pair['tenantConsentEvidence'], {'status': 'unknown', 'observations': []})
        self.assertEqual([item['SignatureValidated'] for item in pair['tokenScopeObservations']], [False, True])
        self.assertEqual(pair['tokenScopeObservations'][0]['ObservedAt'], WHEN)
        self.assertEqual(pair['tokenScopeObservations'][0]['SourcePath'], FIXTURE['FIRST'])

    def test_private_consent_retains_unknown_and_omits_grant_id(self):
        self.write('consent.json', {
            'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': 2,
            'Events': [{'Activity': 'Remove delegated permission grant', 'ObservedAt': WHEN,
                        'Result': 'success', 'ClientAppId': CLIENT, 'ResourceAppId': RESOURCE,
                        'GrantId': 'synthetic-private-grant', 'ScopesBefore': None, 'ScopesAfter': []}],
        })
        raw = self.run_audit('--approved-grant-audit', self.repo / 'consent.json')
        self.assertNotIn(b'synthetic-private-grant', raw)
        result = json.loads(raw)
        pair, = result['pairs']
        self.assertEqual(pair['tenantConsentEvidence']['status'], 'observed')
        observation, = pair['tenantConsentEvidence']['observations']
        self.assertIsNone(observation['ScopesBefore'])
        self.assertEqual(observation['ScopesAfter'], [])
        self.assertIsNone(observation['RemovedScopes'])
        self.assertEqual(result['coverage']['pairsWithTenantConsentEvidence']['gained'], 1)
        self.assertEqual(result['coverage']['pairsWithTokenScopeEvidence']['gained'], 0)

    def test_refuses_wrong_hash_and_invalid_table(self):
        capture, _ = self.capture()
        self.run_audit('--microsoft-first-party-table', capture, '--microsoft-table-sha256', '0' * 64,
                       success=False)
        capture, digest = self.capture('<table><tr><td>Unexpected table</td></tr></table>')
        self.run_audit('--microsoft-first-party-table', capture, '--microsoft-table-sha256', digest,
                       success=False)


if __name__ == '__main__':
    unittest.main()
