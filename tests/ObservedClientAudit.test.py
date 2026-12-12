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

    def configuration(self, change=None):
        name = 'reviewed-capture.json'
        self.write(name, {'appId': CLIENT, 'signInAudience': 'AzureADMultipleOrgs', 'identifierUris': []})
        source_digest = hashlib.sha256((self.repo / name).read_bytes()).hexdigest()
        manifest = {
            'format': 'TokenForgeReviewedConfigurationEvidence', 'schemaVersion': 1,
            'catalogCommit': self.pin,
            'sources': [{'file': name, 'sha256': source_digest, 'kind': 'approvedDirectoryReadback',
                         'evidenceDate': '2026-01-01'}],
            'claims': [{'appId': CLIENT, 'field': 'SignInAudience', 'value': 'AzureADMultipleOrgs',
                        'sourceSha256': source_digest, 'locator': 'signInAudience'},
                       {'appId': CLIENT, 'field': 'IdentifierUris', 'value': [],
                        'sourceSha256': source_digest, 'locator': 'identifierUris'}],
        }
        if change:
            change(manifest)
        self.write('configuration.json', manifest)
        path = self.repo / 'configuration.json'
        return ('--reviewed-configuration', path,
                '--reviewed-configuration-sha256', hashlib.sha256(path.read_bytes()).hexdigest())

    def test_reviewed_configuration_keeps_baseline_and_explicit_empty(self):
        capture, digest = self.capture()
        base = ('--microsoft-first-party-table', capture, '--microsoft-table-sha256', digest)
        before = json.loads(self.run_audit(*base))
        configuration = self.configuration()
        raw = self.run_audit(*base, *configuration)
        self.assertEqual(raw, self.run_audit(*configuration, *base))
        after = json.loads(raw)
        self.assertEqual(after['pairs'], before['pairs'])
        client, = after['clients']
        self.assertEqual(client['after']['SignInAudience']['status'], 'observed')
        claim, = client['after']['SignInAudience']['claims']
        self.assertEqual(claim['value'], 'AzureADMultipleOrgs')
        self.assertEqual(claim['source']['evidenceDate'], '2026-01-01')
        self.assertNotIn('url', claim['source'])
        self.assertEqual(client['after']['IdentifierUris']['claims'][0]['value'], [])
        coverage = after['coverage']['configurationEnrichment']
        self.assertEqual(coverage['Ownership']['clientsNewlyKnown'], 0)
        self.assertEqual(coverage['SignInAudience']['clientsNewlyKnown'], 1)
        self.assertEqual(coverage['IdentifierUris']['clientsNewlyKnown'], 1)

    def test_configuration_rejects_wrong_shapes_sources_and_subject(self):
        for change in (
                lambda data: data.update(catalogCommit='0' * 40),
                lambda data: data.update(sources={}, claims={}),
                lambda data: data['claims'][0].update(appId=EXCLUDED),
                lambda data: data['claims'][0].update(value='common'),
                lambda data: data['claims'][0].update(sourceSha256='0' * 64),
                lambda data: data['sources'][0].update(evidenceDate='20260101'),
                lambda data: data['sources'][0].update(kind='publicDocumentation', url='https://example.org:banana/e'),
                lambda data: data['sources'][0].update(file='../reviewed-capture.json'),
        ):
            self.run_audit(*self.configuration(change), success=False)

        def embed_app_id(manifest):
            capture = self.repo / 'reviewed-capture.json'
            capture.write_text(f'prefix{CLIENT}a', encoding='utf-8')
            new_hash = hashlib.sha256(capture.read_bytes()).hexdigest()
            manifest['sources'][0]['sha256'] = new_hash
            for claim in manifest['claims']:
                claim['sourceSha256'] = new_hash

        self.run_audit(*self.configuration(embed_app_id), success=False)

        def use_outside_cohort_app(manifest):
            self.write('reviewed-capture.json', {'appId': EXCLUDED, 'signInAudience': 'AzureADMultipleOrgs'})
            new_hash = hashlib.sha256((self.repo / 'reviewed-capture.json').read_bytes()).hexdigest()
            manifest['sources'][0]['sha256'] = new_hash
            for claim in manifest['claims']:
                claim.update(appId=EXCLUDED, sourceSha256=new_hash)

        self.run_audit(*self.configuration(use_outside_cohort_app), success=False)
        args = self.configuration()
        (self.repo / 'reviewed-capture.json').write_text('modified', encoding='utf-8')
        self.run_audit(*args, success=False)

    def test_approved_configuration_readback_only_accepts_minimized_exact_records(self):
        path = self.repo / 'approved.json'
        baseline = {'appId': CLIENT, 'observedOn': '2026-12-03', 'recordKind': 'applicationRegistration',
                    'signInAudience': 'AzureADMultipleOrgs', 'identifierUris': []}

        def run(*rows, success=True):
            self.write(path.name, {'format': 'TokenForgeApprovedConfigurationReadback', 'schemaVersion': 1,
                                   'catalogCommit': self.pin, 'records': rows})
            return self.run_audit('--approved-configuration-readback', path,
                                  '--approved-configuration-readback-sha256',
                                  hashlib.sha256(path.read_bytes()).hexdigest(), success=success)

        newer = {'appId': CLIENT, 'observedOn': '2026-12-04', 'recordKind': 'applicationBackedServicePrincipal',
                 'signInAudience': 'AzureADandPersonalMicrosoftAccount'}
        report = json.loads(run(baseline, newer))
        row, = report['clients']
        self.assertEqual(row['after']['IdentifierUris']['claims'][0]['value'], [])
        self.assertEqual(row['after']['SignInAudience']['status'], 'conflicting')
        for rows in ((baseline, baseline),
                     ({**newer, 'identifierUris': []},),
                     ({**newer, 'servicePrincipalNames': []},),
                     ({**newer, 'appId': EXCLUDED},),
                     ({**baseline, 'identifierUris': ''},)):
            run(*rows, success=False)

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
