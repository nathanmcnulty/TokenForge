#!/usr/bin/env python3

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/Compare-TokenForgeRoadtoolsCatalog.py'
APP, RESOURCE, EMPTY, EXCLUDED = (f'{prefix:08x}-aaaa-aaaa-aaaa-aaaaaaaaaaaa' for prefix in range(10, 14))
ZERO = '00000000-0000-0000-0000-000000000000'
URL = ('https://raw.githubusercontent.com/dirkjanm/ROADtools/master/'
       'roadtx/roadtools/roadtx/firstpartyscopes.json')


def record(claims):
    return {'Records': {'Discovery///': {'Attributes': {'SourceClaims': claims}}}}


class RoadtoolsCatalogComparison(unittest.TestCase):
    def test_pinned_cli_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            capture = root / 'arbitrary.capture'
            repo = root / 'repo'
            repo.mkdir()
            env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}

            def git(*args):
                return subprocess.check_output(['git', '-C', str(repo), *args], env=env, text=True).strip()

            git('init', '-q')

            def publish():
                stamp = {'source': 'roadtools', 'url': URL, 'revision': 'a' * 40,
                         'sha256': hashlib.sha256(capture.read_bytes()).hexdigest()}
                (repo / 'applications.non-verified.json').write_text(json.dumps({
                    'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1, 'Upstream': [stamp],
                    'Applications': {EXCLUDED: {'CatalogRecord': record([])}},
                }))
                git('add', '.')
                git('-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '-qm', 'Fixture')
                return git('rev-parse', 'HEAD')

            raw = {'apps': {APP.upper(): {'name': 'Raw', 'foci': False, 'public_client': True,
                                          'redirect_uris': [], 'scopes': {
                                              RESOURCE.upper(): ['Scope.Read', 'Scope.Read'],
                                              EMPTY: [], EXCLUDED: ['Scope.Excluded'],
                                          }},
                            ZERO: {'name': 'Ignored', 'scopes': {}}},
                   'resourceidentifiers': {'https://raw.example.test': RESOURCE.upper()}}
            capture.write_text(json.dumps(raw))
            client = {'Location': URL, 'Evidence': 'PublishedMetadata', 'SourceName': 'ROADtoolsScopes',
                      'Name': 'Retained', 'Foci': 0, 'PublicClient': True,
                      'Grants': [{'ResourceId': RESOURCE, 'Scopes': ['Scope.read']}, {'ResourceId': EMPTY}]}
            resource = {'Location': URL, 'Evidence': 'PublishedResource', 'SourceName': URL,
                        'IdentifierUris': ['https://retained.example.test']}
            apps = {
                APP: record([client, client, client | {'Location': 'https://other.example.test',
                                                     'Grants': [{'ResourceId': EXCLUDED, 'Scopes': ['Scope.Excluded']}]}]),
                RESOURCE: record([resource]), EMPTY: record([]),
            }
            (repo / 'applications.json').write_text(json.dumps({
                'Format': 'TokenForgeApplicationMetadata', 'SchemaVersion': 2, 'Applications': apps,
            }))
            (repo / 'applications.verified-evidence.json').write_text(json.dumps({
                'Format': 'TokenForgeVerifiedApplicationEvidence', 'SchemaVersion': 1,
                'Applications': dict.fromkeys(apps, {}),
            }))
            (repo / 'scopes').mkdir()
            observation = {'ClientId': APP, 'ResourceId': RESOURCE, 'Scopes': ['Scope.Read', 'Scope.Observed'],
                           'ObservedAt': '2026-12-01T00:00:00Z', 'Evidence': 'AnonymousTenantTokenObservation',
                           'SignatureValidated': False}
            (repo / 'scopes/chunk-0001.json').write_text(json.dumps({
                'SchemaVersion': 1,
                'Disclaimer': 'Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.',
                'Observations': [observation, observation | {'ResourceId': EXCLUDED}],
            }))
            commit = publish()

            def compare(*detail):
                return subprocess.run([
                    sys.executable, str(SCRIPT), '--catalog-repo', str(repo), '--catalog-commit', commit,
                    '--roadtools-capture', str(capture), *detail,
                ], env=env, capture_output=True, check=False)

            result = compare('--app-id', APP)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, compare('--app-id', APP).stdout)
            report = json.loads(result.stdout)
            parity = report['sourceParity']
            self.assertEqual(parity['pairs'], dict(raw=3, retained=2, overlap=2, rawOnly=1, retainedOnly=0))
            self.assertEqual(parity['namedScopeTuples'], dict(raw=2, retained=1, overlap=0, rawOnly=2, retainedOnly=1))
            self.assertEqual(parity['sharedPairsWithDifferentScopeLists'], 2)
            self.assertEqual(parity['appMetadata']['Name']['differentApps'], 1)
            self.assertEqual(parity['appMetadata']['Foci']['differentApps'], 1)
            self.assertEqual(parity['appMetadata']['PublicClient']['matchingApps'], 1)
            self.assertEqual(parity['resourceIdentifierUriPairs']['overlap'], 0)
            overlap = report['verifiedObservationOverlap']
            self.assertEqual(overlap['observationRecords'], 1)
            self.assertEqual(overlap['excludedObservationRecords'], 1)
            self.assertEqual(overlap['signatureValidatedRecords'], 0)
            self.assertEqual(overlap['rawComparison']['namedScopeTuples'],
                             dict(raw=1, observed=2, overlap=1, rawOnly=0, observedOnly=1))
            self.assertEqual(overlap['retainedComparison']['namedScopeTuples']['overlap'], 0)
            detail = report['detail']
            self.assertEqual(detail['appMetadataDifferences']['RedirectUris']['raw']['values'], [[]])
            self.assertEqual(detail['appMetadataDifferences']['RedirectUris']['retained']['values'], [])
            pairs = {row['resourceId']: row for row in detail['pairs']}
            self.assertTrue(pairs[EMPTY]['sourceParity']['scopeLists']['raw']['explicitEmptyList'])
            self.assertTrue(pairs[EMPTY]['sourceParity']['scopeLists']['retained']['missingScopesField'])
            self.assertIsNone(pairs[EXCLUDED]['verifiedObservationOverlap'])
            exact = json.loads(compare('--app-id', APP, '--resource-id', RESOURCE).stdout)['detail']
            self.assertEqual(exact['pairs'], [pairs[RESOURCE]])
            self.assertEqual(exact['resourceIdentifierUriDifferences']['rawOnly']['total'], 1)
            self.assertNotIn('detail', json.loads(compare().stdout))

            raw['apps'][APP] = raw['apps'][APP.upper()]
            capture.write_text(json.dumps(raw))
            mismatch = compare()
            self.assertEqual(mismatch.returncode, 1)
            self.assertIn(b'digest', mismatch.stderr)
            self.assertEqual(mismatch.stdout, b'')
            commit = publish()
            duplicate = compare()
            self.assertEqual(duplicate.returncode, 1)
            self.assertIn(b'Duplicate normalized', duplicate.stderr)


if __name__ == '__main__':
    unittest.main()
