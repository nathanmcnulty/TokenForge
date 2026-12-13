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
APP, RESOURCE, EMPTY, EXCLUDED, MATCHING_EMPTY = (
    f'{prefix:08x}-aaaa-aaaa-aaaa-aaaaaaaaaaaa' for prefix in range(10, 15)
)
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

            def publish(stamp_overrides=None, *, duplicate_stamp=False):
                stamp = {'source': 'roadtools', 'url': URL, 'revision': 'a' * 40,
                         'sha256': hashlib.sha256(capture.read_bytes()).hexdigest()} | (stamp_overrides or {})
                (repo / 'applications.non-verified.json').write_text(json.dumps({
                    'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1,
                    'Upstream': [stamp, stamp] if duplicate_stamp else [stamp],
                    'Applications': {EXCLUDED: {'CatalogRecord': record([])}},
                }))
                git('add', '.')
                git('-c', 'user.name=Test', '-c', 'user.email=test@example.test',
                    'commit', '--allow-empty', '-qm', 'Fixture')
                return git('rev-parse', 'HEAD')

            raw = {'apps': {APP.upper(): {'name': 'Raw', 'foci': False, 'public_client': True,
                                          'redirect_uris': [], 'scopes': {
                                              RESOURCE.upper(): ['Scope.Read', 'Scope.Read'],
                                              EMPTY: [], EXCLUDED: ['Scope.Excluded'], MATCHING_EMPTY: [],
                                          }},
                            ZERO: {'name': 'Ignored', 'scopes': {}}},
                   'resourceidentifiers': {'https://raw.example.test': RESOURCE.upper()}}
            capture.write_text(json.dumps(raw))
            redirects = [f'https://redirect.example.test/{index:02}' for index in range(27)]
            client = {'Location': URL, 'Evidence': 'PublishedMetadata', 'SourceName': 'ROADtoolsScopes',
                      'Name': 'Retained', 'Foci': 0, 'PublicClient': True,
                      'RedirectUris': list(reversed(redirects)),
                      'Grants': [{'ResourceId': RESOURCE, 'Scopes': ['Scope.read']}, {'ResourceId': EMPTY},
                                 {'ResourceId': MATCHING_EMPTY, 'Scopes': []}]}
            resource = {'Location': URL, 'Evidence': 'PublishedResource', 'SourceName': URL,
                        'IdentifierUris': ['https://retained.example.test']}
            apps = {
                APP: record([client, client, client | {'Location': 'https://other.example.test',
                                                     'Grants': [{'ResourceId': EXCLUDED, 'Scopes': ['Scope.Excluded']}]}]),
                RESOURCE: record([resource]), EMPTY: record([]), MATCHING_EMPTY: record([]),
            }

            def write_apps():
                (repo / 'applications.json').write_text(json.dumps({
                    'Format': 'TokenForgeApplicationMetadata', 'SchemaVersion': 2, 'Applications': apps,
                }))

            write_apps()
            (repo / 'applications.verified-evidence.json').write_text(json.dumps({
                'Format': 'TokenForgeVerifiedApplicationEvidence', 'SchemaVersion': 1,
                'Applications': dict.fromkeys(apps, {}),
            }))
            (repo / 'scopes').mkdir()
            observation = {'ClientId': APP, 'ResourceId': RESOURCE, 'Scopes': ['Scope.Read', 'Scope.Observed'],
                           'ObservedAt': '2026-12-01T00:00:00Z', 'Evidence': 'AnonymousTenantTokenObservation',
                           'SignatureValidated': True}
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
            self.assertEqual(parity['pairs'], dict(raw=4, retained=3, overlap=3, rawOnly=1, retainedOnly=0))
            self.assertEqual(parity['namedScopeTuples'], dict(raw=2, retained=1, overlap=0, rawOnly=2, retainedOnly=1))
            self.assertEqual(parity['sharedPairsWithDifferentScopeLists'], 2)
            self.assertEqual(parity['appMetadata']['Name']['differentApps'], 1)
            self.assertEqual(parity['appMetadata']['Foci']['differentApps'], 1)
            self.assertEqual(parity['appMetadata']['PublicClient']['matchingApps'], 1)
            self.assertEqual(parity['resourceIdentifierUriPairs']['overlap'], 0)
            overlap = report['verifiedObservationOverlap']
            self.assertEqual(overlap['observationRecords'], 1)
            self.assertEqual(overlap['excludedObservationRecords'], 1)
            self.assertEqual(overlap['signatureValidatedRecords'], 1)
            self.assertEqual(overlap['rawComparison']['namedScopeTuples'],
                             dict(raw=1, observed=2, overlap=1, rawOnly=0, observedOnly=1))
            self.assertEqual(overlap['retainedComparison']['namedScopeTuples']['overlap'], 0)
            detail = report['detail']
            uri_detail = detail['appMetadataDifferences']['RedirectUris']
            self.assertEqual(uri_detail['raw']['values'], [dict(total=0, truncated=False, values=[])])
            self.assertEqual(uri_detail['retained']['values'],
                             [dict(total=27, truncated=True, values=redirects[:25])])
            pairs = {row['resourceId']: row for row in detail['pairs']}
            self.assertTrue(pairs[EMPTY]['sourceParity']['scopeLists']['raw']['explicitEmptyList'])
            self.assertTrue(pairs[EMPTY]['sourceParity']['scopeLists']['retained']['missingScopesField'])
            empty_pair = pairs[MATCHING_EMPTY]
            self.assertEqual(empty_pair['sourceParity']['pairPresence'], dict(raw=True, retained=True))
            self.assertFalse(empty_pair['verifiedObservationOverlap']['observedPair'])
            self.assertEqual(empty_pair['verifiedObservationOverlap']['rawComparison']['rawOnly'], 0)
            self.assertIsNone(pairs[EXCLUDED]['verifiedObservationOverlap'])
            exact = json.loads(compare('--app-id', APP, '--resource-id', RESOURCE).stdout)['detail']
            self.assertEqual(exact['pairs'], [pairs[RESOURCE]])
            self.assertEqual(exact['resourceIdentifierUriDifferences']['rawOnly']['total'], 1)
            self.assertNotIn('detail', json.loads(compare().stdout))

            for selectors in [('--resource-id', RESOURCE), ('--app-id', APP.upper())]:
                with self.subTest(selectors=selectors):
                    invalid = compare(*selectors)
                    self.assertEqual(invalid.returncode, 2)
                    self.assertEqual(invalid.stdout, b'')

            for options in [dict(duplicate_stamp=True), dict(stamp_overrides={'revision': 'short'}),
                            dict(stamp_overrides={'sha256': None})]:
                with self.subTest(stamp=options):
                    commit = publish(**options)
                    invalid = compare()
                    self.assertEqual(invalid.returncode, 1)
                    self.assertIn(b'upstream designation', invalid.stderr)

            raw_scopes = raw['apps'][APP.upper()]['scopes']
            retained_grant = client['Grants'][0]
            for blank in ('', ' \t'):
                with self.subTest(blank=blank):
                    raw_scopes[RESOURCE.upper()].append(blank)
                    capture.write_text(json.dumps(raw))
                    commit = publish()
                    invalid = compare()
                    self.assertEqual(invalid.returncode, 1)
                    self.assertIn(b'Named scopes', invalid.stderr)
                    raw_scopes[RESOURCE.upper()].pop()
                    capture.write_text(json.dumps(raw))

                    retained_grant['Scopes'].append(blank)
                    write_apps()
                    commit = publish()
                    invalid = compare()
                    self.assertEqual(invalid.returncode, 1)
                    self.assertIn(b'Named scopes', invalid.stderr)
                    retained_grant['Scopes'].pop()
                    write_apps()

            commit = publish()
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
