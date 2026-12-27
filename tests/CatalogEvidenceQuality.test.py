"""Offline integration tests. All catalog objects are generated in scratch space."""

from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
stage = import_module('Stage-TokenForgePublicCatalogUpdate')
GENERATE = SCRIPTS / 'New-TokenForgeSyntheticCatalogHistory.py'
REPORT = SCRIPTS / 'Report-TokenForgeCatalogEvidenceQuality.py'
NATIVE = os.getenv('TOKENFORGE_TEST_NATIVE')
REVIEWED = '00000000-0000-4000-8000-000000000002'
UNKNOWN = '00000000-0000-4000-8000-000000000003'


class CatalogEvidenceQuality(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / 'catalog'
        self.env = {'PATH': os.environ['PATH'], 'HOME': str(self.root), 'GIT_CONFIG_NOSYSTEM': '1',
                    'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_ALLOW_PROTOCOL': ''}
        self.generated = self.run_command(sys.executable, '-B', GENERATE, '--output', self.repo)
        fixture = json.loads(self.generated)
        self.pins = fixture['commits']
        self.app = fixture['promotedAppId']

    def run_command(self, *args, expected=0):
        result = subprocess.run(args, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected:
            self.assertEqual(result.stdout, '')
            self.assertNotIn(str(self.root), result.stderr)
            self.assertNotIn('canary', result.stderr)
            self.assertNotIn('Traceback', result.stderr)
        return result.stdout

    def git(self, *args):
        return self.run_command('git', '-C', self.repo, *args).strip()

    def report(self, *pins, as_of='2026-01-05', days=1, expected=0):
        options = [arg for pin in pins for arg in ('--catalog-commit', pin)]
        return self.run_command(sys.executable, '-B', REPORT, '--catalog-repo', self.repo, *options,
                                '--as-of', as_of, '--max-age-days', str(days), expected=expected)

    def change(self, filename, edit, base='promoted'):
        self.git('checkout', '-q', '--detach', self.pins[base])
        path = self.repo / filename
        doc = json.loads(path.read_bytes())
        raw = edit(doc)
        path.write_text(raw if isinstance(raw, str) else json.dumps(doc))
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qam', 'Synthetic variation')
        return self.git('rev-parse', 'HEAD')

    def test_determinism_coverage_and_chronology(self):
        self.assertEqual(self.generated, self.run_command(sys.executable, '-B', GENERATE,
                                                         '--output', self.root / 'again'))
        self.run_command(sys.executable, '-B', GENERATE, '--output', self.repo, expected=1)
        raw = self.report(*self.pins.values())
        self.assertEqual(raw, self.report(*reversed(self.pins.values()), self.pins['legacy']))
        self.assertNotIn('Synthetic', raw)
        self.assertNotIn('AzureAD', raw)
        self.assertNotIn(str(self.root), raw)
        report = json.loads(raw)
        self.assertEqual(report['coverage']['distinctCommits'], 3)
        self.assertEqual(report['coverage']['upstreamCompleteness'], 'Unknown')
        self.assertEqual(report['asOf'], '2026-01-05T23:59:59.9999999Z')
        history = report['history']
        self.assertEqual(history['conflictCount'], 3)
        self.assertEqual(history['conflictsByField'], {'Name': 1, 'IsResourceCandidate': 1,
                                                       'OwnerOutsideTargetTenant': 1})
        timelines = {row['field']: row['events'] for row in history['differingFacts']}
        flags = timelines['OwnerOutsideTargetTenant']
        self.assertEqual([(e['observedAt'], e['conflict']) for e in flags],
                         [('2026-01-04', True), ('2026-01-06', False)])
        self.assertEqual([e['conflict'] for e in timelines['Name']], [True, False])
        self.assertEqual([e['observedAt'] for e in timelines['SignInAudience']], ['2025-12-15', '2026-01-05'])
        self.assertEqual(self.git('status', '--porcelain'), '')

    def test_admission_and_partition_are_distinct(self):
        by_pin = {s['commit']: s for s in json.loads(self.report(*self.pins.values()))['snapshots']}
        legacy, promoted, stale = (by_pin[self.pins[key]] for key in ('legacy', 'promoted', 'staleBaseline'))
        old = legacy['publicAdditions']
        self.assertEqual((old['indexPresent'], old['recoveredFromEvidence']), (False, 1))
        pin, = old['active']
        self.assertEqual((pin['appId'], pin['currentPartition']), (self.app, 'NonVerified'))
        self.assertEqual(pin['baseSha256'], legacy['sources']['microsoftApps']['sha256'])
        self.assertEqual(promoted['publicAdditions']['active'], [dict(pin, currentPartition='Verified')])
        self.assertEqual((pin['admissionPartition'], pin['admissionDisposition']), ('NonVerified', 'Pending'))
        self.assertEqual(stale['publicAdditions']['superseded'], 1)
        self.assertEqual(stale['publicAdditions']['active'], [])
        for snapshot, count in ((legacy, 0), (promoted, 0), (stale, 1)):
            source = snapshot['sources']['microsoftApps']
            self.assertEqual(source['retainedBaselineIds'], count)
            self.assertTrue(source['countsMatch'])
        self.assertEqual(stale['sources']['microsoftApps']['freshness'], 'Future')
        self.assertEqual(promoted['sources']['microsoftApps']['freshness'], 'Unknown')
        verified = promoted['partitions']['Verified']
        self.assertEqual(verified['withExplicitField']['IsResourceCandidate'], 2)
        self.assertEqual(verified['freshness']['evidence']['Fresh'], 2)
        self.assertEqual(verified['freshness']['discovery'], {'Stale': 1, 'Fresh': 1, 'Future': 0, 'Unknown': 0})
        self.assertEqual(promoted['partitions']['NonVerified']['freshness']['discovery']['Unknown'], 1)
        self.assertEqual(stale['partitions']['Verified']['freshness']['evidence']['Future'], 1)

    def test_missing_values_placeholder_names_and_future_instants(self):
        def edit(doc):
            record = doc['Applications'][REVIEWED]['Records']['Discovery///']
            record['PreviousVersions'] = []
            record['Attributes']['SourceClaims'] = [
                {'Name': REVIEWED, 'OwnerTenantId': None, 'PublicClient': None},
                {'Name': 'canary', 'PublicClient': False, 'OwnerTenantId': UNKNOWN},
                {'OwnerTenantId': '', 'Name': '', 'PublicClient': False}]
            record['LastSeenAt'] = '2026-01-05T00:00:00.0000001+00:00'
        pin = self.change('applications.json', edit)
        raw = self.report(pin, as_of='2026-01-05T00:00:00Z')
        self.assertNotIn('canary', raw)
        self.assertNotIn(UNKNOWN, raw)
        report = json.loads(raw)
        self.assertEqual(report['history']['conflictCount'], 0)
        self.assertEqual(report['snapshots'][0]['partitions']['Verified']['freshness']['discovery']['Future'], 2)

    def test_only_equal_instants_compete_across_commits(self):
        def with_claim(when, owner):
            def edit(doc):
                discovery = doc['Applications'][REVIEWED]['Records']['Discovery///']
                discovery['LastSeenAt'] = when
                discovery['Attributes']['SourceClaims'][0]['OwnerTenantId'] = owner
            return self.change('applications.json', edit)

        pins = [with_claim('2026-01-04T09:00:00Z', UNKNOWN),
                with_claim('2026-01-04T09:00:00.0000000+00:00', self.app),
                with_claim('2026-01-04T09:00:00.0000001Z', self.app),
                with_claim(None, self.app), with_claim(None, UNKNOWN)]
        report = json.loads(self.report(*pins))
        timeline, = [t for t in report['history']['differingFacts'] if t['field'] == 'OwnerTenantId']
        self.assertEqual([e['conflict'] for e in timeline['events']], [False, False, True, False])
        self.assertEqual(report['history']['conflictsByField']['OwnerTenantId'], 1)

    def test_undated_audience_does_not_inherit_ownership_date(self):
        def edit(doc):
            row = doc['Applications'][REVIEWED]
            del row['SignInAudienceReview']
            row['SignInAudience'] = 'PersonalMicrosoftAccount'
        pin = self.change('applications.verified-evidence.json', edit)
        report = json.loads(self.report(pin, self.pins['legacy']))
        timeline, = [t for t in report['history']['differingFacts'] if t['field'] == 'SignInAudience']
        self.assertEqual([e['observedAt'] for e in timeline['events']], [None, '2025-12-15'])
        self.assertNotIn('SignInAudience', report['history']['conflictsByField'])

    def test_staged_replacement_does_not_inherit_previous_audience_review(self):
        def replace(doc):
            verified = json.loads((self.repo / 'applications.json').read_bytes())['Applications']
            bindings = {'a' * 64: {'appId': REVIEWED, 'outcome': 'Audience', 'source': 'DeclaredAudience',
                                   'audience': 'PersonalMicrosoftAccount', 'observedOn': '2026-01-07'}}
            case = {'reviewState': 'MicrosoftOwner', 'activeEvidenceIds': list(bindings)}
            result = stage.apply_case(REVIEWED, case, bindings, verified, {}, doc['Applications'],
                                      stage.parse_time('2026-01-07T12:00:00Z'))
            self.assertEqual(result, ({2}, None))
            row = doc['Applications'][REVIEWED]
            self.assertEqual(row['SignInAudience'], 'PersonalMicrosoftAccount')
            self.assertEqual(row['SignInAudienceReview']['ObservedOn'], '2026-01-07')
            self.assertEqual(row['SignInAudienceReviewHistory'][-1]['Review']['ObservedOn'], '2026-01-05')

        pin = self.change('applications.verified-evidence.json', replace)
        report = json.loads(self.report(self.pins['promoted'], pin, as_of='2026-01-07'))
        self.assertNotIn('SignInAudience', report['history']['conflictsByField'])
        timeline, = [t for t in report['history']['differingFacts'] if t['field'] == 'SignInAudience']
        self.assertEqual([e['observedAt'] for e in timeline['events']], ['2025-12-15', '2026-01-05', '2026-01-07'])
        replacement = timeline['events'][-1]
        self.assertEqual(replacement['freshness'], 'Fresh')
        self.assertEqual(replacement['observations'][0]['origins'],
                         [{'version': pin + '/audience', 'source': 'AudienceReview'}])
        snapshot, = [s for s in report['snapshots'] if s['commit'] == pin]
        verified = snapshot['partitions']['Verified']
        self.assertEqual(verified['withExplicitField']['SignInAudience'], 1)
        self.assertEqual(verified['freshness']['audienceReview']['Unknown'], 1)

    def test_empty_index_and_incomplete_source_coverage(self):
        def edit(doc):
            doc['PublicAdditions'] = {}
            del doc['Upstream'][0]['currentIdCount']
        pin = self.change('applications.non-verified.json', edit, base='legacy')
        snapshot, = json.loads(self.report(pin))['snapshots']
        self.assertEqual(snapshot['publicAdditions']['active'], [])
        self.assertIsNone(snapshot['sources']['roadtools']['countsMatch'])
        self.assertFalse(snapshot['sources']['microsoftApps']['countsMatch'])

    def test_bad_inputs_fail_before_output(self):
        for field, value in [('revision', 'x'), ('claimsSha256', '1' * 64), ('baseSha256', None)]:
            pin = self.change('applications.non-verified.json',
                              lambda doc: doc['PublicAdditions'][self.app].update({field: value}))
            self.report(self.pins['legacy'], pin, expected=1)
        for edit in (lambda doc: doc['Applications'].pop(self.app),
                     lambda doc: doc['Applications'][REVIEWED].update(ObservedAtUtc='canary'),
                     lambda doc: doc['Applications'][REVIEWED].update(SignInAudienceReviewHistory={}),
                     lambda doc: '{"canary":1,"canary":2}'):
            self.report(self.change('applications.verified-evidence.json', edit), expected=1)
        for value in ('canary', 1, []):
            def corrupt(doc):
                old = doc['Applications'][REVIEWED]['Records']['Discovery///']['PreviousVersions'][0]
                old['Attributes']['SourceClaims'][0]['PublicClient'] = value
            self.report(self.change('applications.json', corrupt), expected=1)
        self.report('0' * 40, expected=1)
        self.report('HEAD', expected=1)
        self.report(self.pins['legacy'], days=-1, expected=1)
        self.report(self.pins['legacy'], as_of='2026-02-30', expected=1)

    @unittest.skipUnless(NATIVE, 'Set TOKENFORGE_TEST_NATIVE to a trusted local Linux executable')
    def test_native_catalog_consumption(self):
        for key, pin in self.pins.items():
            self.git('checkout', '-q', '--detach', pin)
            options = ['--snapshot', self.repo, '--revision', pin]
            check = json.loads(self.run_command(NATIVE, 'catalog', 'check', *options))
            self.assertTrue(check['Succeeded'])
            found = json.loads(self.run_command(NATIVE, 'catalog', 'get', *options,
                                                '--id', self.app, '--include-non-verified'))
            self.assertEqual(found['Applications'][0]['Partition'], 'NonVerified' if key == 'legacy' else 'Verified')
        pin = self.change('applications.verified-evidence.json', lambda doc: doc['Applications'].pop(self.app))
        self.run_command(NATIVE, 'catalog', 'check', '--snapshot', self.repo, '--revision', pin, expected=1)


if __name__ == '__main__':
    unittest.main()
