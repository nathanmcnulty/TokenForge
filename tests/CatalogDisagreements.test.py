"""Offline integration checks against deterministic public catalog fixtures."""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
REPORT = SCRIPTS / 'Report-TokenForgeCatalogDisagreements.py'
QUALITY = SCRIPTS / 'Report-TokenForgeCatalogEvidenceQuality.py'
APP = '00000000-0000-4000-8000-000000000002'


class CatalogDisagreements(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name) / 'catalog'
        self.env = {'PATH': os.environ['PATH'], 'HOME': temp.name, 'GIT_CONFIG_NOSYSTEM': '1',
                    'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_ALLOW_PROTOCOL': '',
                    'GIT_AUTHOR_DATE': '2026-01-07T12:00:00Z', 'GIT_COMMITTER_DATE': '2026-01-07T12:00:00Z'}
        raw = self.command(sys.executable, '-B', SCRIPTS / 'New-TokenForgeSyntheticCatalogHistory.py',
                           '--output', self.repo)
        self.pins = json.loads(raw)['commits']

    def command(self, *args, expected=0):
        result = subprocess.run(args, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected:
            self.assertEqual(result.stdout, '')
            for private in ('canary', str(self.repo), 'Traceback'):
                self.assertNotIn(private, result.stderr)
        return result.stdout

    def run_report(self, *pins, tool=REPORT, as_of='2026-01-05', days=1, expected=0):
        options = [arg for pin in pins for arg in ('--catalog-commit', pin)]
        return self.command(sys.executable, '-B', tool, '--catalog-repo', self.repo, *options,
                            '--as-of', as_of, '--max-age-days', str(days), expected=expected)

    def git(self, *args):
        return self.command('git', '-C', self.repo, *args).strip()

    def change(self, edit, when: str | None = '2026-01-04T00:00:00Z'):
        self.git('checkout', '-q', '--detach', self.pins['legacy'])
        path = self.repo / 'applications.json'
        document = json.loads(path.read_bytes())
        record = document['Applications'][APP]['Records']['Discovery///']
        record.update(LastSeenAt=when, PreviousVersions=[])
        edit(record['Attributes']['SourceClaims'])
        path.write_text(json.dumps(document))
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qam', 'Synthetic variation')
        return self.git('rev-parse', 'HEAD')

    def test_exact_quality_events_and_determinism(self):
        pins = list(self.pins.values())
        raw = self.run_report(*pins)
        self.assertEqual(raw, self.run_report(*reversed(pins), pins[0]))
        for private in ('Synthetic', 'AzureAD', 'https:', str(self.repo)):
            self.assertNotIn(private, raw)
        report = json.loads(raw)
        quality = json.loads(self.run_report(*pins, tool=QUALITY))
        self.assertEqual(report['snapshots'], quality['snapshots'])
        self.assertEqual(report['summary']['byField'], quality['history']['conflictsByField'])
        events = report['disagreements'] + report['otherEvents']
        expected = {(row['appId'], row['field'], index): event
                    for row in quality['history']['differingFacts'] for index, event in enumerate(row['events'])}
        for event in events:
            key = event['appId'], event['field'], event['eventIndex']
            original = expected.pop(key)
            for obs in event['observations']:
                obs['origins'] = [dict(version=o['version'], source=o['source']) for o in obs['origins']]
            self.assertEqual({k: event[k] for k in original}, original)
        self.assertFalse(expected)
        self.assertEqual(report['summary']['changesByKind'], {'Contracted': 2, 'Replaced': 2})
        self.assertEqual(report['summary']['byPrecision'], {'Day': 1, 'Instant': 2})
        self.assertEqual([e['priority'] for e in report['disagreements']], ['P1', 'P3', 'P3'])
        self.assertEqual(self.git('status', '--porcelain'), '')

    def test_addition_and_historical_revision_scope(self):
        self.git('checkout', '-q', '--detach', self.pins['staleBaseline'])
        path = self.repo / 'applications.json'
        document = json.loads(path.read_bytes())
        added = '00000000-0000-4000-8000-000000000001'
        record = document['Applications'][added]['Records']['Discovery///']
        record['Attributes']['SourceClaims'][0].update(Name='canary')
        record['LastSeenAt'] = '2026-01-07T00:00:00Z'
        path.write_text(json.dumps(document))
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qam', 'Synthetic replacement')
        raw = self.run_report(self.pins['legacy'], self.git('rev-parse', 'HEAD'))
        self.assertNotIn('canary', raw)
        report = json.loads(raw)
        legacy, = [s for s in report['snapshots'] if s['commit'] == self.pins['legacy']]
        addition = legacy['publicAdditions']['active'][0]
        earlier, later = [e['observations'][0]['origins'][0] for e in report['otherEvents']
                          if e['appId'] == added]
        self.assertEqual((earlier['partition'], earlier['revisionScope'], earlier['revision']),
                         ('NonVerified', 'Addition', addition['revision']))
        self.assertEqual((later['partition'], later['revisionScope']), ('Verified', 'SnapshotBaseline'))
        for event in report['disagreements']:
            for obs in event['observations']:
                for origin in obs['origins']:
                    self.assertEqual(origin['revisionScope'], 'Unavailable')
                    self.assertNotIn('revision', origin)

    def test_revision_urls_are_separate_from_baseline_and_each_other(self):
        def edit(claims):
            root = 'https://raw.githubusercontent.com/merill/microsoft-info/'
            for ref in ('a' * 40, 'b' * 40, 'a' * 39, 'a' * 40 + '/other', '0' * 40, 'G' * 40):
                url = root + ref + '/_info/MicrosoftApps.json'
                claims.append(dict(Location=url, SourceName=url, Evidence='PublishedGraph', Name='Same'))

        pin = self.change(edit)
        result = json.loads(self.run_report(pin))
        source = result['snapshots'][0]['sources']['microsoftApps']
        self.assertEqual(source['claimUrlIdsByRevision'], {'a' * 40: 1, 'b' * 40: 1})
        event, = [r for r in result['disagreements'] if r['appId'] == APP and r['field'] == 'Name']
        origins = [o for obs in event['observations'] for o in obs['origins']]
        pinned = [o for o in origins if o['source'] == 'microsoftApps']
        self.assertEqual([o['revision'] for o in pinned], ['a' * 40, 'b' * 40])
        for origin in pinned:
            self.assertEqual(origin['revisionScope'], 'ClaimUrl')
            claim, = origin['claims']
            self.assertEqual(claim['role'], 'Application')
        other, = [o for o in origins if o['source'] == 'Other']
        self.assertEqual(len(other['claims']), 4)
        self.assertEqual(other['revisionScope'], 'Unavailable')

    def test_same_source_roles_and_provenance(self):
        def edit(claims):
            claims[0].update(IsResourceCandidate=False)
            claims[1].update(Location=claims[0]['Location'], SourceName=claims[0]['Location'])

        pin = self.change(edit)
        report = json.loads(self.run_report(pin))
        row, = report['disagreements']
        self.assertEqual((row['sources'], row['priority'], row['cause']),
                         (['roadtools'], 'P2', 'RoleDefaultAndResource'))
        self.assertEqual(row['classificationConfidence'], 'High')
        origins = [obs['origins'][0] for obs in row['observations']]
        revision = report['snapshots'][0]['sources']['roadtools']['revision']
        self.assertTrue(all(o['revision'] == revision and o['partition'] == 'Verified' for o in origins))
        self.assertEqual([(o['claims'][0]['index'], o['claims'][0]['projection']) for o in origins],
                         [(0, 'RoleDefault'), (1, 'ResourceSignal')])

    def test_unexpected_flags_and_unknown_evidence_never_waived(self):
        for evidence, projection in [('PublishedResource', 'ContraryToRole'), ('canary', 'Unexplained')]:
            def edit(claims):
                claims.append(dict(claims[1], Evidence=evidence, IsResourceCandidate=False))
            raw = self.run_report(self.change(edit))
            self.assertNotIn('canary', raw)
            event, = json.loads(raw)['disagreements']
            self.assertEqual((event['priority'], event['cause'], event['classificationConfidence']),
                             ('P1', 'UnexplainedFlag', 'Low'))
            self.assertIn(projection, raw)

    def test_name_patterns_and_role_confirmation(self):
        def edit(claims):
            claims[0].update(Name='canary Label', IsResourceCandidate=False)
            claims[1].update(Name='CANARY  LABEL')
            claims.append(dict(claims[1], Location=claims[0]['Location'], SourceName=claims[0]['Location']))
        first = self.change(edit)
        second = self.change(lambda c: c[0].update(Name='Synthetic-Central'), '2026-01-05')
        third = self.change(lambda c: c[1].update(Name='canary'), '2026-01-05T01:00:00Z')
        raw = self.run_report(first, second, third)
        self.assertNotIn('canary', raw)
        self.assertNotIn('Synthetic', raw)
        report = json.loads(raw)
        self.assertEqual(report['summary']['byCause'], {'CaseOrWhitespace': 1, 'SeparatorVariation': 1,
                                                        'DistinctLabels': 1, 'RoleDefaultAndResource': 1})
        self.assertEqual(report['summary']['byPriority'], {'P1': 1, 'P2': 2, 'P3': 1})
        self.assertEqual(report['summary']['excludedFromOrdering'], 2)
        self.assertIn('OverlapsInstant', raw)

    def test_unknown_times_and_split_provenance(self):
        early = self.change(lambda c: c[0].update(Name='canary'), None)
        late = self.change(lambda c: c[1].update(Name='canary'), None)
        one = self.change(lambda c: c.pop(), '2026-01-04T00:00:00Z')

        def only_resource(claims):
            claims[:] = [dict(claims[1], Name='canary')]

        two = self.change(only_resource, '2026-01-04T00:00:00.0000000+00:00')
        three = self.change(lambda c: c.pop(), '2026-01-04T00:00:00.0000001Z')
        report = json.loads(self.run_report(early, late, one, two, three))
        self.assertEqual(report['summary']['byPrecision'], {'Unknown': 2, 'Instant': 1})
        self.assertEqual(report['summary']['excludedFromOrdering'], 2)
        self.assertEqual(report['summary']['changesByKind'], {'Contracted': 1})
        split, = [e for e in report['disagreements'] if e['precision'] == 'Instant']
        self.assertIn('VariantsSplitAcrossPayloads', split['uncertainty'])
        self.assertEqual(split['classificationConfidence'], 'Low')
        self.assertEqual(report['otherEvents'][0]['observedAt'], '2026-01-04T00:00:00.0000001Z')

    def test_attribution_change_is_separate_from_variant_change(self):
        first = self.change(lambda c: c[0].update(Name='canary'))
        second = self.change(lambda c: c[0].update(Name='canary', Evidence='Other'), '2026-01-05')
        third = self.change(lambda c: c[0].update(Name='canary', Evidence='Other'), '2026-01-06')
        report = json.loads(self.run_report(first, second, third))
        self.assertEqual(report['summary']['changesByKind'], {'AttributionOnly': 1})
        self.assertEqual(report['summary']['variantSetChanges'], 0)
        self.assertEqual(report['summary']['unchangedComparisons'], 1)
        self.assertEqual(Counter(e['freshness'] for e in report['disagreements']), {'Fresh': 2, 'Future': 1})

    def test_invalid_inputs_fail_without_output(self):
        invalid = self.change(lambda c: c[0].update(IsResourceCandidate='canary'))
        for pin in (invalid, '0' * 40, 'HEAD'):
            self.run_report(self.pins['legacy'], pin, expected=1)
        self.run_report(self.pins['legacy'], as_of='canary', expected=1)
        self.run_report(self.pins['legacy'], days=-1, expected=1)


if __name__ == '__main__':
    unittest.main()
