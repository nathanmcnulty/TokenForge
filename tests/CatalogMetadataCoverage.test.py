"""Check the single-round metadata view against pinned synthetic review evidence."""

import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


FILES = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(FILES / 'tests/OfflineCatalogReview.test.py'))
APP, RESOURCE = FIXTURE['APP'], FIXTURE['RESOURCE']
REPORT = FILES / 'scripts/Report-TokenForgeCatalogRefresh.py'


class CatalogMetadataCoverageTests(unittest.TestCase):
    review_fixture = FIXTURE['OfflineCatalogReviewTests']
    git = review_fixture.git
    write = review_fixture.write
    write_evidence = review_fixture.write_evidence
    commit = review_fixture.commit
    setUp = review_fixture.setUp
    plan = review_fixture.plan
    prepare = review_fixture.prepare
    readback = review_fixture.readback
    run_command = review_fixture.run_command

    def report(self, bundle, pin, *options, status=0, metadata=True, repo=True):
        command = [sys.executable, '-B', REPORT, '--review-bundle', bundle, '--review-bundle-sha256', pin]
        if repo:
            command += ['--catalog-repo', self.repo]
        if metadata:
            command.append('--metadata-coverage')
        result = subprocess.run([*command, *options], cwd=self.repo, capture_output=True, timeout=25)
        self.assertEqual(result.returncode, status, result.stderr.decode())
        if status:
            self.assertEqual(result.stdout, b'')
            self.assertNotIn(b'Traceback', result.stderr)
            return result.stderr
        return json.loads(result.stdout)

    def test_counts_filters_and_app_id_pages_match_full_report(self):
        audience = ('--metadata-field', 'SignInAudience')
        observed = self.readback('2026-12-10', 'AzureADMyOrg')
        first, first_receipt = self.prepare('first', self.plan(observed))
        prior = first_receipt['bundleSha256']
        packet = self.report(first, prior, *audience)
        self.assertEqual(packet['denominators'], {'verified': 2, 'reviewAudit': 1, 'publishedCatalog': 1})
        self.assertEqual(packet['statusCounts']['SignInAudience'], {
            'verified': {'unknown': 1, 'observed': 1, 'conflicting': 0},
            'reviewAudit': {'unknown': 0, 'observed': 1, 'conflicting': 0},
            'publishedCatalog': {'unknown': 1, 'observed': 0, 'conflicting': 0},
        })
        self.assertEqual(packet['apps'], [
            {'appId': APP, 'metadataBasis': 'reviewAudit', 'metadataFields': {'SignInAudience': 'observed'}},
            {'appId': RESOURCE, 'metadataBasis': 'publishedCatalog',
             'metadataFields': {'SignInAudience': 'unknown'}},
        ])

        conflicting = self.readback('2026-12-10', 'AzureADMultipleOrgs')
        second, second_receipt = self.prepare('second', self.plan(observed, conflicting), (first, first_receipt))
        pin = second_receipt['bundleSha256']
        full = self.report(second, pin, '--baseline', first, '--baseline-sha256', prior, metadata=False)
        all_fields = self.report(second, pin)
        self.assertEqual(all_fields['current'], {'catalogCommit': self.pin, 'bundleSha256': pin})
        self.assertEqual(all_fields['apps'], [
            {key: value for key, value in row.items() if key != 'resources'} for row in full['apps']
        ])
        for field, counts in full['current']['coverage']['metadataFields'].items():
            verified = all_fields['statusCounts'][field]['verified']
            self.assertEqual({key: count for key, count in verified.items() if count}, counts)

        selected = self.report(second, pin, *audience, '--metadata-status', 'conflicting',
                               '--metadata-basis', 'reviewAudit')
        self.assertEqual([row['appId'] for row in selected['apps']], [APP])
        unknown = self.report(second, pin, *audience, '--metadata-status', 'unknown',
                              '--metadata-basis', 'publishedCatalog')
        self.assertEqual([row['appId'] for row in unknown['apps']], [RESOURCE])
        self.assertEqual(selected['statusCounts'], unknown['statusCounts'])
        self.assertEqual(selected['denominators'], unknown['denominators'])
        pages = [self.report(second, pin, '--metadata-limit', '1', '--metadata-offset', str(offset))
                 for offset in (0, 1, 2)]
        self.assertEqual([p['page']['nextOffset'] for p in pages], [1, None, None])
        self.assertEqual([p['page']['matchedApps'] for p in pages], [2, 2, 2])
        self.assertEqual(pages[0]['apps'] + pages[1]['apps'], all_fields['apps'])
        self.assertEqual(pages[2]['apps'], [])

    def test_rejects_wrong_pins_and_invalid_options(self):
        bundle, receipt = self.prepare('round', self.plan())
        pin = receipt['bundleSha256']
        self.assertIn(b'independent pin', self.report(bundle, '0' * 64, status=1))
        for options in (('--metadata-status', 'unknown'), ('--metadata-offset', '-1'),
                        ('--metadata-limit', '-1'), ('--metadata-field', 'Owner'),
                        ('--metadata-basis', 'guess'), ('--metadata-status', 'missing'),
                        ('--baseline', bundle, '--baseline-sha256', pin)):
            with self.subTest(options=options):
                self.report(bundle, pin, *options, status=2)
        self.assertEqual(self.report(bundle, pin, repo=False), self.report(bundle, pin))
        self.report(bundle, pin, '--metadata-limit', '1', status=2, metadata=False)
        (bundle / 'plan.json').write_text('{}')
        self.assertIn(b'pinned manifest', self.report(bundle, pin, status=1))


if __name__ == '__main__':
    unittest.main()
