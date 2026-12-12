"""Check metadata report views against pinned synthetic review evidence."""

import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


FILES = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(FILES / 'tests/OfflineCatalogReview.test.py'))
APP, RESOURCE = FIXTURE['APP'], FIXTURE['RESOURCE']
AUDIT_FIXTURE = FIXTURE['FIXTURE']['FIXTURE']
BASIS, STABLE, LEFT, ENTERED = (f'{digit}' * 8 + '-0000-0000-0000-000000000000' for digit in '5678')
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

    def catalog_revision(self, *, redirect, member, audit_basis=False):
        verified = json.loads((self.repo / 'applications.json').read_bytes())
        apps = verified['Applications']
        apps[RESOURCE] = {'Records': {'Discovery///': {'Attributes': {'SourceClaims': [{
            'Location': 'https://example.org/private-source', 'Evidence': 'PublishedFixture',
            'RedirectUris': [redirect],
        }]}}}}
        apps.pop(LEFT, None)
        apps.update({app: {} for app in (BASIS, STABLE, member)})
        self.write('applications.json', verified)
        self.write_evidence(*apps)
        scopes = AUDIT_FIXTURE['FIRST']
        if audit_basis:
            chunk = json.loads((self.repo / scopes).read_bytes())
            chunk['Observations'].append(AUDIT_FIXTURE['observation'](client=BASIS))
            self.write(scopes, chunk)
        self.git('add', 'applications.json', 'applications.verified-evidence.json', scopes)
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Metadata fixture')
        self.pin = self.git('rev-parse', 'HEAD')
        return self.pin

    def test_changes_across_catalog_pins_and_audit_bases(self):
        old_commit = self.catalog_revision(redirect='https://example.org/old', member=LEFT)
        first, first_receipt = self.prepare('first', self.plan(self.readback('2026-12-10', 'AzureADMyOrg')))
        old_pin = first_receipt['bundleSha256']
        new_commit = self.catalog_revision(redirect='https://example.org/new', member=ENTERED, audit_basis=True)
        second, second_receipt = self.prepare('second', self.plan(
            self.readback('2026-12-11', 'AzureADMyOrg', ['https://example.org/private-value'])),
            (first, first_receipt))
        pin = second_receipt['bundleSha256']

        def changes(*options, baseline=first, baseline_pin=old_pin, current=second, current_pin=pin, status=0):
            return self.report(current, current_pin, '--metadata-changes', '--baseline', baseline,
                               '--baseline-sha256', baseline_pin, *options, metadata=False, repo=False,
                               status=status)

        packet = changes()
        self.assertEqual(packet['format'], 'TokenForgeCatalogMetadataChanges')
        self.assertEqual(packet['baseline']['catalogCommit'], old_commit)
        self.assertEqual(packet['current']['catalogCommit'], new_commit)
        self.assertNotEqual(old_commit, new_commit)
        self.assertEqual(packet['denominators'], {'baselineVerified': 5, 'currentVerified': 5, 'sharedVerified': 4})
        self.assertEqual(packet['cohortChanges'], {'entered': [ENTERED], 'left': [LEFT]})
        counts = packet['changeCounts']
        self.assertEqual({key: value for key, value in counts.items() if key != 'fields'}, {
            'entered': 1, 'left': 1, 'changedSharedApps': 3, 'unchangedSharedApps': 1, 'basisChangedApps': 1,
        })
        self.assertEqual(counts['fields']['SignInAudience'], {
            'valuesChanged': 0, 'observedToObserved': 0, 'claimSetOnly': 1,
            'statusChanged': 0, 'newlyDocumented': 0, 'becameUnknown': 0,
        })
        self.assertEqual(counts['fields']['RedirectUris'], {
            'valuesChanged': 1, 'observedToObserved': 1, 'claimSetOnly': 0,
            'statusChanged': 0, 'newlyDocumented': 0, 'becameUnknown': 0,
        })
        self.assertEqual(counts['fields']['IdentifierUris']['statusChanged'], 1)
        self.assertEqual([row['appId'] for row in packet['apps']], [APP, RESOURCE, BASIS])
        audited, published, basis = packet['apps']
        self.assertEqual(audited['fieldChanges']['SignInAudience'], {
            'change': 'claimSetOnly', 'baselineStatus': 'observed', 'currentStatus': 'observed',
            'addedClaims': 1, 'removedClaims': 0, 'observationDateAdvanced': True,
        })
        self.assertEqual(audited['fieldChanges']['IdentifierUris'], {
            'change': 'newlyDocumented', 'baselineStatus': 'unknown', 'currentStatus': 'observed',
            'addedClaims': 1, 'removedClaims': 0, 'observationDateAdvanced': True,
        })
        self.assertEqual(published['fieldChanges']['RedirectUris'], {
            'change': 'valuesChanged', 'baselineStatus': 'observed', 'currentStatus': 'observed',
            'addedClaims': 1, 'removedClaims': 1, 'observationDateAdvanced': False,
        })
        self.assertEqual(published['baselineBasis'], 'publishedCatalog')
        self.assertEqual(published['currentBasis'], 'publishedCatalog')
        self.assertEqual(basis, {'appId': BASIS, 'baselineBasis': 'publishedCatalog',
                                 'currentBasis': 'reviewAudit', 'fieldChanges': {}})
        serialized = json.dumps(packet)
        for private in ('https://', 'AzureADMyOrg', 'AzureADMultipleOrgs', 'Declared.Read', 'Example.Read'):
            self.assertNotIn(private, serialized)

        field = ('--metadata-field', 'IdentifierUris')
        filtered = changes(*field)
        self.assertEqual([row['appId'] for row in filtered['apps']], [APP, BASIS])
        self.assertEqual(filtered['apps'][0]['fieldChanges'], {'IdentifierUris': audited['fieldChanges']['IdentifierUris']})
        for key in ('cohortChanges', 'denominators', 'changeCounts'):
            self.assertEqual(filtered[key], packet[key])
        page_one = changes(*field, '--metadata-limit', '1')
        self.assertEqual(page_one['page'], {'offset': 0, 'limit': 1, 'matchedApps': 2, 'nextOffset': 1})
        page_two = changes(*field, '--metadata-limit', '0', '--metadata-offset', '1')
        self.assertEqual(page_one['apps'] + page_two['apps'], filtered['apps'])
        self.assertIsNone(page_two['page']['nextOffset'])
        self.assertEqual(changes('--metadata-offset', '10')['apps'], [])

        full = self.report(second, pin, '--baseline', first, '--baseline-sha256', old_pin, metadata=False)
        self.assertNotIn('changeCounts', full)
        self.assertFalse(any(row['appId'] == RESOURCE for row in full['delta']['metadataFieldStatusChanges']))
        self.assertEqual(self.report(second, pin)['denominators'],
                         {'verified': 5, 'reviewAudit': 2, 'publishedCatalog': 3})

        third, third_receipt = self.prepare('third', self.plan(), (second, second_receipt))
        third_pin = third_receipt['bundleSha256']
        unchanged = changes(baseline=second, baseline_pin=pin, current=third, current_pin=third_pin)
        self.assertEqual(unchanged['apps'], [])
        self.assertEqual(unchanged['changeCounts']['unchangedSharedApps'], 5)
        self.assertEqual(unchanged['changeCounts']['changedSharedApps'], 0)
        self.assertIn(b'directly follow', changes(current=third, current_pin=third_pin, status=1))
        self.assertIn(b'independent pin', changes(baseline_pin='0' * 64, status=1))
        self.assertIn(b'independent pin', changes(current_pin=old_pin, status=1))
        self.report(second, pin, '--metadata-changes', metadata=False, status=2)
        for options in (('--metadata-status', 'observed'), ('--metadata-basis', 'reviewAudit'),
                        ('--metadata-limit', '-1'), ('--metadata-offset', '-1')):
            with self.subTest(options=options):
                changes(*options, status=2)


if __name__ == '__main__':
    unittest.main()
