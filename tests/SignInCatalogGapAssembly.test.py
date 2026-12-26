import importlib.util
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('catalog_fixtures', ROOT / 'tests/CatalogCandidateImport.test.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
SINCE = '2026-01-05T00:00:00Z'
MIDDLE = '2026-01-06T00:00:00Z'
UNTIL = '2026-01-07T00:00:00Z'


class AssemblyTests(unittest.TestCase):
    setUp = fixtures.CatalogCandidateTests.setUp
    git = fixtures.CatalogCandidateTests.git
    unchanged = fixtures.CatalogCandidateTests.unchanged

    def report(self, name, start, end, observed=None, failed=False):
        event = {'id': 'synthetic-private-event-' + name, 'appId': fixtures.NEW, 'resourceId': fixtures.TARGET,
                 'createdDateTime': observed or start, 'isInteractive': True,
                 'userPrincipalName': 'synthetic-private-user'}
        page = {'value': [event]}
        if failed:
            page['@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=synthetic-private-link'
        return self.replay_pages(name, start, end, [page], expected_exit=2 if failed else 0)

    def replay_pages(self, name, start, end, pages, *, expected_exit):
        folder = self.repo / name
        folder.mkdir()
        for number, page in enumerate(pages, start=1):
            (folder / f'window-1-page-{number}.json').write_text(json.dumps(page))
        producer = subprocess.run(
            ['pwsh', '-NoProfile', '-File', str(ROOT/'scripts/Find-TokenForgeSignInCatalogGaps.ps1'),
             '-CatalogRepository', str(self.repo), '-CatalogCommit', self.commit,
             '-Since', start, '-Until', end, '-FixtureDirectory', str(folder)],
            text=True, capture_output=True, timeout=15)
        self.assertEqual(producer.returncode, expected_exit, producer.stderr)
        report = self.repo / (name + '.json')
        report.write_text(producer.stdout)
        return report

    def merge(self, *reports, start=SINCE, end=UNTIL, version='v1.0'):
        return subprocess.run(
            ['python3', '-B', str(ROOT/'scripts/Merge-TokenForgeSignInCatalogGaps.py'),
             '--catalog-repo', str(self.repo), '--catalog-commit', self.commit, '--since', start,
             '--until', end, '--graph-version', version, *map(str, reports)], text=True, capture_output=True, timeout=10)

    def test_present_invalid_continuation_is_incomplete(self):
        for i, link in enumerate((None, '', ' ', 12, [], 'https://graph.microsoft.com/v1.0/auditLogs/signIns?bad query')):
            with self.subTest(link=link):
                page = {'value': [], '@odata.nextLink': link}
                path = self.replay_pages(f'bad-link-{i}', SINCE, MIDDLE, [page], expected_exit=2)
                report = json.loads(path.read_bytes())
                self.assertFalse(report['ReplayComplete'])
                self.assertEqual(report['Windows'][0]['Status'], 'InvalidNextLink')

    def test_malformed_times_are_not_rounded_to_the_boundary(self):
        stamps = ['12:00:00Z', '2026-01-05T23:59:59.99999999Z', '2026-01-05 12:00:00Z',
                  '2026-01-05T23:59:59.9999999Z', '2026-01-06T01:00:00+01:00']
        page = {'value': [{'id': str(i), 'createdDateTime': stamp, 'isInteractive': True}
                          for i, stamp in enumerate(stamps)]}
        path = self.replay_pages('timestamps', SINCE, MIDDLE, [page], expected_exit=2)
        window, = json.loads(path.read_bytes())['Windows']
        self.assertEqual(window['Status'], 'MalformedEvents')
        self.assertEqual((window['MalformedEvents'], window['UniqueEvents'], window['BoundaryEventsSkipped']),
                         (3, 1, 1))

    def test_complete_single_window_cannot_have_only_duplicates(self):
        path = self.replay_pages('empty', SINCE, MIDDLE, [{'value': []}], expected_exit=0)
        self.assertEqual(self.merge(path, end=MIDDLE).returncode, 0)
        document = json.loads(path.read_bytes())
        document['Windows'][0]['DuplicateEvents'] = 1
        for source in ('LocalPageReplay', 'LocalSnapshot', 'InMemorySnapshot'):
            with self.subTest(source=source):
                path.write_text(json.dumps({**document, 'Source': source}))
                result = self.merge(path, end=MIDDLE)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(result.stdout)

    def test_adjacent_reports_and_duplicate_copy_are_deterministic(self):
        first = self.report('first', SINCE, MIDDLE, '2026-01-05T23:59:59.9999999Z')
        second = self.report('second', MIDDLE, UNTIL)
        copy = self.repo/'copy.json'
        equivalent = json.loads(first.read_bytes().replace(b'+00:00', b'Z'))
        equivalent['Candidates'].reverse()
        copy.write_text(json.dumps(equivalent, sort_keys=True))
        result = self.merge(first, second, copy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.merge(copy, second, first).stdout, result.stdout)
        report = json.loads(result.stdout)
        self.assertTrue(report['InputCoverageComplete'])
        self.assertEqual(report['SourceWindowCoverage'], 'Unknown')
        self.assertFalse(report['TenantHistoryComplete'])
        self.assertEqual(report['ActualAudience'], 'UnknownFromSignInLogs')
        self.assertEqual([row['DuplicateCopiesIgnored'] for row in report['Inputs']], [1, 0])
        self.assertEqual([row['UniqueEvents'] for row in report['Inputs']], [1, 1])
        self.assertEqual([(r['IdentifierKind'], r['Identifier'], r['Count']) for r in report['Candidates']],
                         [('AppId', fixtures.NEW, 2), ('GraphResourceId', fixtures.TARGET, 2)])
        self.assertEqual(report['Candidates'][0]['FirstObservedAt'], '2026-01-05T23:59:59.9999999Z')
        self.assertEqual(report['Candidates'][0]['LastObservedAt'], '2026-01-06T00:00:00.0000000Z')
        self.assertNotIn('synthetic-private', result.stdout)
        self.unchanged()

    def test_in_memory_snapshot_uses_producer_row_limit(self):
        driver = self.repo / 'snapshot.ps1'
        driver.write_text("""
param($Producer, $Repository, $Commit, $Start, $End, $App, [int]$Count)
$rows = @(for ($i = 0; $i -lt $Count; $i++) {
    @{ id = "fixture-$i"; createdDateTime = $Start; appId = $App; isInteractive = $true }
})
& $Producer -CatalogRepository $Repository -CatalogCommit $Commit -Since $Start -Until $End `
    -SnapshotRows $rows -MaxInMemoryRows $Count
""")
        path = self.repo / 'snapshot.json'
        for rows in (1_000, 1_001, 10_000):
            with self.subTest(rows=rows):
                producer = subprocess.run(
                    ['pwsh', '-NoProfile', '-File', str(driver),
                     str(ROOT/'scripts/Find-TokenForgeSignInCatalogGaps.ps1'), str(self.repo), self.commit,
                     SINCE, MIDDLE, fixtures.NEW, str(rows)], capture_output=True, timeout=30)
                self.assertEqual(producer.returncode, 0, producer.stderr.decode())
                path.write_bytes(producer.stdout)
                result = self.merge(path, end=MIDDLE)
                self.assertEqual(result.returncode, 0, result.stderr)
                assembly = json.loads(result.stdout)
                self.assertEqual(assembly['Inputs'][0]['UniqueEvents'], rows)
                self.assertEqual(assembly['Candidates'][0]['Count'], rows)

        document = json.loads(path.read_bytes())
        document['Source'] = 'LocalPageReplay'
        path.write_text(json.dumps(document))
        result = self.merge(path, end=MIDDLE)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(result.stdout)
        document['Source'] = 'InMemorySnapshot'
        document['Windows'][0]['UniqueEvents'] = 100_001
        path.write_text(json.dumps(document))
        result = self.merge(path, end=MIDDLE)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(result.stdout)

    def test_multipage_window_complete_interrupted_and_replacement(self):
        first = {'id': 'synthetic-private-first', 'appId': fixtures.NEW, 'resourceId': fixtures.TARGET,
                 'createdDateTime': SINCE, 'isInteractive': True}
        second = {**first, 'id': 'synthetic-private-second', 'createdDateTime': '2026-01-05T12:00:00Z'}
        endpoint = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=synthetic-private-'
        page_one = {'value': [first], '@odata.nextLink': endpoint + 'two'}
        page_two = {'value': [first, second]}
        complete = self.replay_pages('complete-pages', SINCE, MIDDLE, [page_one, page_two], expected_exit=0)
        interrupted = self.replay_pages('interrupted-pages', SINCE, MIDDLE,
                                        [page_one, {**page_two, '@odata.nextLink': endpoint + 'three'}],
                                        expected_exit=2)
        adjacent = self.report('adjacent', MIDDLE, UNTIL)

        partial_result = self.merge(interrupted, adjacent)
        self.assertEqual(partial_result.returncode, 2, partial_result.stderr)
        partial = json.loads(partial_result.stdout)
        self.assertFalse(partial['InputCoverageComplete'])
        self.assertEqual([row['Status'] for row in partial['Windows']], ['ReplayIncomplete', 'ReplayComplete'])
        self.assertEqual(partial['Windows'][0]['Inputs'][0]['WindowStatus'], 'FixtureUnavailable')
        self.assertEqual([row['Count'] for row in partial['Candidates']], [3, 3])

        # A completed replay supersedes an interrupted attempt only when the old report is omitted.
        overlap_result = self.merge(complete, interrupted, adjacent)
        self.assertEqual(overlap_result.returncode, 2, overlap_result.stderr)
        overlap = json.loads(overlap_result.stdout)
        self.assertEqual([row['Status'] for row in overlap['Windows']], ['OverlappingReports', 'ReplayComplete'])
        self.assertEqual([entry['Included'] for entry in overlap['Inputs']], [False, False, True])
        self.assertEqual([row['Count'] for row in overlap['Candidates']], [1, 1])

        copy = self.repo / 'copy-of-complete.json'
        copy.write_bytes(complete.read_bytes())
        result = self.merge(complete, adjacent, copy)
        self.assertEqual(result.returncode, 0, result.stderr)
        assembled = json.loads(result.stdout)
        self.assertTrue(assembled['InputCoverageComplete'])
        self.assertFalse(assembled['TenantHistoryComplete'])
        self.assertEqual(assembled['SourceWindowCoverage'], 'Unknown')
        self.assertEqual(assembled['ActualAudience'], 'UnknownFromSignInLogs')
        self.assertEqual({key: assembled['Inputs'][0][key] for key in
                          ('Pages', 'UniqueEvents', 'DuplicateEvents', 'DuplicateCopiesIgnored')},
                         {'Pages': 2, 'UniqueEvents': 2, 'DuplicateEvents': 1, 'DuplicateCopiesIgnored': 1})
        self.assertEqual([(row['IdentifierKind'], row['Identifier'], row['Count']) for row in assembled['Candidates']],
                         [('AppId', fixtures.NEW, 3), ('GraphResourceId', fixtures.TARGET, 3)])
        for output in (complete.read_text(), interrupted.read_text(), partial_result.stdout,
                       overlap_result.stdout, result.stdout):
            self.assertNotIn('synthetic-private-', output)
        self.unchanged()

    def test_missing_and_incomplete_windows_are_explicit(self):
        first = self.report('first-partial', SINCE, MIDDLE, failed=True)
        result = self.merge(first)
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual([row['Status'] for row in report['Windows']], ['ReplayIncomplete', 'Missing'])
        self.assertEqual(report['Windows'][0]['Inputs'][0]['WindowStatus'], 'FixtureUnavailable')
        self.assertFalse(report['InputCoverageComplete'])
        self.assertEqual([r['Count'] for r in report['Candidates']], [1, 1])
        self.assertNotIn('synthetic-private', result.stdout)
        self.unchanged()

    def test_overlapping_inputs_are_excluded_including_their_tails(self):
        first = self.report('first', SINCE, MIDDLE)
        second = self.report('second', '2026-01-05T12:00:00Z', '2026-01-06T12:00:00Z')
        last = self.report('last', '2026-01-06T12:00:00Z', UNTIL)
        result = self.merge(first, second, last)
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual([row['Status'] for row in report['Windows']],
                         ['ExcludedOverlap', 'OverlappingReports', 'ExcludedOverlap', 'ReplayComplete'])
        self.assertEqual([row['Included'] for row in report['Inputs']], [False, False, True])
        self.assertEqual([r['Count'] for r in report['Candidates']], [1, 1])
        self.unchanged()

    def test_wrong_commit_known_ids_and_forged_coverage_are_rejected(self):
        original = self.report('original', SINCE, MIDDLE)
        modified = self.repo / 'altered.json'
        for field, value in [('CatalogCommit', '1'*40), ('SourceWindowCoverage', 'Complete'),
                             ('TenantHistoryComplete', True)]:
            with self.subTest(field=field):
                payload = json.loads(original.read_bytes())
                payload[field] = value
                modified.write_text(json.dumps(payload))
                result = self.merge(modified)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(result.stdout)
        for identifier in (fixtures.VERIFIED, fixtures.NONVERIFIED):
            payload = json.loads(original.read_bytes())
            payload['Candidates'][0]['Identifier'] = identifier
            modified.write_text(json.dumps(payload))
            self.assertEqual(self.merge(modified).returncode, 1)
        self.assertEqual(self.merge(original, version='beta').returncode, 1)
        self.assertEqual(self.merge(original, start=MIDDLE).returncode, 1)
        self.unchanged()

    def test_extra_fields_and_nonstandard_json_never_affect_fingerprints(self):
        original = self.report('original', SINCE, MIDDLE)
        baseline = self.merge(original, end=MIDDLE)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        invalid = self.repo / 'invalid.json'
        for target in ('report', 'window', 'candidate', 'event_counts', 'wrong_nested_shape'):
            with self.subTest(target=target):
                value = json.loads(original.read_bytes())
                locations = {'report': value, 'window': value['Windows'][0], 'candidate': value['Candidates'][0],
                             'event_counts': value['Candidates'][0]['EventTypeCounts']}
                if target == 'wrong_nested_shape':
                    value['Windows'][0] = ['synthetic-private-extra']
                else:
                    locations[target]['synthetic-private-extra'] = {'payload': 'synthetic-private-value'}
                invalid.write_text(json.dumps(value))
                result = self.merge(original, invalid, end=MIDDLE)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertNotIn('synthetic-private', result.stderr)
        for broken in ('NaN', 'Infinity', '-Infinity', '1e999', 'true'):
            value = json.loads(original.read_bytes())
            value['Candidates'][0]['Count'] = 'REPLACE_TEST_VALUE'
            invalid.write_text(json.dumps(value).replace('"REPLACE_TEST_VALUE"', broken))
            result = self.merge(original, invalid, end=MIDDLE)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
        self.assertEqual(self.merge(original, end=MIDDLE).stdout, baseline.stdout)
        self.unchanged()

    def test_impossible_candidate_and_snapshot_counts_are_refused(self):
        original = self.report('original', SINCE, MIDDLE)
        changed = self.repo / 'changed.json'
        mutations = ('over_total', 'snapshot_pages', 'per_kind_unusable', 'byCatalog')
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                value = json.loads(original.read_bytes())
                if mutation == 'over_total':
                    value['Candidates'].append({**value['Candidates'][0], 'Identifier': fixtures.TARGET})
                elif mutation == 'snapshot_pages':
                    value['Source'] = 'LocalSnapshot'
                    value['Windows'][0]['Pages'] = 2
                elif mutation == 'per_kind_unusable':
                    value['Windows'][0]['UnusableAppIds'] = 1
                else:
                    value['byCatalog'] = {'Verified': 999999}
                changed.write_text(json.dumps(value))
                result = self.merge(changed)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')
        self.unchanged()

    def test_candidate_endpoint_cannot_be_attributed_to_empty_or_unusable_window(self):
        original = self.report('original', SINCE, MIDDLE)
        changed = self.repo/'two-windows.json'
        value = json.loads(original.read_bytes())
        value['UntilExclusive'] = UNTIL
        value['Windows'].append({**value['Windows'][0], 'Since': MIDDLE, 'UntilExclusive': UNTIL, 'UniqueEvents': 0})
        changed.write_text(json.dumps(value))
        self.assertEqual(self.merge(changed).returncode, 0)
        value['Candidates'][0].update(FirstObservedAt=MIDDLE, LastObservedAt=MIDDLE)
        for count, unusable in ((0, 0), (1, 1)):
            value['Windows'][1].update(UniqueEvents=count, UnusableAppIds=unusable)
            changed.write_text(json.dumps(value))
            result = self.merge(changed)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
        self.unchanged()

    def test_candidates_cannot_compete_for_the_same_endpoint_capacity(self):
        original = self.report('original', SINCE, MIDDLE)
        changed = self.repo / 'two-candidates.json'
        value = json.loads(original.read_bytes())
        value['UntilExclusive'] = UNTIL
        value['Windows'].append({**value['Windows'][0], 'Since': MIDDLE, 'UntilExclusive': UNTIL})
        # Global count two fits two events, but both candidates claim the first window's only AppId event.
        value['Candidates'].append({**value['Candidates'][0], 'Identifier': fixtures.TARGET})
        changed.write_text(json.dumps(value))
        rejected = self.merge(changed)
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(rejected.stdout, '')
        value['Candidates'][-1].update(FirstObservedAt=MIDDLE, LastObservedAt=MIDDLE)
        changed.write_text(json.dumps(value))
        self.assertEqual(self.merge(changed).returncode, 0)
        self.unchanged()

    def test_candidate_interior_counts_must_fit_between_observed_endpoints(self):
        original = self.report('original', SINCE, MIDDLE)
        changed = self.repo / 'three-windows.json'
        third = '2026-01-08T00:00:00Z'
        value = json.loads(original.read_bytes())
        value['UntilExclusive'] = third
        for start, end in ((MIDDLE, UNTIL), (UNTIL, third)):
            value['Windows'].append({**value['Windows'][0], 'Since': start, 'UntilExclusive': end})
        candidate = value['Candidates'][0]
        candidate.update(Count=3, LastObservedAt=UNTIL, EventTypeCounts={'interactiveUser': 3})
        changed.write_text(json.dumps(value))
        self.assertEqual(self.merge(changed, end=third).returncode, 0)
        candidate['LastObservedAt'] = MIDDLE
        changed.write_text(json.dumps(value))
        result = self.merge(changed, end=third)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.unchanged()

    def test_non_ascii_fraction_is_not_a_timestamp(self):
        original = self.report('original', SINCE, MIDDLE)
        changed = self.repo / 'unicode-time.json'
        value = json.loads(original.read_bytes())
        value['Candidates'][0].update(FirstObservedAt='2026-01-05T12:00:00.١Z',
                                      LastObservedAt='2026-01-05T12:00:00.١Z')
        changed.write_text(json.dumps(value))
        result = self.merge(changed, end=MIDDLE)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.unchanged()

    def test_provenance_is_neither_copied_nor_accepted_from_reports(self):
        canary = 'synthetic-private-provenance-value'
        self.verified['provenance'] = {'custom': canary}
        self.nonverified['provenance'] = {'custom': canary}
        for path, payload in zip(self.catalog_files, (self.verified, self.nonverified)):
            path.write_text(json.dumps(payload))
        self.git('add', *[path.name for path in self.catalog_files])
        self.git('-c', 'user.name=Synthetic', '-c', 'user.email=test@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Synthetic catalog provenance')
        self.commit = self.git('rev-parse', 'HEAD').stdout.strip()
        local_report = self.report('original', SINCE, MIDDLE)
        result = self.merge(local_report, end=MIDDLE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(canary, result.stdout + result.stderr)
        modified = self.repo / 'claimed-provenance.json'
        value = json.loads(local_report.read_bytes())
        value['provenance'] = {'Path': '../alternate.json', 'Sha256': 'f' * 64, 'Custom': canary}
        modified.write_text(json.dumps(value))
        rejected = self.merge(modified, end=MIDDLE)
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(rejected.stdout, '')
        self.assertNotIn(canary, rejected.stderr)
        self.assertEqual(self.merge(local_report, end=MIDDLE).stdout, result.stdout)

        # A report cannot point at a different commit or substitute a renamed partition path.
        pinned = self.commit
        self.git('mv', 'applications.non-verified.json', 'alternate.json')
        self.git('-c', 'user.name=Synthetic', '-c', 'user.email=test@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Synthetic catalog with alternate path')
        self.commit = self.git('rev-parse', 'HEAD').stdout.strip()
        self.assertNotEqual(self.commit, pinned)
        self.assertEqual(self.merge(local_report, end=MIDDLE).returncode, 1)
        value = json.loads(local_report.read_bytes())
        value['CatalogCommit'] = self.commit
        modified.write_text(json.dumps(value))
        rejected = self.merge(modified, end=MIDDLE)
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(rejected.stdout, '')
        self.assertNotIn(canary, rejected.stderr)

    def test_report_duration_and_daily_slices_follow_the_producer(self):
        original = self.report('original', SINCE, MIDDLE)
        changed = self.repo / 'interval.json'
        for source in ('LocalPageReplay', 'LocalSnapshot'):
            value = json.loads(original.read_bytes())
            value['Source'] = source
            value['UntilExclusive'] = '2026-03-01T00:00:00Z'
            value['Windows'][0]['UntilExclusive'] = value['UntilExclusive']
            changed.write_text(json.dumps(value))
            result = self.merge(changed, end=value['UntilExclusive'])
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
        value = json.loads(original.read_bytes())
        value['UntilExclusive'] = UNTIL
        value['Windows'][0]['UntilExclusive'] = '2026-01-05T12:00:00Z'
        value['Windows'].append({**value['Windows'][0], 'Since': '2026-01-05T12:00:00Z', 'UntilExclusive': UNTIL})
        changed.write_text(json.dumps(value))
        self.assertEqual(self.merge(changed).returncode, 1)
        value['Windows'][0]['UntilExclusive'] = MIDDLE
        value['Since'] = SINCE
        value['UntilExclusive'] = '2026-01-06T12:00:00Z'
        value['Windows'][1].update(Since=MIDDLE, UntilExclusive=value['UntilExclusive'])
        changed.write_text(json.dumps(value))
        self.assertEqual(self.merge(changed, end=value['UntilExclusive']).returncode, 0)
        self.unchanged()

    def test_assembled_interval_can_exceed_single_report_limit(self):
        original = self.report('original', SINCE, MIDDLE)
        value = json.loads(original.read_bytes())
        first, second = (self.repo / name for name in ('snapshot-one.json', 'snapshot-two.json'))
        split = '2026-02-04T00:00:00Z'
        end = '2026-03-01T00:00:00Z'
        value.update(Source='LocalSnapshot', UntilExclusive=split)
        value['Windows'][0]['UntilExclusive'] = split
        first.write_text(json.dumps(value))
        value.update(Since=split, UntilExclusive=end)
        value['Windows'][0].update(Since=split, UntilExclusive=end)
        for candidate in value['Candidates']:
            candidate.update(FirstObservedAt=split, LastObservedAt=split)
        second.write_text(json.dumps(value))
        result = self.merge(first, second, end=end)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)['InputCoverageComplete'])
        self.unchanged()

    def test_nonregular_reports_fail_without_reading(self):
        fifo = self.repo / 'not-a-file'
        os.mkfifo(fifo)
        real = self.report('original', SINCE, MIDDLE)
        link = self.repo / 'linked.json'
        link.symlink_to(real)
        for path in (fifo, link, self.repo):
            result = self.merge(path)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
        self.unchanged()

    def test_no_reports_yields_one_missing_interval(self):
        result = self.merge()
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report['InputCoverageComplete'])
        self.assertEqual(report['Inputs'], [])
        self.assertEqual(report['Candidates'], [])
        self.assertEqual([row['Status'] for row in report['Windows']], ['Missing'])
        self.unchanged()

    def test_same_interval_with_different_reports_is_an_overlap(self):
        first = self.report('first', SINCE, MIDDLE)
        second = self.report('second', SINCE, MIDDLE, '2026-01-05T12:00:00Z')
        result = self.merge(first, second, end=MIDDLE)
        self.assertEqual(result.returncode, 2)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt['Candidates'], [])
        self.assertEqual([row['Status'] for row in receipt['Windows']], ['OverlappingReports'])
        self.unchanged()


if __name__ == '__main__':
    unittest.main()
