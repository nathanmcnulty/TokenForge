"""Exercise the offline CLI with synthetic receipts emitted by the collector."""

from contextlib import redirect_stdout
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parents[1] / 'examples' / 'signin-review'
sys.path.insert(0, str(SOURCE))

import collect
import handoff
import workload_http
from collect import GRAPH_EVENTS, intervals
from directory_provisioning import COVERAGE_SOURCE, valid_directory_link
from review_ci import write_coverage

PIN = 'a' * 40
SOURCES = (*GRAPH_EVENTS, COVERAGE_SOURCE)


class CoverageGaps(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def receipt(self, day, *, hour=0, status=None, pin=PIN, detailed=False):
        end = datetime(2026, 12, day, hour, tzinfo=timezone.utc)
        coverage = {
            (source, left, right): 'Terminal page, no rows'
            for source in SOURCES for left, right in intervals(end, 2)
        }
        if status:
            for source, (left, right), value in status:
                del coverage[source, left, right]
                if value is not None:
                    coverage[source, left, right] = value
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            timings = {
                key: {'elapsedMs': 2, 'pagesReturned': 1} for key in coverage
            } if detailed else None
            write_coverage({'GITHUB_STEP_SUMMARY': self.root / 'summary'}, end, 2, coverage, pin,
                           timings=timings, stages={})
        prefix = 'Graph discovery window receipt ' if detailed else 'Graph discovery coverage receipt '
        return json.loads(stdout.getvalue().splitlines()[-1].removeprefix(prefix))

    def invoke(self, *receipts, since='2026-12-01T00:00:00Z', until='2026-12-08T00:00:00Z'):
        paths = []
        for index, receipt in enumerate(receipts):
            path = self.root / f'{index}.json'
            path.write_text(receipt if isinstance(receipt, str) else json.dumps(receipt), encoding='utf-8')
            paths.append(str(path))
        return subprocess.run(
            [sys.executable, '-B', str(SOURCE / 'coverage_gaps.py'),
             '--since', since, '--until', until, *paths],
            capture_output=True, text=True, check=False,
        )

    def result(self, *receipts, **bounds):
        run = self.invoke(*receipts, **bounds)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def test_out_of_order_overlap_adjacency_and_clipping(self):
        late_pin = 'b' * 40
        result = self.result(self.receipt(7, pin=late_pin), self.receipt(4), self.receipt(5),
                             since='2026-12-01T21:00:00-04:00')
        expected = [{'since': '2026-12-07T00:00:00Z', 'until': '2026-12-08T00:00:00Z'}]
        self.assertEqual(result['since'], '2026-12-02T01:00:00Z')
        self.assertEqual(result['uncovered'], dict.fromkeys(SOURCES, expected))
        self.assertEqual(result['providerRetention'], 'unknown')
        self.assertEqual([item['catalogCommit'] for item in result['receipts']], [late_pin, PIN, PIN])

    def test_partial_counts_have_no_window_positions(self):
        end = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
        first, second, last = intervals(end, 2)
        denied = 'Incomplete traversal (HTTP 403)'
        receipt = self.receipt(3, hour=12, status=[
            ('interactiveUser', first, denied),
            ('interactiveUser', second, None),
            ('managedIdentity', last, 'Incomplete traversal'),
            (COVERAGE_SOURCE, first, 'Terminal page, unresolved AppIds'),
        ])
        del receipt['windowCounts']['servicePrincipal']
        result = self.result(receipt, since=receipt['since'], until=receipt['until'])
        uncovered = [{'since': receipt['since'], 'until': receipt['until']}]
        self.assertEqual(result['uncovered'], {
            'interactiveUser': uncovered, 'nonInteractiveUser': [],
            'servicePrincipal': uncovered, 'managedIdentity': uncovered, COVERAGE_SOURCE: [],
        })
        evidence, = result['receipts']
        self.assertEqual(evidence['missingSources'], ['servicePrincipal'])
        self.assertEqual(evidence['windowCounts']['interactiveUser'], {
            denied: 1, 'Unattempted': 1, 'Terminal page, no rows': 1,
        })
        self.assertEqual(evidence['windowCounts']['nonInteractiveUser'], {'Terminal page, no rows': 3})

    def test_mixed_receipts_place_only_known_terminal_windows(self):
        end = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
        first, second, _ = intervals(end, 2)
        receipt = self.receipt(3, hour=12, detailed=True, status=[
            ('interactiveUser', first, 'Incomplete traversal (HTTP 403)'),
            ('interactiveUser', second, None),
        ])
        result = self.result(receipt, self.receipt(2), since=receipt['since'], until=receipt['until'])
        self.assertEqual(result['uncovered']['interactiveUser'], [
            {'since': '2026-12-02T00:00:00Z', 'until': '2026-12-03T00:00:00Z'},
        ])
        self.assertEqual(result['uncovered']['nonInteractiveUser'], [])
        self.assertEqual(result['providerRetention'], 'unknown')

    def test_scheduled_entry_point_records_partial_denied_and_empty_windows(self):
        end = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
        output = self.root / 'output'
        env = {
            'GITHUB_REPOSITORY': collect.REPOSITORY, 'GITHUB_REPOSITORY_ID': collect.REPOSITORY_ID,
            'GITHUB_REF': 'refs/heads/main', 'GITHUB_EVENT_NAME': 'schedule',
            'GITHUB_RUN_ID': '1', 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_SHA': PIN,
            'GITHUB_WORKFLOW_REF': collect.WORKFLOW_REF, 'TF_CATALOG_TIP': PIN,
            'GITHUB_OUTPUT': str(output), 'GITHUB_STEP_SUMMARY': str(self.root / 'summary'),
        }
        calls = []
        next_page = f'https://{collect.HOST}{collect.PATH}?page=private-canary'

        def get(url):
            calls.append(url)
            if valid_directory_link(url):
                return {'value': []}
            if url == next_page:
                raise workload_http.HTTPFailure(403)
            predicate, = parse_qs(urlsplit(url).query)['$filter']
            if "t eq 'interactiveUser'" in predicate:
                return {'value': [], '@odata.nextLink': next_page}
            if "t eq 'managedIdentity'" in predicate and 'ge 2026-12-01T12:00:00Z' in predicate:
                return {'value': [{'createdDateTime': '2026-12-01T11:59:59Z',
                                   'signInEventTypes': ['managedIdentity']}]}
            return {'value': []}

        stdout = io.StringIO()
        with (redirect_stdout(stdout), patch.dict(os.environ, env, clear=True),
              patch.object(sys, 'argv', ['review_ci.py', 'collect-directory']),
              patch.object(collect, 'collection_end', return_value=end),
              patch.object(collect, 'pinned_catalog_app_ids', return_value=set()),
              patch.object(workload_http, 'graph_reader', return_value=get),
              patch.object(handoff, 'seal') as seal):
            with self.assertRaisesRegex(SystemExit, 'Sign-in candidate review stopped'):
                runpy.run_path(str(SOURCE / 'review_ci.py'), run_name='__main__')
        seal.assert_not_called()
        self.assertFalse(output.exists())
        self.assertEqual(len(calls), 14)
        self.assertNotIn('private-canary', stdout.getvalue())
        aggregate, detail = stdout.getvalue().splitlines()
        legacy = json.loads(aggregate.removeprefix('Graph discovery coverage receipt '))
        receipt = json.loads(detail.removeprefix('Graph discovery window receipt '))
        first, *skipped = receipt['windows']['interactiveUser']
        self.assertEqual((first['status'], first['pagesReturned']), ('Incomplete traversal (HTTP 403)', 1))
        self.assertTrue(all(record['status'] == 'Unattempted' for record in skipped))
        self.assertEqual(receipt['windows']['managedIdentity'][0]['status'], 'Incomplete traversal')
        self.assertEqual(receipt['stages']['directoryProvisioning']['candidateCount'], 0)
        result = self.result(legacy, receipt, since=receipt['since'], until=receipt['until'])
        self.assertEqual(result['uncovered']['managedIdentity'], [
            {'since': '2026-12-01T12:00:00Z', 'until': '2026-12-02T00:00:00Z'},
        ])
        self.assertEqual(result['uncovered'][COVERAGE_SOURCE], [])

    def test_rejects_unknown_or_inconsistent_window_detail(self):
        receipt = self.receipt(3, detailed=True)
        source = 'interactiveUser'
        first, second = receipt['windows'][source]
        for field, value in (
            ('status', 'unknown-private-value'), ('status', 'Unattempted'),
            ('until', second['until']), ('since', '2026-12-01T00:00:00+00:00'),
            ('pagesReturned', 101), ('pagesReturned', 0), ('elapsedMs', True),
        ):
            with self.subTest(field=field, value=value):
                windows = receipt['windows'] | {source: [first | {field: value}, second]}
                run = self.invoke(receipt | {'windows': windows})
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, '')
                self.assertNotIn('unknown-private-value', run.stderr)
        for version in (True, 2):
            self.assertEqual(self.invoke(receipt | {'version': version}).returncode, 2)

    def test_disjoint_receipts_leave_interior_gap(self):
        result = self.result(self.receipt(7), self.receipt(3))
        self.assertEqual(result['uncovered']['interactiveUser'], [
            {'since': '2026-12-03T00:00:00Z', 'until': '2026-12-05T00:00:00Z'},
            {'since': '2026-12-07T00:00:00Z', 'until': '2026-12-08T00:00:00Z'},
        ])

    def test_malformed_receipts_fail_without_partial_output(self):
        receipt = self.receipt(3)
        malformed = [
            '{', '{"since": 1, "since": 2}', {}, receipt | {'catalogCommit': 'private-value'},
            receipt | {'providerRetention': '30 days'}, receipt | {'since': '2026-02-30T00:00:00Z'},
            receipt | {'until': '2026-12-03T00:00:00'}, receipt | {'since': receipt['until']},
            receipt | {'windowCounts': {'unexpected': {}}},
        ]
        for counts in ({'Unattempted': True}, {'Unattempted': -2}, {'Unattempted': 1},
                       {'Terminal page, no rows': 2.0}, {'success': 2}):
            malformed.append(receipt | {'windowCounts': {'interactiveUser': counts}})
        for value in malformed:
            with self.subTest(value=value):
                run = self.invoke(receipt, value)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, '')
                self.assertIn('receipt argument 2', run.stderr)
                self.assertNotIn('private-value', run.stderr)

    def test_invalid_requested_bounds(self):
        for since in ('2026-12-01T00:00:00', '2026-12-01T00:00:00+00:99',
                      '2026-12-08T00:00:00Z', '2026-12-09T00:00:00Z'):
            with self.subTest(since=since):
                run = self.invoke(self.receipt(3), since=since)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, '')


if __name__ == '__main__':
    unittest.main()
