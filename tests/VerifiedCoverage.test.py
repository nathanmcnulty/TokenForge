"""CLI coverage against isolated, committed public catalog fixtures."""

from concurrent.futures import TimeoutError as FutureTimeoutError
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/Measure-TokenForgeVerifiedCoverage.py'
CLIENT = '11111111-1111-1111-1111-111111111111'
RESOURCE = '22222222-2222-2222-2222-222222222222'
EXCLUDED = '33333333-3333-3333-3333-333333333333'
UNKNOWN = '44444444-4444-4444-4444-444444444444'
FIRST = 'scopes/chunk-0000.json'
SECOND = 'scopes/chunk-0001.json'
SUPPLEMENTAL = 'observations/scopes-012345abcdef.json'
FLOW = 'observations/flows-012345abcdef.json'
SHALLOW = 'coverage-shallow.json'
DEEP = 'coverage-deep.json'
GRAPH = '00000003-0000-0000-c000-000000000000'
ARM = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
WHEN = '2026-10-12T01:23:38.4266724+00:00'


def observation(client=CLIENT, resource=RESOURCE, **changes):
    return {
        'ClientId': client, 'ResourceId': resource, 'ObservedAt': WHEN,
        'Scopes': ['Example.Read', 'openid'], 'Evidence': 'AnonymousTenantTokenObservation',
        'SignatureValidated': False, **changes,
    }


def chunk(*rows):
    return {
        'SchemaVersion': 1, 'Observations': list(rows),
        'Disclaimer': 'Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.',
    }


def receipt(mode, pairs):
    return {
        'SchemaVersion': 3, 'Week': '2026-W42', 'Mode': mode, 'GeneratedAt': WHEN,
        'ResourceIds': [GRAPH] if mode == 'Shallow' else [GRAPH, ARM],
        'SelectedPairs': pairs, 'AssessedPairs': pairs, 'SuccessfulPairs': 1,
        'SourceCatalogApplications': 3 if mode == 'Shallow' else 12,
        'SelectedApplications': 3, 'PublishedCallbackCandidates': 3,
        'DeepSelectionHistoryApplications': None, 'NeverDeepSelectedCallbackCandidates': None,
        'PublishedApplications': 3, 'AssessedApplications': 3, 'SuccessfulApplications': 1,
        'TotalBatches': 2, 'CompletedBatches': 2, 'PendingBatches': 0, 'ExhaustedBatches': 0, 'Complete': True,
        'OldestCompletedAssessmentAt': WHEN, 'LatestCompletedAssessmentAt': WHEN,
        'OldestPendingHours': 0, 'MedianBatchSeconds': 5.25, 'P95BatchSeconds': 8,
        'EstimatedRemainingRunnerSeconds': 0, 'Evidence': 'AssessedForOneAccountNotUniversalSupport',
        'SuccessfulScopeFreshness': 'InspectAnonymousObservationDates',
    }


class VerifiedCoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.git('init', '-q')
        self.write('applications.json', {
            'Format': 'TokenForgeApplicationMetadata', 'SchemaVersion': 2,
            'Applications': {CLIENT: {}, RESOURCE: {}},
        })
        self.write('applications.non-verified.json', {
            'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1,
            'Applications': {EXCLUDED: {}},
        })
        self.write_evidence(CLIENT, RESOURCE)
        self.write(FIRST, chunk(observation(), observation(EXCLUDED), observation(CLIENT, UNKNOWN)))
        self.write(SECOND, chunk(observation(ObservedAt='2026-10-13T00:00:00Z', SignatureValidated=True),
                                 observation(EXCLUDED, UNKNOWN)))
        self.write(SHALLOW, receipt('Shallow', 3))
        self.write(DEEP, receipt('Deep', 6))
        self.commit()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args]).decode().strip()

    def write(self, path, document):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document), encoding='utf-8')

    def write_evidence(self, *ids):
        self.write('applications.verified-evidence.json', {
            'Format': 'TokenForgeVerifiedApplicationEvidence', 'SchemaVersion': 1,
            'Applications': {app_id: {} for app_id in ids},
        })

    def commit(self):
        self.git('add', '-A')
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Public fixture')
        self.pin = self.git('rev-parse', 'HEAD')

    def run_cli(self, *chunks, receipts=(), pin=None, ok=True, script=SCRIPT):
        command = [sys.executable, str(script), '--catalog-repo', str(self.repo),
                   '--catalog-commit', pin if pin is not None else self.pin]
        for path in chunks:
            command.extend(('--scope-chunk', path))
        for path in receipts:
            command.extend(('--coverage-receipt', path))
        run = subprocess.run(command, text=True, capture_output=True)
        if ok:
            self.assertEqual(run.returncode, 0, run.stderr)
        else:
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(run.stdout, '')
            self.assertNotIn('Traceback', run.stderr)
        return run

    def test_complete_is_pinned_and_deterministic(self):
        expected_digest = hashlib.sha256((self.repo / FIRST).read_bytes()).hexdigest()
        pinned = self.pin
        self.write(FIRST, {'Private': 'uncommitted or newer content'})
        self.write('scopes/chunk-0002.json', chunk())
        self.commit()
        first = self.run_cli(SECOND, FIRST, receipts=(DEEP, SHALLOW), pin=pinned).stdout
        self.assertEqual(first, self.run_cli(FIRST, SECOND, receipts=(SHALLOW, DEEP), pin=pinned).stdout)
        report = json.loads(first)
        self.assertEqual(report['catalog']['commit'], pinned)
        self.assertEqual(report['catalog']['verifiedIds'], [CLIENT, RESOURCE])
        self.assertEqual(report['catalog']['verifiedIdCount'], 2)
        scopes = report['scopeExports']
        self.assertEqual(scopes['selection'], 'complete')
        self.assertEqual(scopes['availablePaths'], [FIRST, SECOND])
        self.assertEqual(scopes['sources'][0], {'path': FIRST, 'sha256': expected_digest})
        self.assertEqual(scopes['missingRecordStatus'], 'absentFromSuppliedPublishedExports')
        self.assertEqual(scopes['selectedObservationCount'], 5)
        self.assertEqual(scopes['matchedObservationCount'], 2)
        self.assertEqual(scopes['excludedObservationCount'], 3)
        self.assertEqual(set(scopes['excludedObservationsByEndpoint'].values()), {1})
        for unit in ('Client', 'Resource', 'ClientResourcePair'):
            self.assertEqual(scopes[f'observedVerified{unit}Count'], 1)
        self.assertEqual(scopes['observations'][0], {**observation(), 'SourcePath': FIRST})
        self.assertIs(scopes['observations'][1]['SignatureValidated'], True)
        self.assertNotIn(EXCLUDED, first)
        self.assertNotIn(UNKNOWN, first)
        self.assertEqual(report['aggregateReceipts']['shallow']['aggregate'], receipt('Shallow', 3))
        self.assertEqual(report['aggregateReceipts']['deep']['aggregate'], receipt('Deep', 6))

    def test_partial_and_no_selection(self):
        partial = json.loads(self.run_cli(FIRST).stdout)
        empty = json.loads(self.run_cli(receipts=(SHALLOW,)).stdout)
        for report, selection, count in ((partial, 'partial', 1), (empty, 'none', 0)):
            scopes = report['scopeExports']
            self.assertEqual(scopes['selection'], selection)
            self.assertEqual(scopes['availablePaths'], [FIRST, SECOND])
            self.assertEqual(scopes['missingRecordStatus'], 'unknown')
            self.assertEqual(scopes['matchedObservationCount'], count)
        self.assertEqual(empty['scopeExports']['observations'], [])
        self.assertEqual(list(empty['aggregateReceipts']), ['shallow'])

    def test_weekly_and_supplemental_selection(self):
        supplemental_row = observation(RESOURCE, CLIENT)
        self.write(SUPPLEMENTAL, chunk(supplemental_row))
        self.write(FLOW, {'Unexpected': 'flow data'})
        link = 'observations/scopes-abcdef012345.json'
        (self.repo / link).symlink_to(Path(SUPPLEMENTAL).name)
        self.commit()

        weekly = json.loads(self.run_cli(FIRST, SECOND).stdout)['scopeExports']
        self.assertEqual(weekly['availablePaths'], [SUPPLEMENTAL, FIRST, SECOND])
        self.assertEqual(weekly['availableWeeklyPaths'], [FIRST, SECOND])
        self.assertEqual(weekly['availableSupplementalPaths'], [SUPPLEMENTAL])
        self.assertEqual(weekly['selection'], 'partial')
        self.assertEqual(weekly['missingRecordStatus'], 'unknown')
        self.assertEqual(weekly['observedVerifiedClientCount'], 1)
        self.assertEqual([source['path'] for source in weekly['sources']], [FIRST, SECOND])

        complete = json.loads(self.run_cli(FIRST, SECOND, SUPPLEMENTAL).stdout)['scopeExports']
        self.assertEqual(complete['selection'], 'complete')
        self.assertEqual(complete['missingRecordStatus'], 'absentFromSuppliedPublishedExports')
        self.assertEqual(complete['observedVerifiedClientCount'], 2)
        self.assertIn({**supplemental_row, 'SourcePath': SUPPLEMENTAL}, complete['observations'])
        for path in (FLOW, link):
            self.run_cli(path, ok=False)

    def test_empty_inventory_and_selected_empty_export(self):
        for path in (FIRST, SECOND):
            (self.repo / path).unlink()
        self.commit()
        empty = json.loads(self.run_cli().stdout)['scopeExports']
        self.assertEqual((empty['selection'], empty['availablePaths']), ('none', []))
        self.write(FIRST, chunk())
        self.commit()
        selected = json.loads(self.run_cli(FIRST).stdout)['scopeExports']
        self.assertEqual((selected['selection'], selected['selectedObservationCount']), ('complete', 0))

    def test_invalid_paths_and_duplicate_selections(self):
        link = 'scopes/chunk-0002.json'
        (self.repo / link).symlink_to('chunk-0000.json')
        self.commit()
        for paths in ((FIRST, FIRST), ('./' + FIRST,), ('scopes/../' + FIRST,), ('/' + FIRST,),
                      (link,), ('scopes/chunk-9999.json',), ('observations/scopes-extra.json',)):
            with self.subTest(paths=paths):
                self.run_cli(*paths, ok=False)
        self.run_cli(receipts=(DEEP, DEEP), ok=False)
        self.run_cli(pin=self.pin[:7], ok=False)

    def test_missing_verified_applications_precedes_invalid_non_verified_format(self):
        self.write('applications.json', {'Format': 'TokenForgeApplicationMetadata', 'SchemaVersion': 2})
        self.write('applications.non-verified.json', {'Format': 'Invalid', 'SchemaVersion': 1})
        self.commit()
        for script in (SCRIPT, SCRIPT.with_name('Measure-TokenForgeObservedClientAudit.py')):
            with self.subTest(script=script.name):
                self.assertEqual(self.run_cli(ok=False, script=script).stderr, "error: 'Applications'\n")

    def test_evidence_membership_requires_exact_keys(self):
        for ids in ((CLIENT,), (CLIENT, RESOURCE, EXCLUDED), (CLIENT, EXCLUDED)):
            with self.subTest(ids=ids):
                self.write_evidence(*ids)
                self.commit()
                self.assertIn('membership', self.run_cli(ok=False).stderr)

    def test_corrupt_scope_documents(self):
        cases = ({'Observations': []}, {**chunk(), 'SchemaVersion': True},
                 {**chunk(), 'Observations': {}}, {**chunk(), 'Unexpected': 'value'},
                 chunk(observation(ObservedAt='2026-02-30T00:00:00Z')),
                 chunk(observation(ObservedAt='2026-10-12T01:23:38-04:00')),
                 chunk(observation(ObservedAt='2026-10-12')),
                 chunk(observation(ClientId='not-an-id')), chunk(observation(ResourceId='not-an-id')),
                 chunk(observation(Scopes=['bad scope'])), chunk(observation(Scopes=['dup', 'dup'])),
                 chunk(observation(Scopes='openid')), chunk(observation(SignatureValidated=1)),
                 chunk(observation(TenantId='unexpected')))
        for document in cases:
            with self.subTest(document=document):
                self.write(FIRST, document)
                self.commit()
                self.assertIn(FIRST, self.run_cli(FIRST, ok=False).stderr)
        (self.repo / FIRST).write_text('{"SchemaVersion":1,"SchemaVersion":1}', encoding='utf-8')
        self.commit()
        self.run_cli(FIRST, ok=False)

    def test_duplicate_observation_across_chunks(self):
        duplicate = observation(ObservedAt='2026-10-12T01:23:38.4266724Z',
                                Scopes=['openid', 'Example.Read'], SignatureValidated=True)
        self.write(SECOND, chunk(duplicate))
        self.commit()
        self.assertIn('Duplicate public observation', self.run_cli(FIRST, SECOND, ok=False).stderr)

    def test_sorted_scope_errors_precede_later_missing_blob_and_receipt_errors(self):
        self.write(FIRST, {'Invalid': True})
        self.write(DEEP, {'Invalid': True})
        self.commit()
        oid = self.git('rev-parse', f'{self.pin}:{SECOND}')
        (self.repo / '.git/objects' / oid[:2] / oid[2:]).unlink()
        args = (SECOND, FIRST)
        self.assertEqual(self.run_cli(*args, receipts=(DEEP,), ok=False).stderr,
                         f'error: Invalid public export: {FIRST}\n')
        self.assertEqual(self.run_cli(SECOND, receipts=(DEEP,), ok=False).stderr,
                         'error: Pinned catalog objects must be available locally\n')

    def test_batch_rejects_bad_frames_and_reaps_child(self):
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            import tokenforge_offline_catalog as offline

        catalog = offline.OfflineCatalog(self.repo, self.pin)
        oid = b'a' * 40
        for frame, error in (
            (oid + b' tree 0\n\n', 'batch response'),
            (oid + b' blob -1\n', 'batch response'),
            (oid + b' blob 3\n{}', 'Truncated'),
            (oid + b' blob 2\n{}x', 'terminator'),
            (oid + b' blob 2\n{}\nextra', 'batch exit'),
        ):
            with self.subTest(frame=frame):
                catalog.git = [sys.executable, '-c',
                               f'import sys; sys.stdin.buffer.readline(); sys.stdout.buffer.write({frame!r})']
                with self.assertRaisesRegex(ValueError, error), catalog.export_reader(batch=True) as read:
                    read(FIRST)

        # Keep the child waiting so timeout and consumer failure must stop it.
        for abort in (False, True):
            code = 'import sys; sys.stdin.buffer.readline(); '
            if abort:
                frame = oid + b' blob 2\n{}\n'
                code += f'sys.stdout.buffer.write({frame!r}); sys.stdout.buffer.flush(); '
            catalog.git = [sys.executable, '-c', code + 'sys.stdin.buffer.read()']
            children = []
            popen = subprocess.Popen

            def track(*args, **kwargs):
                child = popen(*args, **kwargs)
                children.append(child)
                return child

            expected = RuntimeError if abort else subprocess.TimeoutExpired
            with patch.object(offline, 'GIT_TIMEOUT_SECONDS', 1), patch.object(subprocess, 'Popen', track):
                with self.assertRaises(expected) as caught, catalog.export_reader(batch=True) as read:
                    self.assertEqual(read(FIRST), b'{}')
                    raise RuntimeError('Parser failed')
            if not abort:
                self.assertIs(type(caught.exception), subprocess.TimeoutExpired)
                self.assertEqual(caught.exception.cmd, [*catalog.git, 'cat-file', '--batch'])
                self.assertEqual(caught.exception.timeout, 1)
                self.assertIsInstance(caught.exception.__cause__, FutureTimeoutError)
            child, = children
            self.assertIsNotNone(child.returncode)
            self.assertTrue(child.stdin.closed and child.stdout.closed)

    def test_batch_early_closed_input_preserves_mapped_error(self):
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            import tokenforge_offline_catalog as offline

        catalog = offline.OfflineCatalog(self.repo, self.pin)
        catalog.git = [sys.executable, '-c', 'pass']
        children = []
        popen = subprocess.Popen

        def exit_before_request(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            child.wait(timeout=5)
            return child

        with patch.object(subprocess, 'Popen', exit_before_request):
            with self.assertRaisesRegex(ValueError, '^Pinned catalog objects must be available locally$'):
                with catalog.export_reader(batch=True) as read:
                    read(FIRST)
        child, = children
        self.assertEqual(child.returncode, 0)
        self.assertTrue(child.stdin.closed and child.stdout.closed)

    def test_revision_summary_uses_published_evidence(self):
        new_verified = '55555555-5555-5555-5555-555555555555'

        def record(name):
            return {'Records': {'Discovery///': {'Attributes': {'SourceClaims': [
                {'SourceName': 'fixture', 'Location': 'https://example.invalid/source', 'Name': name},
            ]}}}}

        def partitions(claim, current):
            verified = {CLIENT: record(claim), RESOURCE: record('resource')}
            excluded = {UNKNOWN: {'CatalogRecord': record('pending'), 'Disposition': 'Pending'}}
            if current:
                verified[EXCLUDED] = record('candidate')
                verified[new_verified] = record('newly verified')
            else:
                excluded[EXCLUDED] = {'CatalogRecord': record('candidate'), 'Disposition': 'Pending'}
            self.write('applications.json', {
                'Format': 'TokenForgeApplicationMetadata', 'SchemaVersion': 2, 'Applications': verified,
            })
            self.write('applications.non-verified.json', {
                'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1, 'Applications': excluded,
            })
            self.write_evidence(*verified)

        partitions('before', False)
        self.commit()
        baseline = self.pin
        partitions('after', True)
        evidence = {'EvidenceSource': 'Fixture', 'ObservedAtUtc': '2026-10-12', 'ReviewedEvidenceIds': ['a' * 64]}
        new_evidence = {**evidence, 'ObservedAtUtc': '2026-10-13', 'ReviewedEvidenceIds': ['b' * 64]}
        self.write('applications.verified-evidence.json', {
            'Format': 'TokenForgeVerifiedApplicationEvidence', 'SchemaVersion': 1,
            'Applications': {CLIENT: {}, RESOURCE: {}, EXCLUDED: evidence, new_verified: new_evidence},
        })

        # Moving an observation and changing timestamp spelling, scope order and signature
        # validation retain its identity. A later observation of the same scopes is new.
        repeated = observation(ObservedAt=WHEN.replace('+00:00', 'Z'),
                               Scopes=['openid', 'Example.Read'], SignatureValidated=True)
        new = observation(EXCLUDED, ObservedAt='2026-10-15T00:00:00.1234567Z', SignatureValidated=True)
        (self.repo / FIRST).unlink()
        self.write(SUPPLEMENTAL, chunk(repeated, observation(EXCLUDED), observation(CLIENT, UNKNOWN), new))
        self.commit()
        summary = SCRIPT.with_name('Summarize-TokenForgeCatalogRevision.py')
        command = [sys.executable, str(summary), '--catalog-repo', str(self.repo),
                   '--baseline-commit', baseline]

        def run(current, *args):
            return subprocess.check_output([*command, '--current-commit', current, *args])

        report_bytes = run(self.pin)
        self.assertEqual(report_bytes, run(self.pin))
        report = json.loads(report_bytes)
        self.assertEqual(report['verifiedPromotions'], [{'appId': EXCLUDED, 'evidence': evidence}])
        self.assertEqual(report['newVerifiedApplications'], [{'appId': new_verified, 'evidence': new_evidence}])
        change, addition = report['publishedClaimChanges']
        self.assertEqual((change['appId'], change['removedClaims'][0]['Name'],
                          change['addedClaims'][0]['Name']), (CLIENT, 'before', 'after'))
        self.assertEqual(addition, {
            'appId': new_verified,
            'removedClaims': [],
            'addedClaims': record('newly verified')['Records']['Discovery///']['Attributes']['SourceClaims'],
        })
        case, = report['unresolvedCases']
        self.assertEqual((case['appId'], case['disposition']), (UNKNOWN, 'Pending'))
        exports = report['scopeExports']
        self.assertEqual(exports['current']['status'], 'complete')
        self.assertEqual(exports['newlyPublishedObservations'], [{**new, 'SourcePath': SUPPLEMENTAL}])

        partial = json.loads(run(self.pin, '--baseline-scope-chunk', FIRST))['scopeExports']
        self.assertEqual(partial['baseline']['status'], 'partial')
        self.assertIsNone(partial['newlyPublishedObservations'])
        same = json.loads(run(baseline))['scopeExports']
        self.assertEqual(same['newlyPublishedObservations'], [])

        (self.repo / SECOND).unlink()
        (self.repo / SUPPLEMENTAL).unlink()
        self.commit()
        missing = json.loads(run(self.pin))['scopeExports']
        self.assertEqual(missing['current']['status'], 'missing')
        self.assertIsNone(missing['newlyPublishedObservations'])

    def test_version_specific_receipt_invariants(self):
        deep = receipt('Deep', 6)
        v2 = {**deep, 'SchemaVersion': 2}
        for key in ('SelectedPairs', 'AssessedPairs', 'SuccessfulPairs', 'ResourceIds'):
            del v2[key]
        v1 = {**v2, 'SchemaVersion': 1}
        for key in ('SourceCatalogApplications', 'SelectedApplications', 'PublishedCallbackCandidates',
                    'DeepSelectionHistoryApplications', 'NeverDeepSelectedCallbackCandidates'):
            del v1[key]
        for valid in (v1, v2, {**deep, 'DeepSelectionHistoryApplications': 8,
                               'NeverDeepSelectedCallbackCandidates': 2},
                      {**deep, 'PendingBatches': 1, 'CompletedBatches': 1, 'Complete': False}):
            self.write(DEEP, valid)
            self.commit()
            self.run_cli(receipts=(DEEP,))

        shallow = receipt('Shallow', 3)
        for base, changes in (
            (v1, dict(SuccessfulApplications=4)), (v1, dict(AssessedApplications=4)),
            (v2, dict(TotalBatches=3)), (v2, dict(ExhaustedBatches=1)),
            (v2, dict(SelectedApplications=2)), (v2, dict(SourceCatalogApplications=100001)),
            (v2, dict(PublishedCallbackCandidates=13)), (v2, dict(DeepSelectionHistoryApplications=3)),
            (v2, dict(DeepSelectionHistoryApplications=11, NeverDeepSelectedCallbackCandidates=2)),
            (v2, dict(DeepSelectionHistoryApplications=3, NeverDeepSelectedCallbackCandidates=0,
                      PublishedCallbackCandidates=4)),
            (shallow, dict(DeepSelectionHistoryApplications=3, NeverDeepSelectedCallbackCandidates=0)),
            (shallow, dict(SourceCatalogApplications=4)), (shallow, dict(ResourceIds=[ARM])),
            (deep, dict(PendingBatches=1, CompletedBatches=1)), (deep, dict(Complete=False)),
            (deep, dict(ResourceIds=[GRAPH, RESOURCE])), (deep, dict(ResourceIds=[ARM, GRAPH])),
            (deep, dict(SelectedPairs=5)), (deep, dict(AssessedPairs=5)),
            (deep, dict(SuccessfulPairs=0)), (deep, dict(SuccessfulPairs=3)), (deep, dict(SuccessfulPairs=7)),
        ):
            with self.subTest(version=base['SchemaVersion'], changes=changes):
                path = SHALLOW if base is shallow else DEEP
                self.write(path, {**base, **changes})
                self.commit()
                self.assertIn(path, self.run_cli(receipts=(path,), ok=False).stderr)

    def test_corrupt_receipts(self):
        for updates in ({'Extra': 1}, {'Mode': 'Shallow'}, {'Week': '2026-W99'},
                        {'GeneratedAt': '2026-13-01T00:00:00Z'}, {'SelectedPairs': True},
                        {'MedianBatchSeconds': float('nan')}, {'ResourceIds': [GRAPH, GRAPH]}):
            with self.subTest(updates=updates):
                self.write(DEEP, {**receipt('Deep', 6), **updates})
                self.commit()
                self.assertIn(DEEP, self.run_cli(receipts=(DEEP,), ok=False).stderr)


if __name__ == '__main__':
    unittest.main()
